import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  luarisRustCoreBuildConfig,
  luarisRustOptimizeBuildConfig,
  type LuarisRustPipelineConfig
} from '../rust_config.js';
import {
  createNativeProgressReader,
  LuarisRustAdmissionController,
  luarisRustChildEnvironment,
  LUARIS_RUST_DEFAULT_EXCLUSIVE_SOURCE_BYTES,
  LUARIS_RUST_DEFAULT_MAX_CONCURRENCY,
  LUARIS_RUST_DEFAULT_MAX_QUEUE,
  LUARIS_RUST_MAX_SOURCE_BYTES,
  LuarisRustStageError,
  parseLuarisRustResponse,
  readLuarisRustAdmissionLimits,
  resolveLuarisRustBinary,
  runLuarisRustBuild,
  runLuarisRustStage,
  snapshotLuarisRustBinary,
  type LuarisNativeProgress
} from './rust_runtime.js';

function config(steps: LuarisRustPipelineConfig['steps'] = []): LuarisRustPipelineConfig {
  return { target: 'LuaU', seed: '42', steps };
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>(done => {
    resolve = done;
  });
  return { promise, resolve };
}

async function waitForAdmission(
  controller: LuarisRustAdmissionController,
  expected: Partial<ReturnType<LuarisRustAdmissionController['snapshot']>>
): Promise<void> {
  await vi.waitFor(() => expect(controller.snapshot()).toMatchObject(expected), {
    interval: 1,
    timeout: 1_000
  });
}

describe('Luaris Rust process bridge', () => {
  it('rejects invalid wire encoding before exposing a native diagnostic', () => {
    const message = Buffer.from('{"protocolVersion":2,"ok":false,"error":{"code":"input_error","message":"x"}}');
    message[message.lastIndexOf('x')] = 0xff;
    expect(() => parseLuarisRustResponse(message, 2)).toThrowError(
      expect.objectContaining({ code: 'protocol_error' })
    );
  });
  it('accepts ordered native progress split across pipe chunks', () => {
    const events: LuarisNativeProgress[] = [];
    const read = createNativeProgressReader(event => events.push(event));
    for (const chunk of [
      'diagnostic LUARIS_STAGE macros start\nLUARIS_STAGE core start\nLUARIS_',
      'STAGE macros start\nLUARIS_STAGE macros done 3000000000\nLUARIS_STAGE macros done 1',
      '7\nLUARIS_STAGE core start\n'
    ]) read(Buffer.from(chunk));
    expect(events).toEqual([
      {stage:'macros',status:'start'},
      {stage:'macros',status:'done',ms:17},
      {stage:'core',status:'start'}
    ]);
  });

  it('reports the actual native stages while preserving the JSON result', async () => {
    const input = {
      source: 'return 42',
      config: config(),
      build: {...luarisRustCoreBuildConfig(), outputMode: 'full' as const}
    };
    const events: LuarisNativeProgress[] = [];
    const reported = await runLuarisRustBuild({...input, onProgress: event => events.push(event)});
    const silent = await runLuarisRustBuild(input);
    expect(reported.output).toBe(silent.output);
    expect(reported.warnings).toEqual(silent.warnings);
    expect(events.map(event => `${event.stage}:${event.status}`)).toEqual([
      'macros:start', 'macros:done', 'core:start', 'core:done', 'wrap:start', 'wrap:done'
    ]);
  }, 30_000);
  it('reports a killed engine as a process failure without parsing or exposing its output', () => {
    expect(() => parseLuarisRustResponse(Buffer.from('CUSTOMER_PARTIAL_OUTPUT'), null, 'SIGKILL'))
      .toThrowError(expect.objectContaining({
        code: 'process_failed',
        message: 'The Luaris Rust engine was terminated (SIGKILL) before returning a response'
      }));
  });
  it('reports invalid goto scope as an actionable input error', () => {
    expect(() => parseLuarisRustResponse(Buffer.from(JSON.stringify({protocolVersion:2,ok:false,
      error:{code:'invalid_goto',message:'goto enters the scope of a local (source line 4)',path:'source'}})),2))
      .toThrowError(expect.objectContaining({code:'input_error',path:'source'}));
  });
  it.each([
    ['incompatible_options', 'build.staticEnvironment'],
    ['unsupported_finalizer', 'build.gcFixes']
  ])('preserves actionable %s output errors', (code, path) => {
    const message = 'Change the selected Output option and retry.';
    expect(() => parseLuarisRustResponse(Buffer.from(JSON.stringify({ protocolVersion: 2, ok: false,
      error: { code, message, path } })), 2))
      .toThrowError(expect.objectContaining({ code: 'input_error', message, path }));
  });
  it('resolves an absolute release binary', () => {
    expect(path.isAbsolute(resolveLuarisRustBinary())).toBe(true);
  });

  it('pins immutable content-addressed engine snapshots across binary replacement', () => {
    const root = mkdtempSync(path.join(tmpdir(), 'luaris-rust-snapshot-test-'));
    try {
      const source = path.join(root, 'mutable-luaris.exe');
      const snapshots = path.join(root, 'snapshots');
      writeFileSync(source, Buffer.from('protocol-v1-binary'));
      const first = snapshotLuarisRustBinary(source, snapshots);
      const sealed = statSync(first);
      expect(snapshotLuarisRustBinary(source, snapshots)).toBe(first);
      expect(statSync(first).ctimeMs).toBe(sealed.ctimeMs);

      writeFileSync(source, Buffer.from('protocol-v2-binary'));
      const second = snapshotLuarisRustBinary(source, snapshots);

      expect(first).not.toBe(second);
      expect(readFileSync(first, 'utf8')).toBe('protocol-v1-binary');
      expect(readFileSync(second, 'utf8')).toBe('protocol-v2-binary');
      expect(statSync(first).mode & 0o222).toBe(0);
      expect(statSync(second).mode & 0o222).toBe(0);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('fails closed before spawning a changed pinned engine snapshot', async () => {
    const root = mkdtempSync(path.join(tmpdir(), 'luaris-rust-snapshot-tamper-test-'));
    try {
      const source = path.join(root, 'mutable-luaris.exe');
      const snapshots = path.join(root, 'snapshots');
      writeFileSync(source, Buffer.from('expected-engine-binary'));
      const snapshot = snapshotLuarisRustBinary(source, snapshots);

      chmodSync(snapshot, 0o666);
      writeFileSync(snapshot, Buffer.from('changed-engine-binary'));
      chmodSync(snapshot, 0o444);

      const error = await runLuarisRustBuild({
        source: 'return 1',
        config: config(),
        build: luarisRustCoreBuildConfig(),
        binaryPath: snapshot
      }).catch(value => value);
      expect(error).toMatchObject({
        code: 'binary_snapshot_failed',
        message: 'the pinned Luaris Rust binary changed before execution'
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('reports protocol version mismatches explicitly without echoing response fields', () => {
    const secret = 'CUSTOMER_PROTOCOL_FIELD';
    expect(() => parseLuarisRustResponse(Buffer.from(JSON.stringify({
      protocolVersion: 1,
      ok: false,
      [secret]: secret
    })), 1)).toThrowError(expect.objectContaining({
      code: 'protocol_mismatch',
      message: 'Luaris Rust protocol mismatch (expected 2, received 1)'
    }));
    try {
      parseLuarisRustResponse(Buffer.from(JSON.stringify({ protocolVersion: 1, ok: false, [secret]: secret })), 1);
    } catch (error) {
      expect(String(error)).not.toContain(secret);
    }
  });

  it('runs deterministic JSON-stdio requests without putting source in argv', async () => {
    const input = {
      source: 'local longName = 41\nreturn longName + 1\n',
      config: config([
        { name: 'rename', settings: { nameGenerator: 'MangledShuffled' } },
        { name: 'minify', settings: {} }
      ])
    };
    const first = await runLuarisRustStage(input);
    const second = await runLuarisRustStage(input);
    expect(first).toBe(second);
    expect(first).not.toContain('longName');
  }, 30_000);

  it('returns strictly typed native metrics and warnings for protocol v2', async () => {
    const result = await runLuarisRustBuild({
      source: 'local value = 41\nreturn value + 1',
      config: config([{ name: 'minify', settings: {} }]),
      build: luarisRustCoreBuildConfig()
    });
    expect(result.output).toBeTypeOf('string');
    expect(result.metrics).toMatchObject({
      inputBytes: 33,
      outputBytes: Buffer.byteLength(result.output, 'utf8'),
      loaderLayers: 0,
      loaderPacked: false,
      loaderCodec: 'none'
    });
    expect(result.metrics.stageMs.pre).toBeGreaterThanOrEqual(0);
    expect(result.metrics.stageMs.core).toBeGreaterThanOrEqual(0);
    expect(result.metrics.stageMs.post).toBeGreaterThanOrEqual(0);
    expect(result.warnings).toEqual([]);
    const wire = (loaderCodec: string) => Buffer.from(JSON.stringify({
      protocolVersion: 2, ok: true, ...result,
      metrics: { ...result.metrics, loaderCodec }
    }));
    expect(parseLuarisRustResponse(wire('lzma'), 0).metrics.loaderCodec).toBe('lzma');
    expect(() => parseLuarisRustResponse(wire('unknown'), 0)).toThrowError(
      expect.objectContaining({ code: 'protocol_error' })
    );
  }, 30_000);

  it('supports source-only native optimization without running core or post', async () => {
    const result = await runLuarisRustBuild({
      source: 'local function add(a,b) return a+b end\nreturn add(20,22)',
      config: config(),
      build: luarisRustOptimizeBuildConfig({
        sourceOptimization: 'standard',
        autoJitMacros: true,
        autoInlineSmallHelpers: true
      })
    });
    expect(result.output).toBeTypeOf('string');
    expect(result.metrics.outputBytes).toBe(Buffer.byteLength(result.output, 'utf8'));
    expect(result.metrics.stageMs.core).toBe(0);
    expect(result.metrics.stageMs.post).toBe(0);
    expect(result.warnings).toEqual(expect.any(Array));
  }, 30_000);

  it('fails closed when a stale build mapper omits or adds a v2 field', async () => {
    const unknownBuild = {
      ...luarisRustCoreBuildConfig(),
      typescriptLuaGenerator: true
    } as unknown as ReturnType<typeof luarisRustCoreBuildConfig>;
    const missingBuild = { ...luarisRustCoreBuildConfig() } as Record<string, unknown>;
    delete missingBuild.autoJitMacros;
    for (const build of [unknownBuild, missingBuild]) {
      const error = await runLuarisRustBuild({
        source: 'return 1',
        config: config(),
        build: build as unknown as ReturnType<typeof luarisRustCoreBuildConfig>
      }).catch(value => value);
      expect(error).toMatchObject({ code: 'invalid_request' });
    }
  }, 30_000);

  it('rejects oversized source before starting a process', async () => {
    const error = await runLuarisRustStage({
      source: 'x'.repeat(LUARIS_RUST_MAX_SOURCE_BYTES + 1),
      config: config(),
      binaryPath: path.resolve('definitely-missing-luaris.exe')
    }).catch(value => value);
    expect(error).toMatchObject({ code: 'source_too_large', path: 'source' });
  });

  it('redacts child diagnostics when the executable violates the protocol', async () => {
    const secret = 'CUSTOMER_PROTOCOL_SECRET';
    const error = await runLuarisRustStage({
      source: `return "${secret}"`,
      config: config(),
      binaryPath: process.execPath
    }).catch(value => value);
    // Node rejects --json-stdio before reading stdin. Depending on OS scheduling,
    // the pipe can close before its exit event; both outcomes must redact input.
    expect(error).toBeInstanceOf(LuarisRustStageError);
    expect(['protocol_error', 'process_failed']).toContain(error.code);
    expect(String(error)).not.toContain(secret);
  }, 30_000);

  it('surfaces unsupported settings as a structured, input-free error', async () => {
    const secret = 'CUSTOMER_SECRET_SHOULD_NOT_LEAK';
    const error = await runLuarisRustStage({
      source: `return "${secret}"`,
      config: config([{ name: 'minify', settings: { [secret]: true } }])
    }).catch(value => value);
    expect(error).toBeInstanceOf(LuarisRustStageError);
    expect(error).toMatchObject({ code: 'unsupported_config', path: 'config.steps[0].settings' });
    expect(String(error)).not.toContain(secret);
  }, 30_000);

  it('does not forward server secrets into the child environment', () => {
    const key = 'LUARIS_RUST_BRIDGE_SECRET_TEST';
    process.env[key] = 'must-not-cross-process-boundary';
    try {
      const env = luarisRustChildEnvironment();
      expect(env[key]).toBeUndefined();
      expect(env.RUST_BACKTRACE).toBe('0');
    } finally {
      delete process.env[key];
    }
  });

  it('returns a generic parse error without echoing customer source', async () => {
    const secret = 'CUSTOMER_SECRET_PARSE_ERROR';
    const error = await runLuarisRustStage({
      source: `local = "${secret}"`,
      config: config()
    }).catch(value => value);
    expect(error).toBeInstanceOf(LuarisRustStageError);
    expect(error).toMatchObject({ code: 'parse_error', path: 'source' });
    expect(String(error)).not.toContain(secret);
  }, 30_000);

  it('classifies invalid macro requests as input errors', async () => {
    for (const [source, diagnostic] of [
      ['local a=LUARIS_STACKALLOC(0)', 'STACKALLOC'],
      ['return 7 & 3', 'LUARIS_REWRITE']
    ]) {
      const error = await runLuarisRustStage({ source, config: config() }).catch(value => value);
      expect(error).toBeInstanceOf(LuarisRustStageError);
      expect(error).toMatchObject({ code: 'input_error', path: 'source' });
      expect(error.message).toContain(diagnostic);
    }
  }, 30_000);

  it('reports an invalid jump under Onyx without turning it into an engine failure', async () => {
    const error = await runLuarisRustStage({
      source: 'goto missing_label return 1',
      config: config([{ name: 'bytecode_vm', settings: {
        implementation: 'onyx', decoyBlockCount: 0, poisonDecoys: false,
        stateChaining: true, dispatchLanes: 3, sparseUpvalues: true,
        antiEmulation: false, revocationKey: '', revocationSinkKey: ''
      } }])
    }).catch(value => value);
    expect(error).toBeInstanceOf(LuarisRustStageError);
    expect(error).toMatchObject({ code: 'input_error', path: 'source' });
    expect(error.message).toContain('no visible label');
  }, 30_000);

  it('kills a response that exceeds the caller limit', async () => {
    const error = await runLuarisRustStage({
      source: `return "${'x'.repeat(2_000)}"`,
      config: config(),
      maxResponseBytes: 32
    }).catch(value => value);
    expect(error).toMatchObject({ code: 'response_too_large' });
  }, 30_000);

  it('enforces a hard process deadline', async () => {
    const source = Array.from({ length: 10_000 }, (_, index) => `local value_${index} = ${index}`).join('\n');
    const error = await runLuarisRustStage({ source, config: config(), timeoutMs: 1 }).catch(value => value);
    expect(error).toMatchObject({ code: 'timeout' });
  }, 30_000);

  it('honors an already-aborted request', async () => {
    const controller = new AbortController();
    controller.abort();
    const error = await runLuarisRustStage({
      source: 'return 1',
      config: config(),
      signal: controller.signal
    }).catch(value => value);
    expect(error).toMatchObject({ code: 'aborted' });
  }, 30_000);

  it('rejects relative binary overrides before spawning', () => {
    expect(() => resolveLuarisRustBinary('luaris.exe')).toThrowError(
      expect.objectContaining({ code: 'invalid_binary_path' })
    );
  });
});

describe('Luaris Rust admission control', () => {
  it('enforces the configured concurrency without weakening queued work', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 2, maxQueue: 4 });
    const gates = Array.from({ length: 5 }, () => deferred());
    const started: number[] = [];
    let active = 0;
    let peak = 0;
    const jobs = gates.map((gate, index) => controller.run(undefined, async () => {
      started.push(index);
      active += 1;
      peak = Math.max(peak, active);
      await gate.promise;
      active -= 1;
      return index;
    }));

    await waitForAdmission(controller, { active: 2, queued: 3 });
    expect(started).toEqual([0, 1]);
    gates[0]!.resolve();
    await waitForAdmission(controller, { active: 2, queued: 2 });
    expect(started).toEqual([0, 1, 2]);

    for (const gate of gates) gate.resolve();
    await expect(Promise.all(jobs)).resolves.toEqual([0, 1, 2, 3, 4]);
    expect(peak).toBe(2);
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('starts single-worker waiters in strict FIFO order', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 1, maxQueue: 3 });
    const gates = [deferred(), deferred(), deferred()];
    const started: string[] = [];
    const names = ['first', 'second', 'third'];
    const jobs = names.map((name, index) => controller.run(undefined, async () => {
      started.push(name);
      await gates[index]!.promise;
      return name;
    }));

    await waitForAdmission(controller, { active: 1, queued: 2 });
    expect(started).toEqual(['first']);
    gates[0]!.resolve();
    await vi.waitFor(() => expect(started).toEqual(['first', 'second']));
    gates[1]!.resolve();
    await vi.waitFor(() => expect(started).toEqual(['first', 'second', 'third']));
    gates[2]!.resolve();
    await expect(Promise.all(jobs)).resolves.toEqual(names);
  });

  it('removes an aborted waiter without consuming or reordering a permit', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 1, maxQueue: 3 });
    const firstGate = deferred();
    const thirdGate = deferred();
    const abortController = new AbortController();
    const started: string[] = [];
    const first = controller.run(undefined, async () => {
      started.push('first');
      await firstGate.promise;
      return 'first';
    });
    const aborted = controller.run(abortController.signal, async () => {
      started.push('aborted');
      return 'aborted';
    });
    const third = controller.run(undefined, async () => {
      started.push('third');
      await thirdGate.promise;
      return 'third';
    });

    await waitForAdmission(controller, { active: 1, queued: 2 });
    abortController.abort();
    await expect(aborted).rejects.toMatchObject({ code: 'aborted' });
    expect(controller.snapshot()).toMatchObject({ active: 1, queued: 1 });
    firstGate.resolve();
    await expect(first).resolves.toBe('first');
    await vi.waitFor(() => expect(started).toEqual(['first', 'third']));
    thirdGate.resolve();
    await expect(third).resolves.toBe('third');
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('fails closed with queue_full when the bounded queue is exhausted', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 1, maxQueue: 1 });
    const firstGate = deferred();
    const secondGate = deferred();
    const first = controller.run(undefined, async () => {
      await firstGate.promise;
      return 'first';
    });
    const second = controller.run(undefined, async () => {
      await secondGate.promise;
      return 'second';
    });

    await waitForAdmission(controller, { active: 1, queued: 1 });
    await expect(controller.run(undefined, async () => 'overflow')).rejects.toMatchObject({
      code: 'queue_full'
    });
    firstGate.resolve();
    secondGate.resolve();
    await expect(Promise.all([first, second])).resolves.toEqual(['first', 'second']);
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('releases a permit when admitted work throws', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 1, maxQueue: 1 });
    const failureGate = deferred();
    const failed = controller.run(undefined, async () => {
      await failureGate.promise;
      throw new Error('fixture failure');
    });
    const next = controller.run(undefined, async () => 'next');

    await waitForAdmission(controller, { active: 1, queued: 1 });
    failureGate.resolve();
    await expect(failed).rejects.toThrow('fixture failure');
    await expect(next).resolves.toBe('next');
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('runs a large source alone without letting later work overtake it', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 2, maxQueue: 4, exclusiveSourceBytes: 100 });
    const gates = { small: deferred(), large: deferred(), later: deferred() };
    const events: string[] = [];
    const job = (name: keyof typeof gates, sourceBytes: number) => controller.run(undefined, async () => {
      events.push(`${name}:start`);
      await gates[name].promise;
      events.push(`${name}:end`);
      return name;
    }, sourceBytes);
    const small = job('small', 99);
    const large = job('large', 100);
    const later = job('later', 1);

    await waitForAdmission(controller, { active: 1, queued: 2 });
    expect(events).toEqual(['small:start']);
    gates.small.resolve();
    await waitForAdmission(controller, { active: 2, queued: 1 });
    expect(events).toEqual(['small:start', 'small:end', 'large:start']);
    gates.large.resolve();
    await waitForAdmission(controller, { active: 1, queued: 0 });
    expect(events).toEqual(['small:start', 'small:end', 'large:start', 'large:end', 'later:start']);
    gates.later.resolve();
    await expect(Promise.all([small, large, later])).resolves.toEqual(['small', 'large', 'later']);
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('lets an aborted large waiter release the queue behind it', async () => {
    const controller = new LuarisRustAdmissionController({ maxConcurrency: 2, maxQueue: 4, exclusiveSourceBytes: 100 });
    const runningGate = deferred();
    const abortController = new AbortController();
    const running = controller.run(undefined, async () => { await runningGate.promise; return 'running'; }, 1);
    const large = controller.run(abortController.signal, async () => 'large', 500);
    const small = controller.run(undefined, async () => 'small', 1);

    await waitForAdmission(controller, { active: 1, queued: 2 });
    abortController.abort();
    await expect(large).rejects.toMatchObject({ code: 'aborted' });
    await expect(small).resolves.toBe('small');
    runningGate.resolve();
    await expect(running).resolves.toBe('running');
    expect(controller.snapshot()).toMatchObject({ active: 0, queued: 0 });
  });

  it('uses conservative defaults and rejects values beyond hard caps', () => {
    expect(readLuarisRustAdmissionLimits({})).toEqual({
      maxConcurrency: LUARIS_RUST_DEFAULT_MAX_CONCURRENCY,
      maxQueue: LUARIS_RUST_DEFAULT_MAX_QUEUE,
      exclusiveSourceBytes: LUARIS_RUST_DEFAULT_EXCLUSIVE_SOURCE_BYTES
    });
    expect(readLuarisRustAdmissionLimits({
      LUARIS_CLI_MAX_CONCURRENCY: '2',
      LUARIS_CLI_MAX_QUEUE: '32',
      LUARIS_CLI_EXCLUSIVE_SOURCE_BYTES: '65536'
    })).toEqual({ maxConcurrency: 2, maxQueue: 32, exclusiveSourceBytes: 65536 });

    for (const env of [
      { LUARIS_CLI_MAX_CONCURRENCY: '3' },
      { LUARIS_CLI_MAX_CONCURRENCY: '1.5' },
      { LUARIS_CLI_MAX_QUEUE: '33' },
      { LUARIS_CLI_MAX_QUEUE: '-1' },
      { LUARIS_CLI_EXCLUSIVE_SOURCE_BYTES: '0' }
    ]) {
      expect(() => readLuarisRustAdmissionLimits(env)).toThrowError(
        expect.objectContaining({ code: 'invalid_admission_config' })
      );
    }
  });
});
