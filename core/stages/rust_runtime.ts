import { isVmFamily, type VmFamily } from '../vm_families.js';
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync,
  createReadStream,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type {
  LuarisRustBuildConfig,
  LuarisRustPipelineConfig,
  LuarisRustRequest
} from '../rust_config.js';
import {
  LUARIS_RUST_PROTOCOL_VERSION,
  luarisRustCoreBuildConfig
} from '../rust_config.js';

export const LUARIS_RUST_MAX_SOURCE_BYTES = 12 * 1024 * 1024;
export const LUARIS_RUST_MAX_REQUEST_BYTES = 80 * 1024 * 1024;
export const LUARIS_RUST_MAX_RESPONSE_BYTES = 192 * 1024 * 1024;
export const LUARIS_RUST_MAX_STDERR_BYTES = 64 * 1024;
export const LUARIS_RUST_DEFAULT_TIMEOUT_MS = 500_000;
/** Ceiling for an explicit per-build timeout (background jobs). Interactive
 * builds keep the 500s default; this only bounds callers that opt into more. */
export const LUARIS_RUST_MAX_TIMEOUT_MS = 20 * 60_000;
export const LUARIS_RUST_DEFAULT_MAX_CONCURRENCY = 1;
export const LUARIS_RUST_MAX_CONCURRENCY_LIMIT = 2;
export const LUARIS_RUST_DEFAULT_MAX_QUEUE = 8;
export const LUARIS_RUST_MAX_QUEUE_LIMIT = 32;
/** A 20k-line build peaks near 4 GiB, about 6 KiB per source byte, so two
 * builds above this size cannot share the 6 GiB VM. They run alone. */
export const LUARIS_RUST_DEFAULT_EXCLUSIVE_SOURCE_BYTES = 256 * 1024;

export type LuarisRustErrorCode =
  | 'binary_not_found'
  | 'binary_snapshot_failed'
  | 'invalid_binary_path'
  | 'source_too_large'
  | 'request_too_large'
  | 'spawn_failed'
  | 'timeout'
  | 'aborted'
  | 'queue_full'
  | 'invalid_admission_config'
  | 'response_too_large'
  | 'stderr_too_large'
  | 'protocol_error'
  | 'process_failed'
  | 'invalid_request'
  | 'protocol_mismatch'
  | 'unsupported_config'
  | 'parse_error'
  | 'generation_error'
  | 'output_too_large'
  | 'input_error'
  | 'internal_error';

export class LuarisRustStageError extends Error {
  readonly code: LuarisRustErrorCode;
  readonly path?: string;
  readonly exitCode?: number;

  constructor(code: LuarisRustErrorCode, message: string, options: { path?: string; exitCode?: number; cause?: unknown } = {}) {
    super(message, { cause: options.cause });
    this.name = 'LuarisRustStageError';
    this.code = code;
    this.path = options.path;
    this.exitCode = options.exitCode;
  }
}

export interface LuarisRustStageMetrics {
  pre: number;
  core: number;
  post: number;
}

export interface LuarisRustBuildMetrics {
  inputBytes: number;
  preBytes: number;
  coreBytes: number;
  outputBytes: number;
  stageMs: LuarisRustStageMetrics;
  completedCorePasses?: string[];
  skippedCorePasses?: string[];
  startupVmFamilies?: VmFamily[];
  appliedCompatFlags: string[];
  hardcodedGlobalCount: number;
  payloadPackCount: number;
  loaderLayers: number;
  loaderPacked: boolean;
  loaderCodec: 'none' | 'lz' | 'lzma' | 'deflate';
  loaderRawBytes: number;
  loaderCompressedBytes: number;
  loaderEncodedBytes: number;
  loaderTokenized: boolean;
  loaderNumberPacked: boolean;
  bloatBytes: number;
  decoyFacadeBytes: number;
}

export interface LuarisRustBuildResult {
  output: string;
  metrics: LuarisRustBuildMetrics;
  warnings: string[];
}

interface LuarisRustSuccess extends LuarisRustBuildResult {
  protocolVersion: number;
  ok: true;
}

interface LuarisRustFailure {
  protocolVersion: number;
  ok: false;
  error: {
    code: string;
    message: string;
    path?: string;
  };
}

export interface LuarisRustStageInput {
  source: string;
  config: LuarisRustPipelineConfig;
  signal?: AbortSignal;
  /** Test-only/process-supervision override. Production resolves LUARIS_CLI_PATH. */
  binaryPath?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export interface LuarisRustBuildInput extends LuarisRustStageInput {
  build: LuarisRustBuildConfig;
  onProgress?: (event: LuarisNativeProgress) => void;
}

export const LUARIS_NATIVE_STAGES = ['macros', 'core', 'wrap'] as const;
export type LuarisNativeStage = typeof LUARIS_NATIVE_STAGES[number];
export type LuarisNativeProgress =
  | { stage: LuarisNativeStage; status: 'start' }
  | { stage: LuarisNativeStage; status: 'done'; ms: number };

const nativeProgressMarkers = LUARIS_NATIVE_STAGES.flatMap(stage => [
  { stage, status: 'start' as const, prefix: Buffer.from(`LUARIS_STAGE ${stage} start`) },
  { stage, status: 'done' as const, prefix: Buffer.from(`LUARIS_STAGE ${stage} done `) }
]);

// Match only ordered, allowlisted ASCII lines. Never keep or decode diagnostic bytes.
export function createNativeProgressReader(emit: (event: LuarisNativeProgress) => void): (chunk: Buffer) => void {
  let next = 0;
  let matched = 0;
  let duration = 0;
  let digits = 0;
  let discard = false;
  return chunk => {
    for (const byte of chunk) {
      const marker = nativeProgressMarkers[next];
      if (!marker) return;
      if (byte === 10) {
        if (!discard && matched === marker.prefix.length && (marker.status === 'start' || digits > 0)) {
          next++;
          emit(marker.status === 'start'
            ? { stage: marker.stage, status: 'start' }
            : { stage: marker.stage, status: 'done', ms: duration });
        }
        matched = duration = digits = 0;
        discard = false;
      } else if (!discard) {
        if (matched < marker.prefix.length) {
          discard = byte !== marker.prefix[matched++];
        } else if (marker.status === 'done' && digits < 9 && byte >= 48 && byte <= 57) {
          digits++;
          duration = duration * 10 + byte - 48;
        } else {
          discard = true;
        }
      }
    }
  };
}

export interface LuarisRustAdmissionLimits {
  maxConcurrency: number;
  maxQueue: number;
  /** Builds with at least this many UTF-8 source bytes hold every permit. */
  exclusiveSourceBytes?: number;
}

export interface LuarisRustAdmissionSnapshot extends LuarisRustAdmissionLimits {
  /** Permits in use; an exclusive build holds all of them. */
  active: number;
  queued: number;
}

interface LuarisRustAdmissionWaiter {
  permits: number;
  signal?: AbortSignal;
  resolve: (release: () => void) => void;
  reject: (error: LuarisRustStageError) => void;
  abort?: () => void;
}

function admissionError(code: 'aborted' | 'queue_full', message: string): LuarisRustStageError {
  return new LuarisRustStageError(code, message);
}

function strictAdmissionInt(
  name: string,
  value: string | undefined,
  fallback: number,
  min: number,
  max: number
): number {
  if (value === undefined || value.trim() === '') return fallback;
  if (!/^(0|[1-9]\d*)$/.test(value)) {
    throw new LuarisRustStageError(
      'invalid_admission_config',
      `${name} must be an integer from ${min} to ${max}`
    );
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new LuarisRustStageError(
      'invalid_admission_config',
      `${name} must be an integer from ${min} to ${max}`
    );
  }
  return parsed;
}

export function readLuarisRustAdmissionLimits(
  env: NodeJS.ProcessEnv = process.env
): LuarisRustAdmissionLimits {
  return {
    maxConcurrency: strictAdmissionInt(
      'LUARIS_CLI_MAX_CONCURRENCY',
      env.LUARIS_CLI_MAX_CONCURRENCY,
      LUARIS_RUST_DEFAULT_MAX_CONCURRENCY,
      1,
      LUARIS_RUST_MAX_CONCURRENCY_LIMIT
    ),
    maxQueue: strictAdmissionInt(
      'LUARIS_CLI_MAX_QUEUE',
      env.LUARIS_CLI_MAX_QUEUE,
      LUARIS_RUST_DEFAULT_MAX_QUEUE,
      0,
      LUARIS_RUST_MAX_QUEUE_LIMIT
    ),
    exclusiveSourceBytes: strictAdmissionInt(
      'LUARIS_CLI_EXCLUSIVE_SOURCE_BYTES',
      env.LUARIS_CLI_EXCLUSIVE_SOURCE_BYTES,
      LUARIS_RUST_DEFAULT_EXCLUSIVE_SOURCE_BYTES,
      1,
      LUARIS_RUST_MAX_SOURCE_BYTES
    )
  };
}

/**
 * Process-wide admission control for memory-heavy Rust workers. The queue is
 * strict FIFO, bounded, and removes aborted waiters before they consume a
 * permit. A large source holds every permit, so it never shares memory with
 * another build; queued work behind it waits rather than overtaking it.
 * `run()` owns permit release so callers cannot leak capacity.
 */
export class LuarisRustAdmissionController {
  private active = 0;
  private readonly waiters: LuarisRustAdmissionWaiter[] = [];
  readonly maxConcurrency: number;
  readonly maxQueue: number;
  readonly exclusiveSourceBytes: number;

  constructor(limits: LuarisRustAdmissionLimits) {
    this.maxConcurrency = strictAdmissionInt(
      'maxConcurrency', String(limits.maxConcurrency),
      LUARIS_RUST_DEFAULT_MAX_CONCURRENCY, 1, LUARIS_RUST_MAX_CONCURRENCY_LIMIT
    );
    this.maxQueue = strictAdmissionInt(
      'maxQueue', String(limits.maxQueue),
      LUARIS_RUST_DEFAULT_MAX_QUEUE, 0, LUARIS_RUST_MAX_QUEUE_LIMIT
    );
    this.exclusiveSourceBytes = strictAdmissionInt(
      'exclusiveSourceBytes', limits.exclusiveSourceBytes === undefined ? undefined : String(limits.exclusiveSourceBytes),
      LUARIS_RUST_DEFAULT_EXCLUSIVE_SOURCE_BYTES, 1, LUARIS_RUST_MAX_SOURCE_BYTES
    );
  }

  snapshot(): LuarisRustAdmissionSnapshot {
    return {
      active: this.active,
      queued: this.waiters.length,
      maxConcurrency: this.maxConcurrency,
      maxQueue: this.maxQueue,
      exclusiveSourceBytes: this.exclusiveSourceBytes
    };
  }

  /** `sourceBytes` sizes the build's memory; unknown work counts as small. */
  async run<T>(signal: AbortSignal | undefined, work: () => Promise<T>, sourceBytes = 0): Promise<T> {
    const permits = sourceBytes >= this.exclusiveSourceBytes ? this.maxConcurrency : 1;
    const release = await this.acquire(permits, signal);
    try {
      if (signal?.aborted) {
        throw admissionError('aborted', 'Luaris Rust request was aborted');
      }
      return await work();
    } finally {
      release();
    }
  }

  private acquire(permits: number, signal?: AbortSignal): Promise<() => void> {
    if (signal?.aborted) {
      return Promise.reject(admissionError('aborted', 'Luaris Rust request was aborted'));
    }
    if (this.active + permits <= this.maxConcurrency && this.waiters.length === 0) {
      this.active += permits;
      return Promise.resolve(this.releaseOnce(permits));
    }
    if (this.waiters.length >= this.maxQueue) {
      return Promise.reject(admissionError(
        'queue_full',
        'Luaris Rust is at capacity and its queue is full; try again shortly'
      ));
    }

    return new Promise<() => void>((resolve, reject) => {
      const waiter: LuarisRustAdmissionWaiter = { permits, signal, resolve, reject };
      if (signal) {
        waiter.abort = () => {
          const index = this.waiters.indexOf(waiter);
          if (index < 0) return;
          this.waiters.splice(index, 1);
          signal.removeEventListener('abort', waiter.abort!);
          reject(admissionError('aborted', 'Luaris Rust request was aborted'));
          this.drain();
        };
      }
      this.waiters.push(waiter);
      if (waiter.abort) {
        signal!.addEventListener('abort', waiter.abort, { once: true });
        // AbortSignal does not replay an abort to listeners added after the
        // transition, so close the check/listener race explicitly.
        if (signal!.aborted) waiter.abort();
      }
    });
  }

  private releaseOnce(permits: number): () => void {
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active -= permits;
      this.drain();
    };
  }

  private drain(): void {
    while (this.waiters.length > 0) {
      const waiter = this.waiters[0]!;
      // Strict FIFO: the head waits for its permits; nothing overtakes it.
      if (!waiter.signal?.aborted && this.active + waiter.permits > this.maxConcurrency) return;
      this.waiters.shift();
      if (waiter.abort) waiter.signal!.removeEventListener('abort', waiter.abort);
      if (waiter.signal?.aborted) {
        waiter.reject(admissionError('aborted', 'Luaris Rust request was aborted'));
        continue;
      }
      this.active += waiter.permits;
      waiter.resolve(this.releaseOnce(waiter.permits));
    }
  }
}

let globalAdmissionController: LuarisRustAdmissionController | undefined;

function luarisRustAdmissionController(): LuarisRustAdmissionController {
  // Resolve lazily so server/.env has been loaded before the first build. The
  // limits then remain stable for the process lifetime; changing them requires
  // the same supervised restart as any other engine setting.
  globalAdmissionController ??= new LuarisRustAdmissionController(readLuarisRustAdmissionLimits());
  return globalAdmissionController;
}

/** Historical pipeline modules have their own module-local worker gate. Route
 * them through the current process gate as well so versioned releases cannot
 * multiply the configured concurrency or queue budget. */
export function withLuarisRustAdmission<T>(signal: AbortSignal | undefined, work: () => Promise<T>, source = ''): Promise<T> {
  return luarisRustAdmissionController().run(signal,work,Buffer.byteLength(source,'utf8'));
}

function boundedInt(value: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(value ?? '', 10);
  return Number.isFinite(parsed) ? Math.max(min, Math.min(max, parsed)) : fallback;
}

function binaryName(): string {
  return process.platform === 'win32' ? 'luaris.exe' : 'luaris';
}

/** Resolve only absolute, existing files. No PATH lookup or shell is involved. */
export function resolveLuarisRustBinary(override?: string): string {
  const configured = override ?? process.env.LUARIS_CLI_PATH;
  if (configured) {
    if (!path.isAbsolute(configured)) {
      throw new LuarisRustStageError('invalid_binary_path', 'LUARIS_CLI_PATH must be absolute');
    }
    try {
      const resolved = realpathSync(configured);
      if (!statSync(resolved).isFile()) throw new Error('not a file');
      return resolved;
    } catch (cause) {
      throw new LuarisRustStageError('binary_not_found', 'the configured Luaris Rust binary is unavailable', { cause });
    }
  }

  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const name = binaryName();
  const candidates = [
    // Source tree: <repo>/core/stages/rust_runtime.ts.
    path.resolve(moduleDir, '..', '..', 'engine', 'target', 'release', name),
    // Compiled server: <repo>/server/dist/core/stages/rust_runtime.js.
    path.resolve(moduleDir, '..', '..', '..', '..', 'engine', 'target', 'release', name)
  ];
  for (const candidate of candidates) {
    try {
      if (existsSync(candidate) && statSync(candidate).isFile()) return realpathSync(candidate);
    } catch {
      // Continue through deterministic in-repo candidates.
    }
  }
  throw new LuarisRustStageError('binary_not_found', 'the Luaris Rust release binary is unavailable');
}

function sha256(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

const pinnedLuarisRustDigests = new Map<string, string>();

function readOnlyMode(mode: number): number {
  return (mode & 0o777) & ~0o222;
}

function registerPinnedLuarisRustBinary(binaryPath: string, digest: string): string {
  const resolved = realpathSync(binaryPath);
  pinnedLuarisRustDigests.set(resolved, digest);
  return resolved;
}

async function verifyPinnedLuarisRustBinary(binaryPath: string, signal?: AbortSignal): Promise<void> {
  const expectedDigest = pinnedLuarisRustDigests.get(binaryPath);
  if (!expectedDigest) return;

  try {
    const resolved = realpathSync(binaryPath);
    const binaryStat = statSync(resolved);
    if (resolved !== binaryPath || !binaryStat.isFile()) throw new Error('snapshot path changed');
    if ((binaryStat.mode & 0o222) !== 0) throw new Error('snapshot is writable');
    const digest = createHash('sha256');
    for await (const chunk of createReadStream(resolved, { signal, highWaterMark: 1024 * 1024 })) digest.update(chunk);
    if (digest.digest('hex') !== expectedDigest) throw new Error('snapshot hash mismatch');
    const checkedStat = statSync(binaryPath);
    if (checkedStat.dev !== binaryStat.dev || checkedStat.ino !== binaryStat.ino || checkedStat.mode !== binaryStat.mode ||
      checkedStat.size !== binaryStat.size || checkedStat.ctimeMs !== binaryStat.ctimeMs || checkedStat.mtimeMs !== binaryStat.mtimeMs) {
      throw new Error('snapshot changed while verifying');
    }
  } catch (cause) {
    if (signal?.aborted) throw new LuarisRustStageError('aborted', 'Luaris Rust request was aborted');
    throw new LuarisRustStageError(
      'binary_snapshot_failed',
      'the pinned Luaris Rust binary changed before execution',
      { cause }
    );
  }
}

/**
 * Publish an immutable, content-addressed copy of a validated engine binary.
 * The server build may replace engine/target/release/luaris while the previous
 * process is draining. Spawning that mutable path would let one Node process
 * observe two Rust protocol versions. Each process therefore runs only this
 * startup snapshot for its entire lifetime.
 */
export function snapshotLuarisRustBinary(
  sourcePath: string,
  snapshotRoot = path.join(tmpdir(), 'luaris-rust-runtime')
): string {
  let temporaryPath: string | undefined;
  try {
    const source = realpathSync(sourcePath);
    const sourceStat = statSync(source);
    if (!sourceStat.isFile()) throw new Error('not a file');
    const bytes = readFileSync(source);
    if (bytes.length === 0) throw new Error('empty binary');
    const digest = sha256(bytes);
    const mode = readOnlyMode(sourceStat.mode);
    const directory = path.join(snapshotRoot, digest);
    const destination = path.join(directory, binaryName());
    mkdirSync(directory, { recursive: true, mode: 0o700 });

    if (existsSync(destination)) {
      const existing = readFileSync(destination);
      if (sha256(existing) !== digest) throw new Error('snapshot hash mismatch');
      if ((statSync(destination).mode & 0o777) !== mode) chmodSync(destination, mode);
      return registerPinnedLuarisRustBinary(destination, digest);
    }

    temporaryPath = `${destination}.${process.pid}.${randomUUID()}.tmp`;
    writeFileSync(temporaryPath, bytes, {
      flag: 'wx',
      mode: sourceStat.mode & 0o777
    });
    if (sha256(readFileSync(temporaryPath)) !== digest) {
      throw new Error('temporary snapshot hash mismatch');
    }
    chmodSync(temporaryPath, mode);

    try {
      renameSync(temporaryPath, destination);
      temporaryPath = undefined;
    } catch (cause) {
      // Another process may have published the same content-addressed file.
      if (!existsSync(destination) || sha256(readFileSync(destination)) !== digest) throw cause;
    }
    if ((statSync(destination).mode & 0o777) !== mode) chmodSync(destination, mode);
    return registerPinnedLuarisRustBinary(destination, digest);
  } catch (cause) {
    throw new LuarisRustStageError(
      'binary_snapshot_failed',
      'the Luaris Rust binary could not be pinned for this server process',
      { cause }
    );
  } finally {
    if (temporaryPath && existsSync(temporaryPath)) {
      try { unlinkSync(temporaryPath); } catch { /* best-effort temporary cleanup */ }
    }
  }
}

let processPinnedLuarisRustBinary: string | undefined;

export function resolveProcessLuarisRustBinary(): string {
  processPinnedLuarisRustBinary ??= snapshotLuarisRustBinary(resolveLuarisRustBinary());
  return processPinnedLuarisRustBinary;
}

export async function resolveVerifiedProcessLuarisRustBinary(signal?: AbortSignal): Promise<string> {
  const binary = resolveProcessLuarisRustBinary();
  await verifyPinnedLuarisRustBinary(binary, signal);
  return binary;
}

export function luarisRustChildEnvironment(): NodeJS.ProcessEnv {
  const allowed = [
    'SystemRoot', 'WINDIR', 'TEMP', 'TMP', 'TMPDIR',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ'
  ];
  const env: NodeJS.ProcessEnv = { RUST_BACKTRACE: '0' };
  for (const key of allowed) {
    const value = process.env[key];
    if (value !== undefined) env[key] = value;
  }
  return env;
}

let deliveryRuntime: string | undefined;
/** Fetch the native-owned Luau verifier from the same immutable engine as builds. */
export function luarisDeliveryRuntime(): string {
  if (deliveryRuntime !== undefined) return deliveryRuntime;
  const result = spawnSync(resolveProcessLuarisRustBinary(), ['--delivery-runtime'], {
    encoding: 'utf8', timeout: 15_000, maxBuffer: 512 * 1024,
    windowsHide: true, env: luarisRustChildEnvironment()
  });
  if (result.error || result.status !== 0 || !result.stdout.startsWith('--[=[') || !result.stdout.includes('return ')) {
    throw new LuarisRustStageError('protocol_error', 'Native delivery verification runtime is unavailable');
  }
  return deliveryRuntime = result.stdout;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isNonNegativeFinite(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function parseMetrics(value: unknown): LuarisRustBuildMetrics | undefined {
  if (!isRecord(value)) return undefined;
  const reportsPasses = Object.hasOwn(value, 'completedCorePasses');
  const reportsSkips = Object.hasOwn(value, 'skippedCorePasses');
  if (reportsSkips && (!reportsPasses || !Array.isArray(value.skippedCorePasses) || value.skippedCorePasses.length > 256
    || !value.skippedCorePasses.every(reason => typeof reason === 'string' && reason.length > 0 && reason.length <= 256))) return undefined;
  if (reportsPasses && (!Array.isArray(value.completedCorePasses) || value.completedCorePasses.length > 256
    || !value.completedCorePasses.every(pass => typeof pass === 'string' && /^[a-z][a-z0-9_]{0,63}$/.test(pass))
    || !Array.isArray(value.startupVmFamilies) || !value.startupVmFamilies.every(isVmFamily)
    || new Set(value.startupVmFamilies).size !== value.startupVmFamilies.length)) return undefined;
  if (!hasExactKeys(value, [
    ...(reportsPasses ? ['completedCorePasses', 'startupVmFamilies'] : []),
    ...(reportsSkips ? ['skippedCorePasses'] : []),
    'inputBytes', 'preBytes', 'coreBytes', 'outputBytes', 'stageMs',
    'appliedCompatFlags', 'hardcodedGlobalCount', 'payloadPackCount',
    'loaderLayers', 'loaderPacked', 'loaderCodec', 'loaderRawBytes',
    'loaderCompressedBytes', 'loaderEncodedBytes', 'loaderTokenized',
    'loaderNumberPacked', 'bloatBytes', 'decoyFacadeBytes'
  ])) return undefined;

  const integerFields = [
    'inputBytes', 'preBytes', 'coreBytes', 'outputBytes', 'hardcodedGlobalCount',
    'payloadPackCount', 'loaderLayers', 'loaderRawBytes', 'loaderCompressedBytes',
    'loaderEncodedBytes', 'bloatBytes', 'decoyFacadeBytes'
  ] as const;
  if (integerFields.some(field => !isNonNegativeInteger(value[field]))) return undefined;
  if ((value.loaderLayers as number) > 3) return undefined;
  if (
    typeof value.loaderPacked !== 'boolean'
    || typeof value.loaderTokenized !== 'boolean'
    || typeof value.loaderNumberPacked !== 'boolean'
    || !['none', 'lz', 'lzma', 'deflate'].includes(String(value.loaderCodec))
    || !Array.isArray(value.appliedCompatFlags)
    || !value.appliedCompatFlags.every(flag => typeof flag === 'string')
  ) return undefined;

  const stageMs = value.stageMs;
  if (
    !isRecord(stageMs)
    || !hasExactKeys(stageMs, ['pre', 'core', 'post'])
    || !isNonNegativeFinite(stageMs.pre)
    || !isNonNegativeFinite(stageMs.core)
    || !isNonNegativeFinite(stageMs.post)
  ) return undefined;

  return value as unknown as LuarisRustBuildMetrics;
}

export function parseLuarisRustResponse(bytes: Buffer, exitCode: number | null, signal: NodeJS.Signals | null = null): LuarisRustBuildResult {
  if (signal) {
    throw new LuarisRustStageError('process_failed', `The Luaris Rust engine was terminated (${signal}) before returning a response`, {
      exitCode: exitCode ?? undefined
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    throw new LuarisRustStageError('protocol_error', 'Luaris Rust returned an invalid response', {
      exitCode: exitCode ?? undefined
    });
  }
  if (!isRecord(parsed)) {
    throw new LuarisRustStageError('protocol_error', 'Luaris Rust returned an invalid response object', {
      exitCode: exitCode ?? undefined
    });
  }
  if (parsed.protocolVersion !== LUARIS_RUST_PROTOCOL_VERSION) {
    const received = typeof parsed.protocolVersion === 'number' && Number.isSafeInteger(parsed.protocolVersion)
      ? String(parsed.protocolVersion)
      : 'missing or invalid';
    throw new LuarisRustStageError(
      'protocol_mismatch',
      `Luaris Rust protocol mismatch (expected ${LUARIS_RUST_PROTOCOL_VERSION}, received ${received})`,
      { exitCode: exitCode ?? undefined }
    );
  }
  if (typeof parsed.ok !== 'boolean') {
    throw new LuarisRustStageError('protocol_error', 'Luaris Rust returned a response without a valid status', {
      exitCode: exitCode ?? undefined
    });
  }
  if (parsed.ok === true) {
    const success = parsed as unknown as LuarisRustSuccess;
    const metrics = parseMetrics(success.metrics);
    if (
      exitCode !== 0
      || !hasExactKeys(parsed, ['protocolVersion', 'ok', 'output', 'metrics', 'warnings'])
      || typeof success.output !== 'string'
      || !metrics
      || !Array.isArray(success.warnings)
      || !success.warnings.every(warning => typeof warning === 'string')
      || metrics.outputBytes !== Buffer.byteLength(success.output, 'utf8')
    ) {
      throw new LuarisRustStageError('protocol_error', 'Luaris Rust returned an inconsistent success response', {
        exitCode: exitCode ?? undefined
      });
    }
    return { output: success.output, metrics, warnings: [...success.warnings] };
  }

  const failure = parsed as unknown as LuarisRustFailure;
  if (
    exitCode === 0
    || !hasExactKeys(parsed, ['protocolVersion', 'ok', 'error'])
    || !isRecord(failure.error)
    || !Object.keys(failure.error).every(key => ['code', 'message', 'path'].includes(key))
    || !Object.prototype.hasOwnProperty.call(failure.error, 'code')
    || !Object.prototype.hasOwnProperty.call(failure.error, 'message')
    || typeof failure.error.code !== 'string'
    || typeof failure.error.message !== 'string'
    || (failure.error.path !== undefined && failure.error.path !== null && typeof failure.error.path !== 'string')
  ) {
    throw new LuarisRustStageError('protocol_error', 'Luaris Rust returned an invalid error response', {
      exitCode: exitCode ?? undefined
    });
  }
  const allowedCodes = new Set<LuarisRustErrorCode>([
    'invalid_request', 'protocol_mismatch', 'unsupported_config', 'parse_error',
    'generation_error', 'source_too_large', 'request_too_large', 'output_too_large',
    'input_error', 'internal_error'
  ]);
  const remoteCode: LuarisRustErrorCode = ['invalid_macro', 'invalid_goto', 'incompatible_options', 'unsupported_finalizer'].includes(failure.error.code)
    ? 'input_error'
    : allowedCodes.has(failure.error.code as LuarisRustErrorCode)
      ? failure.error.code as LuarisRustErrorCode
      : 'process_failed';
  throw new LuarisRustStageError(remoteCode, failure.error.message.slice(0, 512), {
    path: typeof failure.error.path === 'string' ? failure.error.path.slice(0, 256) : undefined,
    exitCode: exitCode ?? undefined
  });
}

function terminate(child: ChildProcessWithoutNullStreams): void {
  child.stdin.destroy();
  child.stdout.destroy();
  child.stderr.destroy();
  if (!child.killed) child.kill();
}

async function runLuarisRustProcess(input: {
  requestBytes: Buffer;
  binary: string;
  signal?: AbortSignal;
  timeoutMs: number;
  maxResponseBytes: number;
  onProgress?: (event: LuarisNativeProgress) => void;
}): Promise<LuarisRustBuildResult> {
  await verifyPinnedLuarisRustBinary(input.binary, input.signal);
  if (input.signal?.aborted) throw new LuarisRustStageError('aborted', 'Luaris Rust request was aborted');
  return new Promise<LuarisRustBuildResult>((resolve, reject) => {
    let child: ChildProcessWithoutNullStreams;
    try {
      const env = luarisRustChildEnvironment();
      if (input.onProgress) env.LUARIS_STAGE_PROGRESS = '1';
      child = spawn(input.binary, ['--json-stdio'], {
        cwd: path.dirname(input.binary),
        env,
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe']
      });
    } catch (cause) {
      reject(cause instanceof LuarisRustStageError
        ? cause
        : new LuarisRustStageError('spawn_failed', 'could not start the Luaris Rust engine', { cause }));
      return;
    }

    const stdout: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const progress = input.onProgress && createNativeProgressReader(input.onProgress);
    let terminalError: LuarisRustStageError | undefined;
    let settled = false;

    const finish = (error?: LuarisRustStageError, output?: LuarisRustBuildResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      input.signal?.removeEventListener('abort', abort);
      if (error) reject(error);
      else resolve(output!);
    };
    const failAndStop = (error: LuarisRustStageError) => {
      if (terminalError) return;
      terminalError = error;
      terminate(child);
    };
    const abort = () => failAndStop(new LuarisRustStageError('aborted', 'Luaris Rust request was aborted'));
    const timeout = setTimeout(() => {
      failAndStop(new LuarisRustStageError('timeout', `The engine ran past its ${Math.round(input.timeoutMs / 1000)}s time limit. Very large scripts at high protection can exceed it — lower the protection level, turn on Performance Mode, or split the project into a Tree build.`));
    }, input.timeoutMs);
    timeout.unref();

    if (input.signal?.aborted) abort();
    else input.signal?.addEventListener('abort', abort, { once: true });

    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > input.maxResponseBytes) {
        failAndStop(new LuarisRustStageError('response_too_large', 'Luaris Rust response exceeded its configured limit'));
        return;
      }
      stdout.push(chunk);
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderrBytes += chunk.length;
      if (stderrBytes > LUARIS_RUST_MAX_STDERR_BYTES) {
        failAndStop(new LuarisRustStageError('stderr_too_large', 'Luaris Rust diagnostic output exceeded its limit'));
      } else if (!terminalError && progress) {
        try {
          progress(chunk);
        } catch (cause) {
          failAndStop(new LuarisRustStageError('process_failed', 'Luaris Rust progress handling failed', { cause }));
        }
      }
      // Deliberately do not retain or surface stderr: customer source/config
      // must never be copied into server errors or logs.
    });
    child.once('error', cause => {
      finish(new LuarisRustStageError('spawn_failed', 'the Luaris Rust process failed to start', { cause }));
    });
    child.once('close', (exitCode, signal) => {
      if (terminalError) {
        finish(terminalError);
        return;
      }
      try {
        finish(undefined, parseLuarisRustResponse(Buffer.concat(stdout, stdoutBytes), exitCode, signal));
      } catch (error) {
        finish(error instanceof LuarisRustStageError
          ? error
          : new LuarisRustStageError('protocol_error', 'Luaris Rust response handling failed', { cause: error }));
      }
    });
    child.stdin.once('error', cause => {
      // A config rejection can close stdin after reading the complete request;
      // only treat an early pipe error as terminal while the child is active.
      if (child.exitCode === null && !terminalError) {
        failAndStop(new LuarisRustStageError('process_failed', 'could not send the request to Luaris Rust', { cause }));
      }
    });
    child.stdin.end(input.requestBytes);
  });
}

export function checkLuarisBuildInput(source: string, signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new LuarisRustStageError('aborted', 'Luaris Rust request was aborted');
  }
  // Each UTF-16 code unit encodes to at most three UTF-8 bytes.
  if (source.length > LUARIS_RUST_MAX_SOURCE_BYTES ||
      (source.length * 3 > LUARIS_RUST_MAX_SOURCE_BYTES && Buffer.byteLength(source) > LUARIS_RUST_MAX_SOURCE_BYTES)) {
    throw new LuarisRustStageError('source_too_large', 'source exceeds the 12 MiB Rust engine limit', { path: 'source' });
  }
}

export async function runLuarisRustBuild(input: LuarisRustBuildInput): Promise<LuarisRustBuildResult> {
  checkLuarisBuildInput(input.source, input.signal);
  // Explicit paths are test/supervisor overrides. Production always uses the
  // immutable process snapshot created by the startup protocol probe.
  const binary = input.binaryPath
    ? resolveLuarisRustBinary(input.binaryPath)
    : resolveProcessLuarisRustBinary();
  // Interactive builds default to 500s. Background callers (e.g. evergreen
  // rebuilds of large managed bundles) may pass an explicit timeoutMs up to the
  // 20-minute ceiling; the cap guards the worker against a runaway build.
  const configuredTimeout = input.timeoutMs ?? boundedInt(
      process.env.LUARIS_CLI_TIMEOUT_MS,
      LUARIS_RUST_DEFAULT_TIMEOUT_MS,
      1_000,
      LUARIS_RUST_MAX_TIMEOUT_MS
    );
  const timeoutMs = Number.isFinite(configuredTimeout)
    ? Math.max(1, Math.min(LUARIS_RUST_MAX_TIMEOUT_MS, Math.trunc(configuredTimeout)))
    : LUARIS_RUST_DEFAULT_TIMEOUT_MS;
  const configuredResponseBytes = input.maxResponseBytes ?? LUARIS_RUST_MAX_RESPONSE_BYTES;
  const maxResponseBytes = Number.isFinite(configuredResponseBytes)
    ? Math.max(1, Math.min(LUARIS_RUST_MAX_RESPONSE_BYTES, Math.trunc(configuredResponseBytes)))
    : LUARIS_RUST_MAX_RESPONSE_BYTES;

  return luarisRustAdmissionController().run(input.signal, () => {
    const request: LuarisRustRequest = {
      protocolVersion: LUARIS_RUST_PROTOCOL_VERSION,
      source: input.source,
      config: input.config,
      build: input.build
    };
    const requestBytes = Buffer.from(JSON.stringify(request), 'utf8');
    if (requestBytes.length > LUARIS_RUST_MAX_REQUEST_BYTES) {
      throw new LuarisRustStageError('request_too_large', 'Luaris Rust request exceeds the 80 MiB limit');
    }
    return runLuarisRustProcess({
      requestBytes,
      binary,
      signal: input.signal,
      timeoutMs,
      maxResponseBytes,
      onProgress: input.onProgress
    });
  }, Buffer.byteLength(input.source, 'utf8'));
}

/**
 * Backward-compatible focused core runner. It intentionally requests the
 * native core-only mode; production must call `runLuarisRustBuild` with an
 * explicit full build config.
 */
export async function runLuarisRustStage(input: LuarisRustStageInput): Promise<string> {
  const result = await runLuarisRustBuild({
    ...input,
    build: luarisRustCoreBuildConfig()
  });
  return result.output;
}
