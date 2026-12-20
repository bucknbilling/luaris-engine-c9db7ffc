import { describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildLuarisPlan,
  defaultLuarisOptions,
  type LuarisOptions
} from '../options.js';
import { luarisPlanToRustConfig } from '../rust_config.js';
import { runLuarisRustStage } from './rust_runtime.js';

const LUAU_BIN = process.env.LUARIS_LUAU_BIN || 'luau.exe';
const SENTINEL = 'RUNTIME_GUARD_SENTINEL_987654';

type LuauRun = { status: number | null; stdout: string; stderr: string; timedOut: boolean };

function runLuau(code: string, timeout = 30_000): LuauRun {
  const dir = mkdtempSync(join(tmpdir(), 'luaris-runtime-guard-'));
  const file = join(dir, 'input.luau');
  try {
    writeFileSync(file, code, 'utf8');
    const result = spawnSync(LUAU_BIN, [file], { encoding: 'utf8', timeout, windowsHide: true });
    const errorCode = (result.error as NodeJS.ErrnoException | undefined)?.code;
    if (result.error && errorCode !== 'ETIMEDOUT') throw result.error;
    return {
      status: result.status,
      stdout: (result.stdout || '').replace(/\r\n/g, '\n'),
      stderr: (result.stderr || '').replace(/\r\n/g, '\n'),
      timedOut: errorCode === 'ETIMEDOUT'
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// AntiTamper in isolation (no VM / other passes) so a positive detection is
// unambiguously attributable to the runtime guard.
function antiTamperOnlyOptions(runtimeGuard: boolean): LuarisOptions {
  const options = defaultLuarisOptions();
  options.renameVariables = false;
  for (const key of [
    'splitStrings',
    'encryptStrings',
    'antiExecutor',
    'controlFlow',
    'constantArray',
    'mba',
    'proxifyLocals',
    'addVararg',
    'wrapInFunction',
    'vm'
  ] as const) {
    options[key].enabled = false;
  }
  options.numbersToExpressions.enabled = false;
  options.numbersToExpressions.passes = 0;
  options.antiTamper.enabled = true;
  options.antiTamper.runtimeGuard = runtimeGuard;
  return options;
}

async function build(source: string, options: LuarisOptions, seed: bigint): Promise<string> {
  const plan = buildLuarisPlan({ source, target: 'LuaU', seed, options });
  return runLuarisRustStage({ source, config: luarisPlanToRustConfig(plan, seed) });
}

// A naive dumper/emulator: fakes `game`/`workspace` with a proxy that
// manufactures a callable for every index (so it can intercept our calls) and
// stubs `buffer` with no-op functions. Everything else (bit32, metatables,
// loadstring) stays genuine — the guard must still cross its threshold.
const EMULATOR_PREAMBLE = `
local proxy
proxy = function()
  return setmetatable({}, {
    __index = function() return proxy() end,
    __call = function() return proxy() end,
  })
end
game = proxy()
workspace = proxy()
buffer = {
  fromstring = function() return {} end,
  len = function() return nil end,
  tostring = function() return nil end,
  readu8 = function() return nil end,
  create = function() return {} end,
}
`;

const PAYLOAD = `print("${SENTINEL}")`;

describe('AntiTamper runtime guard', () => {
  it('does not fire in a genuine Luau runtime (anti-tamper only, guard on)', async () => {
    const output = await build(PAYLOAD, antiTamperOnlyOptions(true), 0xC1FE2n);
    const run = runLuau(output);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(SENTINEL);
  });

  it('halts before the payload under an emulator/dumper environment', async () => {
    const output = await build(PAYLOAD, antiTamperOnlyOptions(true), 0xC1FE3n);
    const run = runLuau(EMULATOR_PREAMBLE + '\n' + output);
    // The guard must strike >= threshold and error out before the payload
    // print runs, so the dumper captures nothing.
    expect(run.stdout).not.toContain(SENTINEL);
  });

  it('negative control: with the guard disabled the same emulator runs the payload', async () => {
    const output = await build(PAYLOAD, antiTamperOnlyOptions(false), 0xC1FE4n);
    const run = runLuau(EMULATOR_PREAMBLE + '\n' + output);
    // Proves it was the runtime guard — not the stub environment itself —
    // that blocked the payload above.
    expect(run.stdout).toContain(SENTINEL);
  });
});
