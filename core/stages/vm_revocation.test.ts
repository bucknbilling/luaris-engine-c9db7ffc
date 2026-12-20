import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { LuaFactory } from 'wasmoon';
import {
  buildLuarisPlan,
  defaultLuarisOptions,
  type LuarisOptions
} from '../options.js';
import { luarisPlanToRustConfig } from '../rust_config.js';
import { runLuarisRustStage } from './rust_runtime.js';

const REVOCATION_KEY = '__luaris_vm_revoke_51d8d9';
const REVOCATION_SINK_KEY = '__luaris_vm_revoke_sink_51d8d9';
const LUAU_BIN = process.env.LUARIS_LUAU_BIN || 'luau.exe';

function vmOnlyOptions(): LuarisOptions {
  const options = defaultLuarisOptions();
  options.renameVariables = false;
  for (const key of [
    'splitStrings',
    'encryptStrings',
    'antiTamper',
    'antiExecutor',
    'controlFlow',
    'constantArray',
    'mba',
    'proxifyLocals',
    'addVararg',
    'wrapInFunction'
  ] as const) {
    options[key].enabled = false;
  }
  options.numbersToExpressions.enabled = false;
  options.numbersToExpressions.passes = 0;
  options.vm.enabled = true;
  options.antiEmulation.enabled = false;
  return options;
}

async function buildVm(
  source: string,
  revocationKey?: string,
  revocationSinkKey?: string
): Promise<string> {
  const plan = buildLuarisPlan({
    source,
    target: 'LuaU',
    seed: 0x51d8d9n,
    options: vmOnlyOptions()
  });
  const vm = plan.config.Steps.find((step) => step.Name === 'Vmify');
  if (!vm) throw new Error('expected Vmify step');
  if (revocationKey !== undefined) {
    vm.Settings = { ...vm.Settings, RevocationKey: revocationKey };
  } else {
    vm.Settings = { ...vm.Settings, RevocationKey: '' };
  }
  if (revocationSinkKey !== undefined) {
    vm.Settings = { ...vm.Settings, RevocationSinkKey: revocationSinkKey };
  } else {
    vm.Settings = { ...vm.Settings, RevocationSinkKey: '' };
  }
  return runLuarisRustStage({
    source,
    config: luarisPlanToRustConfig(plan, 0x51d8d9n)
  });
}

async function executeLua(code: string): Promise<unknown> {
  const lua = await new LuaFactory().createEngine();
  try {
    return await lua.doString(code);
  } finally {
    lua.global.close();
  }
}

function runLuau(code: string): { status: number | null; stdout: string; stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), 'luaris-vm-revocation-'));
  const file = join(dir, 'input.luau');
  try {
    writeFileSync(file, code, 'utf8');
    const result = spawnSync(LUAU_BIN, [file], {
      encoding: 'utf8',
      timeout: 30_000,
      windowsHide: true
    });
    if (result.error) throw result.error;
    return {
      status: result.status,
      stdout: (result.stdout || '').replace(/\r\n/g, '\n'),
      stderr: (result.stderr || '').replace(/\r\n/g, '\n')
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function distinctAritySource(count: number): string {
  const statements = Array.from({ length: count }, (_, arity) => {
    const parameters = Array.from({ length: arity }, (_unused, index) => `arg${index + 1}`).join(',');
    return `__luaris_vm_arity_${arity} = function(${parameters}) return ${arity} end`;
  });
  statements.push('print("VM_ARITY_BOUNDARY_OK")');
  return statements.join('\n');
}

const CALLBACK_SOURCE = [
  'local total = 40',
  '_G.__luaris_vm_future = function(delta)',
  '  total = total + delta',
  '  return total',
  'end',
  '_G.__luaris_vm_suspended = function()',
  '  _G.__luaris_vm_entered = true',
  '  coroutine.yield("paused")',
  '  if true then _G.__luaris_vm_continued = true end',
  '  total = total + 1000',
  '  return total',
  'end'
].join('\n');

describe('VM revocation bridge', () => {
  it('adds no VM output changes when its optional key is empty', async () => {
    const omitted = await buildVm('return 42');
    const explicitEmpty = await buildVm('return 42', '');
    expect(explicitEmpty).toBe(omitted);
  }, 30_000);

  it('makes escaped and suspended VM callbacks inert without crashing', async () => {
    const output = await buildVm(CALLBACK_SOURCE, REVOCATION_KEY);
    const harness = [
      'local function boot(...)',
      output,
      'end',
      'boot()',
      'local before = _G.__luaris_vm_future(2)',
      'local running = coroutine.create(_G.__luaris_vm_suspended)',
      'local startOk, startValue = coroutine.resume(running)',
      `local revoke = _G[${JSON.stringify(REVOCATION_KEY)}]`,
      'local revokeType = type(revoke)',
      'local first = revoke()',
      'local second = revoke()',
      `local bridgeRetained = _G[${JSON.stringify(REVOCATION_KEY)}] == revoke`,
      'local futureValue = _G.__luaris_vm_future(5)',
      'local resumeOk, resumeValue = coroutine.resume(running)',
      'return table.concat({',
      '  tostring(before),',
      '  tostring(startOk),',
      '  tostring(startValue),',
      '  revokeType,',
      '  tostring(first),',
      '  tostring(second),',
      '  tostring(bridgeRetained),',
      '  tostring(futureValue),',
      '  tostring(resumeOk),',
      '  type(resumeValue),',
      '  coroutine.status(running),',
      '  tostring(_G.__luaris_vm_continued)',
      '}, "|")'
    ].join('\n');

    await expect(executeLua(harness)).resolves.toBe(
      // The post-call revocation gate runs immediately when coroutine.yield
      // resumes: the callback ends cleanly before any user continuation runs.
      '42|true|paused|function|true|false|true|nil|true|nil|dead|nil'
    );
  }, 30_000);

  it('denies other VM entries while teardown cleanup is yielded', async () => {
    const source = [
      CALLBACK_SOURCE,
      '_G.__luaris_vm_cleanup = function()',
      '  _G.__luaris_vm_cleanup_entered = true',
      '  coroutine.yield("cleanup-paused")',
      '  _G.__luaris_vm_cleanup_done = true',
      'end'
    ].join('\n');
    const output = await buildVm(source, REVOCATION_KEY);
    const harness = [
      'local function boot(...)',
      output,
      'end',
      'boot()',
      `local revoke = _G[${JSON.stringify(REVOCATION_KEY)}]`,
      'local teardown = coroutine.create(function() return revoke(_G.__luaris_vm_cleanup) end)',
      'local startOk, startValue = coroutine.resume(teardown)',
      'local blockedValue = _G.__luaris_vm_future(1)',
      'local resumeOk, resumeValue = coroutine.resume(teardown)',
      'local afterValue = _G.__luaris_vm_future(1)',
      `local bridgeRetained = _G[${JSON.stringify(REVOCATION_KEY)}] == revoke`,
      'return table.concat({',
      '  tostring(startOk),',
      '  tostring(startValue),',
      '  tostring(blockedValue),',
      '  tostring(resumeOk),',
      '  tostring(resumeValue),',
      '  coroutine.status(teardown),',
      '  tostring(_G.__luaris_vm_cleanup_entered),',
      '  tostring(_G.__luaris_vm_cleanup_done),',
      '  tostring(afterValue),',
      '  tostring(bridgeRetained)',
      '}, "|")'
    ].join('\n');

    await expect(executeLua(harness)).resolves.toBe(
      'true|cleanup-paused|nil|true|true|dead|true|true|nil|true'
    );
  }, 30_000);

  it('scrubs the VM without writing through a hostile environment at trigger time', async () => {
    const output = await buildVm(CALLBACK_SOURCE, REVOCATION_KEY);
    const harness = [
      'local function boot(...)',
      output,
      'end',
      'boot()',
      `local revoke = _G[${JSON.stringify(REVOCATION_KEY)}]`,
      `_G[${JSON.stringify(REVOCATION_KEY)}] = nil`,
      'setmetatable(_G, { __newindex = function() error("HOST_ENV_WRITE") end })',
      'local revokeOk, revokeValue = pcall(revoke)',
      'local futureValue = _G.__luaris_vm_future(1)',
      'return table.concat({',
      '  tostring(revokeOk),',
      '  tostring(revokeValue),',
      '  tostring(futureValue)',
      '}, "|")'
    ].join('\n');

    await expect(executeLua(harness)).resolves.toBe('true|true|nil');
  }, 30_000);

  it('keeps the 185-distinct-arity Luau boundary loadable with and without revocation', async () => {
    const source = distinctAritySource(185);
    const ordinary = runLuau(await buildVm(source));
    const revocable = runLuau(await buildVm(source, REVOCATION_KEY, REVOCATION_SINK_KEY));

    for (const result of [ordinary, revocable]) {
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain('VM_ARITY_BOUNDARY_OK');
    }
  }, 120_000);
});
