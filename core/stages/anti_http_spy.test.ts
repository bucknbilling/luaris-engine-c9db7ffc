import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { beforeAll, describe, expect, it } from 'vitest';
import { buildLuarisPlan, defaultLuarisOptions } from '../options.js';
import { luarisPlanToRustConfig, luarisRustCoreBuildConfig } from '../rust_config.js';
import { runLuarisRustBuild } from './rust_runtime.js';
import { deriveLifecycleKeys } from '../lifecycle.js';

const USER_SOURCE = [
  'if type(__guard_after_start) == "function" then __guard_after_start() end',
  'print("GUARD_USER_CODE")'
].join('\n');
const LARGE_USER_SOURCE = `${USER_SOURCE}\n-- ${'x'.repeat(70 * 1024)}`;

function focusedOptions(input: {
  compatibility?: boolean;
  vm?: boolean;
  antiEmulation?: boolean;
  proxify?: boolean;
  antiExecutor?: boolean;
} = {}) {
  const options = defaultLuarisOptions();
  options.renameVariables = false;
  options.splitStrings.enabled = false;
  options.encryptStrings.enabled = false;
  options.constantArray.enabled = false;
  options.controlFlow.enabled = false;
  options.numbersToExpressions.enabled = false;
  options.mba.enabled = false;
  options.proxifyLocals.enabled = input.proxify === true;
  options.addVararg.enabled = false;
  options.wrapInFunction.enabled = true;
  options.vm.enabled = input.vm === true;
  options.vm.decoyBlockCount = input.vm ? 2 : 0;
  options.vm.poisonDecoys = input.vm === true;
  options.antiEmulation.enabled = input.antiEmulation === true;
  options.antiTamper.enabled = true;
  options.antiTamper.httpSpyGuard = true;
  options.antiExecutor.enabled = input.antiExecutor !== false;
  options.antiExecutor.heartbeat = false;
  options.externalCompatibility = input.compatibility === true;
  options.branding = false;
  return options;
}

async function buildGuardOutput(
  input: Parameters<typeof focusedOptions>[0] = {},
  source = USER_SOURCE
): Promise<string> {
  const seed = input?.compatibility ? 702n : input?.vm ? 703n : 701n;
  const plan = buildLuarisPlan({
    source,
    target: 'LuaU',
    seed,
    options: focusedOptions(input)
  });
  const result = await runLuarisRustBuild({
    source,
    config: luarisPlanToRustConfig(plan, seed),
    build: {
      ...luarisRustCoreBuildConfig(),
      cleanupKey: deriveLifecycleKeys(seed).cleanupKey
    }
  });
  return result.output;
}

interface LuauResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

function runLuau(output: string, prelude = ''): LuauResult {
  const dir = mkdtempSync(join(tmpdir(), 'core-http-spy-'));
  const script = join(dir, 'case.luau');
  writeFileSync(script, `${prelude}\n${output}`, 'utf8');
  try {
    const result = spawnSync(process.env.LUARIS_LUAU_BIN || 'luau.exe', [script], {
      encoding: 'utf8',
      timeout: 10_000,
      windowsHide: true
    });
    return {
      status: result.status,
      stdout: (result.stdout || '').replace(/\r\n/g, '\n'),
      stderr: (result.stderr || '').replace(/\r\n/g, '\n'),
      error: result.error
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runLuauInProtectedThread(output: string, prelude: string, epilogue: string): LuauResult {
  const protectedBody = output
    .split('\n')
    .map((line) => `  ${line}`)
    .join('\n');
  return runLuau([
    'local __guard_root = coroutine.create(function(...)',
    protectedBody,
    'end)',
    epilogue
  ].join('\n'), prelude);
}

const ROBLOX_STUB = `
local __guard_kicks = 0
local __guard_player = {
  Kick = function(self, reason)
    __guard_kicks += 1
    print("GUARD_KICK")
  end
}
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
    return nil
  end
}
workspace = {}
task = {
  spawn = function(fn) __guard_monitor = fn return fn end,
  wait = function(seconds) return seconds end,
  defer = function(fn, ...)
    local thread = coroutine.create(fn)
    coroutine.resume(thread, ...)
    return thread
  end
}
getgenv = function() return getfenv(0) end
`;

describe('AntiExecutor HTTP transport integrity guard', () => {
  let standardOutput = '';
  let compatibilityOutput = '';
  let layeredOutput = '';
  let httpOnlyOutput = '';
  let largeLayeredOutput = '';
  let cleanupOutput = '';
  let omitOutput = '';
  let vmFirstBridgeOutput = '';
  let layeredCleanupOutput = '';
  let largeLayeredCleanupOutput = '';

  beforeAll(async () => {
    // luaris-cli gives each full_moon build a large parser stack. Keep these
    // heavyweight fixtures serial so this integration suite has bounded RAM.
    standardOutput = await buildGuardOutput();
    compatibilityOutput = await buildGuardOutput({ compatibility: true });
    layeredOutput = await buildGuardOutput({ vm: true, antiEmulation: true, proxify: true });
    httpOnlyOutput = await buildGuardOutput({ antiExecutor: false });
    largeLayeredOutput = await buildGuardOutput(
      { vm: true, antiEmulation: true, proxify: true },
      LARGE_USER_SOURCE
    );
    cleanupOutput = await buildGuardOutput({}, [
        'LUARIS_TRACK({}, function() print("GUARD_CUSTOM_CLEANUP") end)',
        'if type(__guard_after_start) == "function" then __guard_after_start() end',
        'print("GUARD_AFTER_CLEANUP")'
      ].join('\n'));
    omitOutput = await buildGuardOutput({}, [
        'local omitted = LUARIS_OMIT(function() return 7 end)',
        'if type(__guard_after_start) == "function" then __guard_after_start() end',
        'print("GUARD_AFTER_OMIT=" .. tostring(omitted()))'
      ].join('\n'));
    vmFirstBridgeOutput = await buildGuardOutput({ vm: true, antiEmulation: true, proxify: true }, [
        '_G.__guard_vm_future = function() print("GUARD_VM_FUTURE_RAN") end',
        'if type(__guard_after_start) == "function" then __guard_after_start() end',
        'print("GUARD_VMFIRST_USER_CONTINUED")'
      ].join('\n'));
    layeredCleanupOutput = await buildGuardOutput({ vm: true, antiEmulation: true, proxify: true }, [
        'LUARIS_TRACK({}, function() print("GUARD_LAYERED_CLEANUP") end)',
        'if type(__guard_after_start) == "function" then __guard_after_start() end',
        'print("GUARD_LAYERED_AFTER")'
      ].join('\n'));
    largeLayeredCleanupOutput = await buildGuardOutput({ vm: true, antiEmulation: true, proxify: true }, [
        'LUARIS_TRACK({}, function() print("GUARD_VM_LAST_CLEANUP") end)',
        'if type(__guard_after_start) == "function" then __guard_after_start() end',
        'print("GUARD_VM_LAST_AFTER")',
        `-- ${'z'.repeat(70 * 1024)}`
      ].join('\n'));
  }, 180_000);

  it('runs cleanly when no executor HTTP API exists', () => {
    const result = runLuau(standardOutput);
    expect(result.error).toBeUndefined();
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('runs cleanly with request and HttpGet surfaces intact', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "ok" } end
isfunctionhooked = function(fn) return false end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('runs cleanly on the protected VM and anti-emulation path', () => {
    const result = runLuau(layeredOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "ok" } end
isfunctionhooked = function(fn) return false end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('baselines a preexisting positive hook signal from the executor', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "spied" } end
local __guard_request = request
isfunctionhooked = function(fn) return fn == __guard_request end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('baselines a preexisting HttpGet hook reported by the executor', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
local __guard_http_get = game.HttpGet
isfunctionhooked = function(fn) return fn == __guard_http_get end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('baselines a preexisting getgenv hook reported by the executor', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
local __guard_getgenv = getgenv
isfunctionhooked = function(fn) return fn == __guard_getgenv end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('fails closed when a clean request function becomes hooked after startup', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "ok" } end
local __guard_request = request
local __guard_hooked = false
isfunctionhooked = function(fn) return __guard_hooked and fn == __guard_request end
__guard_after_start = function()
  __guard_hooked = true
  __guard_monitor()
end`);
    expect(result.status).not.toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
  });

  it('keeps every repeated post-start detection fatal', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  request = function(options) return { StatusCode = 200, Body = "after" } end
  local first_ok = pcall(__guard_monitor)
  local second_ok = pcall(__guard_monitor)
  print("GUARD_MONITOR_RESULTS=" .. tostring(first_ok) .. "," .. tostring(second_ok))
  print("GUARD_KICK_COUNT=" .. tostring(__guard_kicks))
end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout.match(/GUARD_KICK\n/g)).toHaveLength(1);
    expect(result.stdout).toContain('GUARD_KICK_COUNT=1');
    expect(result.stdout).toContain('GUARD_MONITOR_RESULTS=false,false');
  });

  it('revokes a yielded protected root even when Kick is a no-op', () => {
    const result = runLuauInProtectedThread(standardOutput, `
local __guard_monitors = {}
local __guard_cancel_calls = 0
local __guard_player = {
  Kick = function(self, reason) print("GUARD_KICK_NOOP") end
}
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
    return nil
  end
}
workspace = {}
  task = {
  spawn = function(fn)
    local thread = coroutine.create(fn)
    __guard_monitors[#__guard_monitors + 1] = thread
    return thread
  end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
      local thread = coroutine.create(fn)
      coroutine.resume(thread, ...)
      return thread
    end,
    cancel = function(thread)
    __guard_cancel_calls += 1
    return coroutine.close(thread)
  end
}
getgenv = function() return getfenv(0) end
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  print("GUARD_ROOT_YIELDED")
  coroutine.yield()
  print("GUARD_POST_TAMPER")
end`, `
local root_ok = coroutine.resume(__guard_root)
print("GUARD_ROOT_RESUME=" .. tostring(root_ok))
request = function(options) return { StatusCode = 200, Body = "after" } end
local monitor_ok = coroutine.resume(__guard_monitors[1])
print("GUARD_MONITOR_RESUME=" .. tostring(monitor_ok))
print("GUARD_CANCEL_CALLS=" .. tostring(__guard_cancel_calls))
print("GUARD_ROOT_STATUS=" .. coroutine.status(__guard_root))
local resume_after = coroutine.resume(__guard_root)
print("GUARD_ROOT_RESUME_AFTER=" .. tostring(resume_after))`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_ROOT_YIELDED');
    expect(result.stdout).toContain('GUARD_KICK_NOOP');
    expect(result.stdout).toContain('GUARD_MONITOR_RESUME=false');
    expect(result.stdout).toContain('GUARD_CANCEL_CALLS=1');
    expect(result.stdout).toContain('GUARD_ROOT_STATUS=dead');
    expect(result.stdout).toContain('GUARD_ROOT_RESUME_AFTER=false');
    expect(result.stdout).not.toContain('GUARD_POST_TAMPER');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
  });

  it('falls back to coroutine.close when task.cancel throws', () => {
    const result = runLuauInProtectedThread(standardOutput, `
local __guard_monitors = {}
local __guard_cancel_calls = 0
local __guard_player = {
  Kick = function(self, reason) print("GUARD_KICK_NOOP") end
}
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
    return nil
  end
}
workspace = {}
  task = {
  spawn = function(fn)
    local thread = coroutine.create(fn)
    __guard_monitors[#__guard_monitors + 1] = thread
    return thread
  end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
      local thread = coroutine.create(fn)
      coroutine.resume(thread, ...)
      return thread
    end,
    cancel = function(thread)
    __guard_cancel_calls += 1
    error("cancel blocked")
  end
}
getgenv = function() return getfenv(0) end
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  print("GUARD_ROOT_YIELDED")
  coroutine.yield()
  print("GUARD_POST_TAMPER")
end`, `
coroutine.resume(__guard_root)
request = function(options) return { StatusCode = 200, Body = "after" } end
local monitor_ok = coroutine.resume(__guard_monitors[1])
print("GUARD_FALLBACK_MONITOR=" .. tostring(monitor_ok))
print("GUARD_FALLBACK_CANCEL_CALLS=" .. tostring(__guard_cancel_calls))
print("GUARD_FALLBACK_ROOT_STATUS=" .. coroutine.status(__guard_root))
local resume_after = coroutine.resume(__guard_root)
print("GUARD_FALLBACK_RESUME_AFTER=" .. tostring(resume_after))`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK_NOOP');
    expect(result.stdout).toContain('GUARD_FALLBACK_MONITOR=false');
    expect(result.stdout).toContain('GUARD_FALLBACK_CANCEL_CALLS=1');
    expect(result.stdout).toContain('GUARD_FALLBACK_ROOT_STATUS=dead');
    expect(result.stdout).toContain('GUARD_FALLBACK_RESUME_AFTER=false');
    expect(result.stdout).not.toContain('GUARD_POST_TAMPER');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
  });

  it('runs explicitly registered cleanup before revoking the protected root', () => {
    const cleanupKey = deriveLifecycleKeys(701n).cleanupKey;
    const result = runLuauInProtectedThread(cleanupOutput, `
local __guard_monitors = {}
local __guard_player = { Kick = function() print("GUARD_KICK_NOOP") end }
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
  end
}
workspace = {}
  task = {
  spawn = function(fn)
    local thread = coroutine.create(fn)
    __guard_monitors[#__guard_monitors + 1] = thread
    return thread
  end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
      local thread = coroutine.create(fn)
      coroutine.resume(thread, ...)
      return thread
    end,
    cancel = function(thread) return coroutine.close(thread) end
}
getgenv = function() return getfenv(0) end
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  print("GUARD_CLEANUP_ROOT_YIELDED")
  getfenv(0)[${JSON.stringify(cleanupKey)}] = function() print("GUARD_CLEANUP_HIJACK") end
  type = function() return "nil" end
  pcall = function() return true end
  coroutine.yield()
end`, `
coroutine.resume(__guard_root)
request = function(options) return { StatusCode = 200, Body = "after" } end
local monitor_ok = coroutine.resume(__guard_monitors[1])
print("GUARD_CLEANUP_MONITOR=" .. tostring(monitor_ok))
print("GUARD_CLEANUP_ROOT_STATUS=" .. coroutine.status(__guard_root))`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_CUSTOM_CLEANUP');
    expect(result.stdout).toContain('GUARD_KICK_NOOP');
    expect(result.stdout).toContain('GUARD_CLEANUP_MONITOR=false');
    expect(result.stdout).toContain('GUARD_CLEANUP_ROOT_STATUS=dead');
    expect(result.stdout).not.toContain('GUARD_CLEANUP_HIJACK');
    expect(result.stdout).not.toContain('GUARD_AFTER_CLEANUP');
  });

  it('runs registered cleanup through VM, anti-emulation, and proxified layers', () => {
    const result = runLuau(layeredCleanupOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_LAYERED_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_LAYERED_CLEANUP');
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).not.toContain('GUARD_LAYERED_AFTER');
  });

  it('keeps the large-input guard native after VM and preserves cleanup', () => {
    const seed = 703n;
    const lifecycleSource = [
      'LUARIS_TRACK({}, function() print("GUARD_VM_LAST_CLEANUP") end)',
      'if type(__guard_after_start) == "function" then __guard_after_start() end',
      'print("GUARD_VM_LAST_AFTER")',
      `-- ${'z'.repeat(70 * 1024)}`
    ].join('\n');
    const stepNames = buildLuarisPlan({
      source: lifecycleSource,
      target: 'LuaU',
      seed,
      options: focusedOptions({ vm: true, antiEmulation: true, proxify: true })
    }).config.Steps.map(step => step.Name);
    const vmIndex = stepNames.indexOf('Vmify');
    const tamperIndex = stepNames.indexOf('AntiTamper');
    const executorIndex = stepNames.indexOf('AntiExecutor');
    const proxifyIndex = stepNames.indexOf('ProxifyLocals');

    // AntiTamper/AntiExecutor emit exact LUARIS_SKIP_PROXIFY markers. Keeping
    // both native after the VM and immediately before Proxify is what lets the
    // Rust Proxify pass consume those markers instead of virtualizing its own
    // guard runtime.
    expect(vmIndex).toBeGreaterThan(1);
    expect(tamperIndex).toBeGreaterThan(vmIndex);
    expect(executorIndex).toBeGreaterThan(tamperIndex);
    expect(proxifyIndex).toBeGreaterThan(executorIndex);

    const result = runLuau(largeLayeredCleanupOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_VM_LAST_CLEANUP_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_VM_LAST_CLEANUP');
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).not.toContain('GUARD_VM_LAST_AFTER');
  });

  it('detects request replacement in the chunk environment when getgenv is distinct', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
local __guard_chunk_env = getfenv(0)
local __guard_executor_env = {}
getgenv = function() return __guard_executor_env end
__guard_chunk_env.request = function(options) return { StatusCode = 200, Body = "before" } end
__guard_after_start = function()
  __guard_chunk_env.request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_CHUNK_REQUEST_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_CHUNK_REQUEST_MONITOR=false');
  });

  it('detects replacement of the getgenv routing function', () => {
    const prelude = `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
__guard_after_start = function()
  getgenv = function() return {} end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_GETGENV_MONITOR=" .. tostring(monitor_ok))
end`;
    const result = runLuau(standardOutput, prelude);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_GETGENV_MONITOR=false');
  });

  it.each([false, true])('allows config namecall hooks with in-place hook = %s, then detects HTTP tampering', (inPlace) => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
local __guard_namecall = function() return nil end
local __guard_raw_mt = { __namecall = __guard_namecall }
local __guard_namecall_hooked = false
getrawmetatable = function(value) return __guard_raw_mt end
isfunctionhooked = function(fn) return fn == __guard_namecall and __guard_namecall_hooked end
task.wait = function() coroutine.yield() end
__guard_after_start = function()
  if ${inPlace} then __guard_namecall_hooked = true
  else __guard_raw_mt.__namecall = function() return nil end end
  local thread = coroutine.create(__guard_monitor)
  assert(coroutine.resume(thread))
  assert(coroutine.resume(thread))
  assert(__guard_kicks == 0)
  print("GUARD_CONFIG_IMPORTED")
  game.HttpGet = function() return "tampered" end
  local monitor_ok = coroutine.resume(thread)
  assert(not monitor_ok and __guard_kicks == 1)
  print("GUARD_HTTP_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_CONFIG_IMPORTED');
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_HTTP_MONITOR=false');
  });

  it('replaces a preloaded VM-first bridge with the genuine VM revoker', () => {
    const keys = deriveLifecycleKeys(703n);
    const result = runLuauInProtectedThread(vmFirstBridgeOutput, `
local __guard_monitors = {}
local __guard_bridge_calls = 0
getfenv(0)[${JSON.stringify(keys.revocationKey)}] = function(cleanup)
  __guard_bridge_calls += 1
  print("GUARD_FAKE_BRIDGE_CALLED")
end
local __guard_player = { Kick = function() print("GUARD_BRIDGE_KICK") end }
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
  end
}
workspace = {}
  task = {
  spawn = function(fn)
    local thread = coroutine.create(fn)
    __guard_monitors[#__guard_monitors + 1] = thread
    return thread
    end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
      local thread = coroutine.create(fn)
      coroutine.resume(thread, ...)
      return thread
    end,
    cancel = function(thread) return coroutine.close(thread) end
}
getgenv = function() return getfenv(0) end
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function() coroutine.yield("bridge-root") print("GUARD_BRIDGE_CONTINUED") end`, `
coroutine.resume(__guard_root)
request = function(options) return { StatusCode = 200, Body = "after" } end
local monitor_ok = coroutine.resume(__guard_monitors[1])
local future_ok = pcall(_G.__guard_vm_future)
print("GUARD_BRIDGE_MONITOR=" .. tostring(monitor_ok))
print("GUARD_BRIDGE_ROOT_STATUS=" .. coroutine.status(__guard_root))
print("GUARD_BRIDGE_CALLS=" .. tostring(__guard_bridge_calls))
print("GUARD_BRIDGE_FUTURE_OK=" .. tostring(future_ok))`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_BRIDGE_KICK');
    expect(result.stdout).toContain('GUARD_BRIDGE_MONITOR=true');
    expect(result.stdout).toContain('GUARD_BRIDGE_ROOT_STATUS=dead');
    expect(result.stdout).toContain('GUARD_BRIDGE_CALLS=0');
    expect(result.stdout).toContain('GUARD_BRIDGE_FUTURE_OK=false');
    expect(result.stdout).not.toContain('GUARD_FAKE_BRIDGE_CALLED');
    expect(result.stdout).not.toContain('GUARD_BRIDGE_CONTINUED');
    expect(result.stdout).not.toContain('GUARD_VMFIRST_USER_CONTINUED');
    expect(result.stdout).not.toContain('GUARD_VM_FUTURE_RAN');
  });

  it('detects replacement of a whole syn transport container', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
syn = { request = function(options) return { StatusCode = 200, Body = "before" } end }
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  syn = { request = function(options) return { StatusCode = 200, Body = "after" } end }
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_CONTAINER_MONITOR=" .. tostring(monitor_ok))
  print("GUARD_KICK_COUNT=" .. tostring(__guard_kicks))
end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_CONTAINER_MONITOR=false');
    expect(result.stdout).toContain('GUARD_KICK_COUNT=1');
  });

  it('keeps the HTTP guard active when legacy instrumentation probes are disabled', () => {
    const result = runLuau(httpOnlyOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_HTTP_ONLY_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_HTTP_ONLY_MONITOR=false');
  });

  it('skips optional hook-origin probes in external compatibility mode', () => {
    const result = runLuau(compatibilityOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "wrapped" } end
isfunctionhooked = function(fn) return true end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('treats dynamically wrapped request slots as unavailable, not tampered', () => {
    const result = runLuau(compatibilityOutput, `${ROBLOX_STUB}
local __guard_env = setmetatable({}, {
  __index = function(self, key)
    if key == "request" then
      return function(options) return { StatusCode = 200, Body = "wrapped" } end
    end
    return nil
  end
})
getgenv = function() return __guard_env end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('documents that a preexisting wrapper is only a baseline without a hook signal', () => {
    const result = runLuau(standardOutput, `${ROBLOX_STUB}
local __guard_underlying = function(options) return { StatusCode = 200, Body = "ok" } end
request = function(options) return __guard_underlying(options) end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('runs cleanly when the guard itself takes the VM-last large-source path', () => {
    const result = runLuau(largeLayeredOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "ok" } end
isfunctionhooked = function(fn) return false end`);
    expect(result.error).toBeUndefined();
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_KICK');
  });

  it('detects replacement when the guard itself takes the VM-last large-source path', () => {
    const result = runLuau(largeLayeredOutput, `${ROBLOX_STUB}
request = function(options) return { StatusCode = 200, Body = "before" } end
isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_VM_LAST_MONITOR=" .. tostring(monitor_ok))
end`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    // A VM-last dispatcher may return cleanly at its revocation gate after the
    // native revoker schedules Kick. The security invariant is that protected
    // customer work cannot continue, not the pcall status of that VM frame.
    expect(result.stdout).toContain('GUARD_VM_LAST_MONITOR=true');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
  });

  it('captures VM revocation across distinct chunk and executor environments', () => {
    const keys = deriveLifecycleKeys(703n);
    const result = runLuau(largeLayeredOutput, `${ROBLOX_STUB}
local __guard_executor_env = {}
local __guard_chunk_env = getfenv(0)
getgenv = function() return __guard_executor_env end
__guard_executor_env.request = function(options) return { StatusCode = 200, Body = "before" } end
__guard_executor_env.isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  __guard_chunk_env[${JSON.stringify(keys.revocationKey)}] = nil
  __guard_executor_env.request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_SPLIT_ENV_MONITOR=" .. tostring(monitor_ok))
  print("GUARD_SPLIT_ENV_BRIDGE_CLEARED=" .. tostring(__guard_chunk_env[${JSON.stringify(keys.revocationKey)}] == nil))
  print("GUARD_SPLIT_ENV_SINKS_CLEARED=" .. tostring(__guard_chunk_env[${JSON.stringify(keys.revocationSinkKey)}] == nil and __guard_executor_env[${JSON.stringify(keys.revocationSinkKey)}] == nil and __guard_chunk_env[${JSON.stringify(keys.cleanupKey)}] == nil and __guard_executor_env[${JSON.stringify(keys.cleanupKey)}] == nil))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_SPLIT_ENV_MONITOR=true');
    expect(result.stdout).toContain('GUARD_SPLIT_ENV_BRIDGE_CLEARED=true');
    expect(result.stdout).toContain('GUARD_SPLIT_ENV_SINKS_CLEARED=true');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
  });

  it('clears the Luaris omit registry from the chunk environment', () => {
    const registryName = omitOutput.match(/^(__c[0-9a-f]+)=\{/)?.[1];
    expect(registryName).toBeTruthy();
    const result = runLuau(omitOutput, `${ROBLOX_STUB}
local __guard_executor_env = {}
getgenv = function() return __guard_executor_env end
__guard_executor_env.request = function(options) return { StatusCode = 200, Body = "before" } end
__guard_executor_env.isfunctionhooked = function(fn) return false end
__guard_after_start = function()
  __guard_executor_env.request = function(options) return { StatusCode = 200, Body = "after" } end
  local monitor_ok = pcall(__guard_monitor)
  print("GUARD_OMIT_MONITOR=" .. tostring(monitor_ok))
  print("GUARD_OMIT_CLEARED=" .. tostring(_G[${JSON.stringify(registryName)}] == nil))
end`);
    expect(result.status, `${result.stdout}\n${result.stderr}`).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK');
    expect(result.stdout).toContain('GUARD_OMIT_MONITOR=false');
    expect(result.stdout).toContain('GUARD_OMIT_CLEARED=true');
  });

  it('revokes the VM before a yielding Kick can delay the response path', () => {
    const result = runLuauInProtectedThread(vmFirstBridgeOutput, `
local __guard_monitors = {}
local __guard_executor_env = {}
local __guard_player = {
  Kick = function(self, reason)
    local future_ok = pcall(_G.__guard_vm_future)
    print("GUARD_KICK_VM_INERT=" .. tostring(future_ok))
    print("GUARD_KICK_YIELDED")
    coroutine.yield("kick-paused")
  end
}
game = {
  HttpGet = function(self, url) return "ok" end,
  GetService = function(self, name)
    if name == "Players" then return { LocalPlayer = __guard_player } end
    if name == "RunService" then return {} end
  end
}
workspace = {}
task = {
  spawn = function(fn)
    local thread = coroutine.create(fn)
    __guard_monitors[#__guard_monitors + 1] = thread
    return thread
  end,
  wait = function(seconds) return seconds end,
  defer = function(fn, ...)
    local thread = coroutine.create(fn)
    coroutine.resume(thread, ...)
    return thread
  end,
  cancel = function(thread) return coroutine.close(thread) end
}
getgenv = function() return __guard_executor_env end
__guard_executor_env.request = function(options) return { StatusCode = 200, Body = "before" } end
__guard_executor_env.isfunctionhooked = function(fn) return false end
__guard_after_start = function() coroutine.yield("root-paused") end`, `
coroutine.resume(__guard_root)
__guard_executor_env.request = function(options) return { StatusCode = 200, Body = "after" } end
local monitor_ok, monitor_value = coroutine.resume(__guard_monitors[1])
print("GUARD_KICK_MONITOR=" .. tostring(monitor_ok) .. "," .. tostring(monitor_value))
print("GUARD_KICK_ROOT_STATUS=" .. coroutine.status(__guard_root))`);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain('GUARD_KICK_VM_INERT=false');
    expect(result.stdout).toContain('GUARD_KICK_YIELDED');
    // Kick runs in an isolated child. Once the genuine VM revoker owns the
    // teardown, the detection monitor returns cleanly without retaining the
    // protected/VM stack while Kick yields.
    expect(result.stdout).toContain('GUARD_KICK_MONITOR=true,nil');
    expect(result.stdout).toContain('GUARD_KICK_ROOT_STATUS=dead');
    expect(result.stdout).not.toContain('GUARD_USER_CODE');
    expect(result.stdout).not.toContain('GUARD_VMFIRST_USER_CONTINUED');
    expect(result.stdout).not.toContain('GUARD_VM_FUTURE_RAN');
  });

  it('never emits destructive or client-freezing responses', () => {
    expect(standardOutput).not.toContain('BreakJoints');
    expect(standardOutput).not.toContain('GetPlayers');
    expect(standardOutput).not.toContain(':Destroy');
    expect(standardOutput).not.toMatch(/while\s+true\s+do/);
    expect(standardOutput).toContain('Kick');
    expect(standardOutput).toContain('error');
  });
});
