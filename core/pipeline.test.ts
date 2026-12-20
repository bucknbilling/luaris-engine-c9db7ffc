import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from './pipeline.js';
import { defaultLuarisOptions, mergeLuarisOptions, luarisOptionsFromLegacyPreset, starterLuarisOptions, luarisOptionsFromPublicPreset, PUBLIC_PROTECTION_PRESETS } from './options.js';
import { deriveLifecycleKeys } from './lifecycle.js';
import { checkLuarisBuildInput, LUARIS_RUST_MAX_SOURCE_BYTES } from './stages/rust_runtime.js';

async function executeLua(code: string): Promise<unknown> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  try {
    return await lua.doString(code);
  } finally {
    lua.global.close();
  }
}

function runtimeSafeDefaultOptions() {
  return mergeLuarisOptions(defaultLuarisOptions(), {
    antiTamper: { enabled: false },
    antiExecutor: { enabled: false }
  });
}

function stripIntentionalComments(output: string): string {
  return output
    .replace(/^--\[\[[\s\S]*?\n--\]\]\n/, '')
    .replace(/(?:\n-- [a-z-]+:\d+:[a-f0-9]{8})+\n?$/, '');
}

describe('pipeline.obfuscate', () => {
  it('checks cancellation and source byte limits before reading planning options', async () => {
    const input = (source: string, signal?: AbortSignal) => ({
      source, signal, target: 'LuaU' as const, seed: 1n, keyId: 'test', buildId: 'test',
      get options(): never { throw new Error('planning started'); },
    });
    await expect(obfuscate(input('return 1', AbortSignal.abort())))
      .rejects.toMatchObject({ code: 'aborted' });
    const atLimit = '界'.repeat(LUARIS_RUST_MAX_SOURCE_BYTES / 3);
    expect(() => checkLuarisBuildInput(atLimit)).not.toThrow();
    await expect(obfuscate(input(atLimit + 'a')))
      .rejects.toMatchObject({ code: 'source_too_large', path: 'source' });
  });
  it('defaults to locked callable entry and preserves explicit shell overrides', async () => {
    for (const entryWrapper of [undefined, 'method', 'callable', 'callable-locked'] as const) {
      const result = await obfuscate({
        source: 'return 17', target: 'LuaU', entryWrapper,
        options: luarisOptionsFromLegacyPreset('Minify'),
        keyId: 'entry-test', buildId: 'entry-test', seed: 31337n,
      });
      expect(await executeLua(result.output)).toBe(17);
      expect(result.compilerLog?.join('\n')).toContain('Startup VM families emitted: 0/8.');
      expect(result.compilerLog?.join('\n')).toContain('Core steps skipped by this build plan:');
      expect(result.warnings.some(w => w.includes('Callable-table entry'))).toBe(entryWrapper !== 'method');
    }
  }, 30000);
  it('preserves indexed assignment and method receivers across public presets', async () => {
    const source = `
local object={value=7}
function object:get() return self.value end
local function exercise()
  local values,index={},1
  index,values[index]=index+1,11
  values[index],values[index]=21,22
  return values[1]+values[2]+object:get()
end
return exercise()`;
    for (const preset of PUBLIC_PROTECTION_PRESETS) {
      const options = mergeLuarisOptions(luarisOptionsFromPublicPreset(preset), {
        antiTamper: { enabled: false }, antiExecutor: { enabled: false }
      });
      const result = await obfuscate({ source, target: 'LuaU', options,
        keyId: 'compact-test', buildId: `compact-${preset}`, seed: 87n, enableChecksum: false });
      await expect(executeLua(result.output)).resolves.toBe(40);
    }
  }, 120000);
  it('honors native macros across every public preset without extra API controls', async () => {
    const source = 'local count=1; local hot=NO_VM(function(n) count=count+n; return "encrypted-native-value",count end); local plain=NO_OBF(function() count=count+1; return count end); local text,value=hot(5); return text..":"..value..":"..plain()';
    for (const preset of PUBLIC_PROTECTION_PRESETS) {
      const options = mergeLuarisOptions(luarisOptionsFromPublicPreset(preset), {
        antiTamper: { enabled: false }, antiExecutor: { enabled: false }
      });
      const result = await obfuscate({ source, target: 'LuaU', options,
        keyId: 'native-test', buildId: `native-${preset}`, seed: 83n, enableChecksum: false });
      expect(result.output).not.toContain('encrypted-native-value');
      await expect(executeLua(result.output)).resolves.toBe('encrypted-native-value:6:7');
    }
  }, 120000);
  it('runs end-to-end on a trivial script', async () => {
    const result = await obfuscate({
      source: 'print(LUARIS_OBFUSCATED)',
      target: 'LuaU',
      options: luarisOptionsFromLegacyPreset('Minify'),
      keyId: 'k1', buildId: 'b1',
      enableChecksum: false, seed: 1n
    });
    expect(result.output).toBeTypeOf('string');
    expect(result.output.length).toBeGreaterThan(0);
    expect(result.stageMs.macros).toBeGreaterThanOrEqual(0);
    expect(result.stageMs.core).toBeGreaterThan(0);
    expect(result.stageMs.antitamper).toBeGreaterThanOrEqual(0);
    expect(result.plan.label).toContain('luaris');
  }, 30000);

  it('reports total ms approximately as the sum of stages', async () => {
    const result = await obfuscate({
      source: 'local x = 1',
      target: 'LuaU',
      options: luarisOptionsFromLegacyPreset('Minify'),
      keyId: 'k1', buildId: 'b1', enableChecksum: false, seed: 1n
    });
    const sum = result.stageMs.macros + result.stageMs.core + result.stageMs.antitamper;
    expect(Math.abs(result.totalMs - sum)).toBeLessThan(10);
  }, 30000);

  it('never retries with reduced protection when the budget is exceeded', async () => {
    const hints: string[] = [];
    const result = await obfuscate({
      source: 'return {' + Array.from({ length: 200 }, (_, i) => `"key${i}"`).join(',') + '}',
      target: 'LuaU',
      options: {
        ...starterLuarisOptions('extreme'),
        sizeControl: {
          mode: 'strict',
          maxOutputBytes: 8 * 1024,
          maxExpansionRatio: 3
        }
      },
      keyId: 'k1', buildId: 'b1', enableChecksum: false, seed: 1n,
      onProgress: event => {
        if (event.kind === 'hint') hints.push(event.message);
      }
    });
    expect(result.warnings.length).toBeGreaterThan(0);
    expect(result.warnings.join('\n')).toContain('The compiler kept the selected plan');
    expect(result.plan.usedFallback).toBe(false);
    expect(hints).toEqual([]);
    expect(hints.join('\n')).not.toContain('â');
  }, 30000);

  it('produces runnable Lua when constant arrays contain raw strings', async () => {
    const result = await obfuscate({
      source: [
        'local function add(a, b)',
        '  local t = { one = 1, two = 2 }',
        '  return a + b + t.one',
        'end',
        'return add(2, 3)'
      ].join('\n'),
      target: 'LuaU',
      options: runtimeSafeDefaultOptions(),
      keyId: 'k1',
      buildId: 'b1',
      enableChecksum: false,
      seed: 1n
    });
    await expect(executeLua(result.output)).resolves.toBe(6);
  }, 30000);

  it('produces runnable Lua when loader layers are enabled', async () => {
    const result = await obfuscate({
      source: [
        'local function add(a, b)',
        '  local t = { one = 1, two = 2 }',
        '  return a + b + t.one',
        'end',
        'return add(2, 3)'
      ].join('\n'),
      target: 'LuaU',
      options: runtimeSafeDefaultOptions(),
      keyId: 'k1',
      buildId: 'b1',
      enableChecksum: false,
      seed: 1n,
      loaderLayers: 2
    });
    expect(result.output).not.toMatch(/[^~]\s~\s[^=]/);
    const body = stripIntentionalComments(result.output);
    expect(body).not.toContain('\n');
    expect(body).toMatch(/^return setmetatable\(\{\},\{__call=function\(/);
    expect(body).toMatch(/,__metatable=false\}\)\(\.\.\.\)$/);
    await expect(executeLua(result.output)).resolves.toBe(6);
  }, 30000);

  it('compiles the runtime attestation into VM-protected Luau builds', async () => {
    const options = runtimeSafeDefaultOptions();
    options.antiExecutor.enabled = true;
    options.antiExecutor.strength = 'high';
    options.externalCompatibility = true;
    options.silentLaunch = true;
    const result = await obfuscate({
      source: 'return 73',
      target: 'LuaU',
      options,
      keyId: 'k1',
      buildId: 'vm-runtime-attestation',
      enableChecksum: false,
      seed: 8181n
    });

    const withoutAttestation = runtimeSafeDefaultOptions();
    withoutAttestation.externalCompatibility = true;
    withoutAttestation.silentLaunch = true;
    const baseline = await obfuscate({
      source: 'return 73',
      target: 'LuaU',
      options: withoutAttestation,
      keyId: 'k1',
      buildId: 'vm-runtime-attestation',
      enableChecksum: false,
      seed: 8181n
    });

    // The VM instruction stream can legitimately contain `return 73` as an
    // internal dispatcher branch. Prove the guard changes the protected build
    // and that both variants retain customer behavior instead of grepping Lua.
    expect(result.output).not.toBe(baseline.output);
    await expect(executeLua(result.output)).resolves.toBe(73);
    await expect(executeLua(baseline.output)).resolves.toBe(73);
  }, 30000);

  it('applies both environment guards to HTTP-only anti-tamper builds and honors the kill switch', async () => {
    const previous = process.env.LUARIS_ANTI_HTTP_SPY;
    const seed = 8282n;
    const options = luarisOptionsFromLegacyPreset('Minify');
    options.antiTamper.enabled = true;
    options.antiTamper.httpSpyGuard = true;
    options.antiExecutor.enabled = false;
    options.silentLaunch = true;
    options.branding = false;

    try {
      delete process.env.LUARIS_ANTI_HTTP_SPY;
      const guarded = await obfuscate({
        source: 'return 73',
        target: 'LuaU',
        options,
        keyId: 'k1',
        buildId: 'http-only-runtime-guards',
        enableChecksum: false,
        seed
      });
      await expect(executeLua(guarded.output)).resolves.toBe(73);

      process.env.LUARIS_ANTI_HTTP_SPY = '0';
      const disabled = await obfuscate({
        source: 'return 73',
        target: 'LuaU',
        options,
        keyId: 'k1',
        buildId: 'http-only-runtime-guards',
        enableChecksum: false,
        seed
      });
      await expect(executeLua(disabled.output)).resolves.toBe(73);
      expect(guarded.output).not.toBe(disabled.output);
    } finally {
      if (previous === undefined) delete process.env.LUARIS_ANTI_HTTP_SPY;
      else process.env.LUARIS_ANTI_HTTP_SPY = previous;
    }
  }, 30000);

  it('does not publish a lifecycle cleanup bridge for AntiExecutor-only builds', async () => {
    const seed = 8383n;
    const cleanupKey = deriveLifecycleKeys(seed).cleanupKey;
    const options = runtimeSafeDefaultOptions();
    options.antiExecutor.enabled = true;
    options.antiTamper.httpSpyGuard = false;
    options.externalCompatibility = true;
    options.silentLaunch = true;
    options.branding = false;

    const result = await obfuscate({
      source: [
        'local tracked = LUARIS_TRACK({ ok = true }, function() end)',
        `return tracked.ok and type(_G[${JSON.stringify(cleanupKey)}]) or "invalid"`
      ].join('\n'),
      target: 'LuaU',
      options,
      keyId: 'k1',
      buildId: 'anti-executor-lifecycle-opt-out',
      enableChecksum: false,
      seed
    });

    await expect(executeLua(result.output)).resolves.toBe('nil');
  }, 30000);

  it('keeps line macros tied to original source lines when global caching adds a prelude', async () => {
    const options = runtimeSafeDefaultOptions();
    options.hardcodeGlobals = true;
    options.vm.enabled = false;
    options.controlFlow.enabled = false;
    options.mba.enabled = false;
    options.splitStrings.enabled = false;
    options.encryptStrings.enabled = false;
    options.constantArray.enabled = false;
    options.numbersToExpressions.enabled = false;
    const result = await obfuscate({
      source: [
        'local first = LUARIS_LINE',
        'print("cache me")',
        'print("cache me too")',
        'return first * 100 + LUARIS_LINE'
      ].join('\n'),
      target: 'LuaU',
      options,
      keyId: 'k1',
      buildId: 'line-macro-hardcode-globals',
      enableChecksum: false,
      seed: 17n
    });
    await expect(executeLua(result.output)).resolves.toBe(104);
  }, 30000);

  it('preserves proxied VM upvalues after closure churn and gc proxies', async () => {
    const source = [
      'local readers = {}',
      'for i = 1, 25 do',
      '  local prefix = "p" .. i',
      '  readers[i] = function()',
      '    return prefix .. ":ok"',
      '  end',
      '  collectgarbage()',
      'end',
      'collectgarbage()',
      'collectgarbage()',
      'for i = 1, 25 do',
      '  local expected = "p" .. i .. ":ok"',
      '  if readers[i]() ~= expected then',
      '    error("bad upvalue concat " .. i)',
      '  end',
      'end',
      'readers = nil',
      'collectgarbage()',
      'collectgarbage()',
      'return "done"'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: opts,
      keyId: 'k1',
      buildId: 'upvalue-gc',
      enableChecksum: false,
      seed: 23n
    });
    const newproxyPrelude = [
      'function newproxy()',
      '  return setmetatable({}, { __gc = function() end })',
      'end'
    ].join('\n');
    await expect(executeLua(`${newproxyPrelude}\n${result.output}`)).resolves.toBe('done');
  }, 30000);

  it('keeps proxied VM upvalues alive for callbacks after top-level cleanup', async () => {
    const source = [
      'local makeButton, panel',
      'panel = { buttons = {} }',
      'makeButton = function(name, cb)',
      '  local button = { Name = name }',
      '  button.Fire = function()',
      '    return cb(button.Name)',
      '  end',
      '  panel.buttons[name] = button',
      '  return button',
      'end',
      '_G.saved = makeButton("parts", function(label)',
      '  local nested = makeButton("nested", function()',
      '    return "ok"',
      '  end)',
      '  return label .. ":" .. nested.Fire()',
      'end)'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.encryptStrings.enabled = false;
    opts.splitStrings.enabled = false;
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: opts,
      keyId: 'k1',
      buildId: 'post-top-callback',
      enableChecksum: false,
      seed: 29n
    });
    const factory = new LuaFactory();
    const lua = await factory.createEngine();
    try {
      await lua.doString(result.output);
      await lua.doString('collectgarbage(); collectgarbage()');
      await expect(lua.doString('return _G.saved.Fire()')).resolves.toBe('parts:ok');
    } finally {
      lua.global.close();
    }
  }, 30000);

  it('preserves wrapped method-chain elements with proxied callback upvalues', async () => {
    const source = [
      'local calls = {}',
      'local pcMode = "origin"',
      'local pcRingSize = 10',
      'local pcUseCFrame = false',
      'local tab = {}',
      'local function makeElem(opts)',
      '  return { Value = opts.Value }',
      'end',
      'function tab:Section(opts) return nil end',
      'function tab:Toggle(opts) return makeElem(opts) end',
      'function tab:Slider(opts) return makeElem(opts) end',
      'function tab:Dropdown(opts) return makeElem(opts) end',
      "local methods = {'Toggle','Slider','Dropdown'}",
      'local function wrap(t)',
      '  for _, name in ipairs(methods) do',
      '    local orig = t[name]',
      '    t[name] = function(self, opts, ...)',
      '      opts = opts or {}',
      '      local chain = {}',
      '      local elem',
      '      opts.Callback = function(newVal, ...)',
      '        if elem and newVal ~= nil and type(elem.Value) ~= "table" then',
      '          elem.Value = newVal',
      '        end',
      '        for _, fn in ipairs(chain) do pcall(fn, newVal, ...) end',
      '      end',
      '      elem = orig(self, opts, ...)',
      '      if type(elem) == "table" then',
      '        elem.OnChanged = function(eSelf, fn)',
      '          table.insert(chain, fn)',
      '          local v = eSelf.Value.Default',
      '          if v ~= nil then pcall(fn, v) end',
      '          return eSelf',
      '        end',
      '      end',
      '      return elem',
      '    end',
      '  end',
      'end',
      'wrap(tab)',
      'local Tabs = { Parts = tab }',
      "local PatternsGroup = Tabs.Parts; Tabs.Parts:Section({ Title = 'Patterns', TextSize = 20 })",
      "local PartsSetGroup = Tabs.Parts; Tabs.Parts:Section({ Title = 'Settings & Advanced', TextSize = 20 })",
      "local pcPatternMap = { Origin = 'origin', Ring = 'ring' }",
      "PatternsGroup:Dropdown({ Title = 'Pattern', Value = { Default = 'Origin' } }):OnChanged(function(v) pcMode = pcPatternMap[v] or 'origin'; calls[#calls+1] = pcMode end)",
      "PatternsGroup:Slider({ Title = 'Ring Size', Value = { Default = 10 } }):OnChanged(function(v) pcRingSize = v; calls[#calls+1] = pcRingSize end)",
      "PartsSetGroup:Toggle({ Title = 'Use CFrame', Value = { Default = false } }):OnChanged(function(v) pcUseCFrame = v; calls[#calls+1] = pcUseCFrame end)",
      'return calls[1] .. ":" .. tostring(calls[2]) .. ":" .. tostring(calls[3])'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    for (const seed of [1n, 7n, 23n, 29n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `wrapped-onchanged-${seed}`,
        enableChecksum: false,
        seed
      });
      await expect(executeLua(result.output)).resolves.toBe('origin:10:false');
    }
  }, 30000);

  it('keeps early proxied string locals alive through delayed UI callback setup', async () => {
    const churn = Array.from({ length: 160 }, (_, i) => [
      `local holder${i} = "h${i}"`,
      `local function reader${i}() return holder${i} end`,
      `_G["reader${i}"] = reader${i}`
    ].join('\n')).join('\n');
    const source = [
      'local pcMode = "origin"',
      'local calls = {}',
      churn,
      'local tab = {}',
      'function tab:Section(opts) return nil end',
      'function tab:Dropdown(opts)',
      '  return { Value = opts.Value }',
      'end',
      "local methods = {'Dropdown'}",
      'local function wrap(t)',
      '  for _, name in ipairs(methods) do',
      '    local orig = t[name]',
      '    t[name] = function(self, opts, ...)',
      '      local chain = {}',
      '      local elem = orig(self, opts, ...)',
      '      elem.OnChanged = function(eSelf, fn)',
      '        table.insert(chain, fn)',
      '        fn(eSelf.Value.Default)',
      '        return eSelf',
      '      end',
      '      return elem',
      '    end',
      '  end',
      'end',
      'wrap(tab)',
      'local Tabs = { Parts = tab }',
      "local PatternsGroup = Tabs.Parts; Tabs.Parts:Section({ Title = 'Patterns' })",
      "local map = { Origin = 'origin', Ring = 'ring' }",
      "PatternsGroup:Dropdown({ Title = 'Pattern', Value = { Default = 'Ring' } }):OnChanged(function(v)",
      "  pcMode = map[v] or 'origin'",
      '  calls[#calls+1] = pcMode',
      'end)',
      'return calls[1]'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    for (const seed of [1n, 7n, 23n, 29n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `early-ui-callback-${seed}`,
        enableChecksum: false,
        seed
      });
      await expect(executeLua(result.output)).resolves.toBe('ring');
    }
  }, 120000);

  it('keeps proxied string upvalues assignable after the defining function returns', async () => {
    const source = [
      'local saved',
      'local function setup()',
      '  local pcMode = "origin"',
      '  local map = { Origin = "origin", Ring = "ring" }',
      '  saved = function(v)',
      '    pcMode = map[v] or "origin"',
      '    return pcMode',
      '  end',
      'end',
      'setup()',
      'collectgarbage()',
      'collectgarbage()',
      'return saved("Ring")'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    for (const seed of [1n, 7n, 23n, 29n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `post-return-string-upvalue-${seed}`,
        enableChecksum: false,
        seed
      });
      await expect(executeLua(result.output)).resolves.toBe('ring');
    }
  }, 30000);

  it('keeps proxied block callback locals alive in VM-last large builds', async () => {
    const padding = Array.from(
      { length: 1400 },
      (_, i) => `-- large-input padding ${i} abcdefghijklmnopqrstuvwxyz0123456789`
    ).join('\n');
    const source = [
      padding,
      'local calls = {}',
      'local tab = {}',
      'local function makeElem(opts)',
      '  return { Value = opts.Value }',
      'end',
      'function tab:Section(opts) return nil end',
      'function tab:Dropdown(opts) return makeElem(opts) end',
      'local methods = { "Dropdown" }',
      'local function wrap(t)',
      '  for _, name in ipairs(methods) do',
      '    local orig = t[name]',
      '    t[name] = function(self, opts, ...)',
      '      opts = opts or {}',
      '      local chain = {}',
      '      local elem = orig(self, opts, ...)',
      '      elem.OnChanged = function(eSelf, fn)',
      '        table.insert(chain, fn)',
      '        local v = eSelf.Value',
      '        if v ~= nil then pcall(fn, v) end',
      '        return eSelf',
      '      end',
      '      return elem',
      '    end',
      '  end',
      'end',
      'wrap(tab)',
      'do',
      '  local mode = "origin"',
      '  local map = { Origin = "origin", Ring = "ring" }',
      '  local group = tab',
      '  group:Section({ Title = "Patterns" })',
      '  group:Dropdown({ Title = "Pattern", Value = "Ring" }):OnChanged(function(v)',
      '    if not v then return end',
      '    mode = map[v] or "origin"',
      '    calls[1] = mode',
      '  end)',
      'end',
      'return calls[1]'
    ].join('\n');
    expect(Buffer.byteLength(source, 'utf8')).toBeGreaterThan(64 * 1024);
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.numbersToExpressions.enabled = true;
    opts.numbersToExpressions.passes = 3;
    opts.addVararg.enabled = true;
    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: opts,
      keyId: 'k1',
      buildId: 'large-vm-last-proxied-block-callback',
      enableChecksum: false,
      seed: 7n
    });
    expect(result.warnings.join('\n')).toContain('Large script detected');
    await expect(executeLua(result.output)).resolves.toBe('ring');
  }, 60000);

  it('keeps VM upvalue proxies closure-owned instead of GC-owned', async () => {
    const source = [
      'local saved',
      'do',
      '  local mode = "origin"',
      '  local map = { Ring = "ring" }',
      '  saved = function(v)',
      '    collectgarbage()',
      '    collectgarbage()',
      '    mode = map[v] or "origin"',
      '    return mode',
      '  end',
      'end',
      'collectgarbage()',
      'collectgarbage()',
      'return saved("Ring")'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.encryptStrings.enabled = false;
    opts.splitStrings.enabled = false;
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.addVararg.enabled = true;
    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: opts,
      keyId: 'k1',
      buildId: 'closure-owned-upvalue-proxies',
      enableChecksum: false,
      seed: 31337n
    });
    expect(result.output).not.toContain('__gc');
    await expect(executeLua(result.output)).resolves.toBe('ring');
  }, 30000);

  it.each([1n, 7n, 83n, 31337n])('keeps late do-block UI builder locals alive until lexical cleanup (seed %s)', async seed => {
    const controls = Array.from(
      { length: 18 },
      (_, i) => `PartsSetGroup:Slider({ Title = "S${i}", Value = { Default = ${i + 1} } }):OnChanged(function(v) pcSpeed = tostring(v) end)`
    ).join('\n');
    const source = [
      'local calls = {}',
      'local tab = {}',
      'local function makeElem(opts) return { Value = opts.Value } end',
      'function tab:Section(opts) return nil end',
      'function tab:Dropdown(opts) return makeElem(opts) end',
      'function tab:Slider(opts) return makeElem(opts) end',
      'local methods = { "Dropdown", "Slider" }',
      'local function wrap(t)',
      '  for _, name in ipairs(methods) do',
      '    local orig = t[name]',
      '    t[name] = function(self, opts, ...)',
      '      local elem = orig(self, opts or {}, ...)',
      '      elem.OnChanged = function(eSelf, fn)',
      '        local v = eSelf.Value',
      '        if type(v) == "table" then v = v.Default end',
      '        if v ~= nil then pcall(fn, v) end',
      '        return eSelf',
      '      end',
      '      return elem',
      '    end',
      '  end',
      'end',
      'wrap(tab)',
      'local Tabs = { Parts = tab }',
      'do',
      '  local pcMode = "origin"',
      '  local pcSpeed = "10"',
      '  local PatternsGroup = Tabs.Parts; Tabs.Parts:Section({ Title = "Patterns" })',
      '  local PartsSetGroup = Tabs.Parts; Tabs.Parts:Section({ Title = "Settings" })',
      '  local pcPatternMap = { Origin = "origin", Ring = "ring" }',
      '  PatternsGroup:Dropdown({ Title = "Pattern", Value = "Origin" }):OnChanged(function(v)',
      '    pcMode = pcPatternMap[v] or "origin"',
      '    calls[#calls+1] = pcMode',
      '  end)',
      controls,
      '  calls[#calls+1] = pcMode',
      'end',
      'return calls[1] .. ":" .. calls[#calls]'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.numbersToExpressions.enabled = true;
    opts.numbersToExpressions.passes = 3;
    opts.addVararg.enabled = true;

    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: opts,
      keyId: 'k1',
      buildId: `late-do-block-ui-${seed}`,
      enableChecksum: false,
      seed
    });
    await expect(executeLua(result.output)).resolves.toBe('origin:origin');
  }, 30000);

  it('orders immediate callback closure factories after proxied upvalue initialization', async () => {
    const source = [
      'local calls = {}',
      'local function fire(fn)',
      '  return fn("Ring")',
      'end',
      'do',
      '  local mode = "origin"',
      '  local map = { Ring = "ring" }',
      '  local function attach()',
      '    return fire(function(v)',
      '      mode = map[v] or "origin"',
      '      calls[#calls+1] = mode',
      '      return mode',
      '    end)',
      '  end',
      '  local result = attach()',
      '  calls[#calls+1] = result',
      'end',
      'return calls[1] .. ":" .. calls[2]'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.numbersToExpressions.enabled = true;
    opts.numbersToExpressions.passes = 3;
    opts.addVararg.enabled = true;

    for (const seed of [1n, 7n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `immediate-callback-upvalue-order-${seed}`,
        enableChecksum: false,
        seed
      });
      await expect(executeLua(result.output)).resolves.toBe('ring:ring');
    }
  }, 30000);

  it('keeps proxied numeric callback upvalues usable in later arithmetic', async () => {
    const source = [
      'local saved',
      'do',
      '  local speed = 10',
      '  local angle = 0',
      '  local function fire(fn)',
      '    fn(20)',
      '  end',
      '  fire(function(v)',
      '    speed = v',
      '  end)',
      '  saved = function(dt)',
      '    angle = angle + dt * speed * 0.5',
      '    return angle',
      '  end',
      'end',
      'return saved(0.2)'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.numbersToExpressions.enabled = true;
    opts.numbersToExpressions.passes = 3;
    opts.addVararg.enabled = true;

    for (const seed of [1n, 2n, 3n, 5n, 7n, 23n, 29n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `numeric-callback-upvalue-${seed}`,
        enableChecksum: false,
        seed
      });
      const value = await executeLua(result.output);
      expect(Number(value)).toBeCloseTo(2, 6);
    }
  }, 30000);

  it('keeps Parts-style proxied controller state numeric through callback setup', async () => {
    const source = [
      'local tickController',
      'do',
      '  local mode = "origin"',
      '  local patternMap = { Ring = "ring" }',
      '  local angle = 0',
      '  local wave = 0',
      '  local speed = 10',
      '  local ringSize = 10',
      '  local function onChanged(value, fn)',
      '    fn(value)',
      '  end',
      '  onChanged("Ring", function(v)',
      '    mode = patternMap[v] or "origin"',
      '  end)',
      '  onChanged(20, function(v)',
      '    speed = v',
      '  end)',
      '  onChanged(12, function(v)',
      '    ringSize = v',
      '  end)',
      '  tickController = function(dt)',
      '    angle = angle + dt * speed * 0.5',
      '    wave = wave + dt * speed * 0.3',
      '    if mode == "ring" then',
      '      return math.floor((math.cos(angle) * ringSize + math.sin(wave) * ringSize) * 1000 + 0.5)',
      '    end',
      '    return 0',
      '  end',
      'end',
      'return tickController(0.2)'
    ].join('\n');
    const opts = runtimeSafeDefaultOptions();
    opts.proxifyLocals.enabled = true;
    opts.proxifyLocals.literalType = 'any';
    opts.splitStrings.concatenationType = 'custom';
    opts.controlFlow.enabled = true;
    opts.mba.enabled = true;
    opts.numbersToExpressions.enabled = true;
    opts.numbersToExpressions.passes = 3;
    opts.addVararg.enabled = true;

    const expected = Math.floor((Math.cos(2) * 12 + Math.sin(1.2) * 12) * 1000 + 0.5);
    for (const seed of [1n, 7n, 23n, 29n, 83n, 31337n]) {
      const result = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'k1',
        buildId: `parts-controller-numeric-state-${seed}`,
        enableChecksum: false,
        seed
      });
      await expect(executeLua(result.output)).resolves.toBe(expected);
    }
  }, 30000);

  it('keeps runtime loader shells for large Luau scripts', async () => {
    const source = Array.from({ length: 4200 }, (_, i) => `local value_${i} = ${i}; print(value_${i})`).join('\n');
    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: luarisOptionsFromLegacyPreset('Minify'),
      keyId: 'k1',
      buildId: 'b-large',
      enableChecksum: false,
      seed: 3n,
      loaderLayers: 3,
      bloat: true,
      decoyFacade: true
    });

    expect(result.warnings.join('\n')).not.toMatch(/skipped runtime packing|outer loader shells/);
    expect(result.output).toContain('loadstring or load');
  }, 30000);
});
