import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { buildLuarisPlan, type LuarisOptionsInput } from '../options.js';
import { luarisPlanToRustConfig } from '../rust_config.js';
import { runLuarisRustStage } from './rust_runtime.js';

async function run(code: string): Promise<unknown> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  try {
    return await lua.doString(code);
  } finally {
    lua.global.close();
  }
}

// Reference run: define omit macros as passthrough and run the raw script.
const OMIT_DEFS = [
  'local function LUARIS_OMIT(f) return f end',
  'local function MV_OMIT(f) return f end',
  'local function LPH_NO_VIRTUALIZE(f) return f end'
].join('\n');

function expectedResult(src: string): Promise<unknown> {
  return run(`${OMIT_DEFS}\n${src}`);
}

// Heavy options so omit is exercised against VM + string-enc + CFF.
const OPTS: LuarisOptionsInput = {
  vm: { enabled: true },
  encryptStrings: { enabled: true },
  controlFlow: { enabled: true }
};

async function obfRun(src: string, implementation: 'opal' | 'onyx' = 'opal'): Promise<{ result: unknown; output: string }> {
  const r = await obfuscate({
    source: src, target: 'LuaU', options: { ...OPTS, vm: { ...OPTS.vm, implementation } },
    keyId: 'k', buildId: 'b', enableChecksum: true, seed: 5n
  });
  return { result: await run(r.output), output: r.output };
}

async function coreOutput(src: string): Promise<string> {
  const seed = 5n;
  const plan = buildLuarisPlan({
    source: src,
    target: 'LuaU',
    options: OPTS,
    seed
  });
  return runLuarisRustStage({
    source: src,
    config: luarisPlanToRustConfig(plan, seed)
  });
}

describe('true per-region omit — no capture (verbatim lift)', () => {
  it('lifts an eligible function to native — correct AND unobfuscated', async () => {
    const src = [
      'local f = LUARIS_OMIT(function(a, b)',
      '  local s = "OMIT_MARKER_XYZ"',
      '  return a + b + string.len(s)',
      'end)',
      'return f(10, 20)'
    ].join('\n');
    const { result } = await obfRun(src);
    expect(result).toBe(await expectedResult(src)); // 45
    // The production full shell is packed, so inspect the native core boundary
    // to prove the omitted body bypassed string encryption.
    expect(await coreOutput(src)).toContain('OMIT_MARKER_XYZ');
  }, 30000);
});

describe('true per-region omit — WITH upvalue capture (closure conversion)', () => {
  it('reads an enclosing local — boxed + lifted, runs correctly', async () => {
    const src = [
      'local base = 100',
      'local f = LUARIS_OMIT(function(x)',
      '  local s = "CAP_MARK_A"',
      '  return base + x + string.len(s)',
      'end)',
      'return f(5)'
    ].join('\n');
    const { result } = await obfRun(src);
    expect(result).toBe(await expectedResult(src)); // 100 + 5 + 10 = 115
    // Prove the capturing function was lifted, not the safe fallback.
    expect(await coreOutput(src)).toContain('CAP_MARK_A');
  }, 30000);

  it('writes an enclosing local — shared mutation across calls is correct', async () => {
    const src = [
      'local total = 0',
      'local add = LUARIS_OMIT(function(x) total = total + x end)',
      'add(3); add(4)',
      'return total'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 7
  }, 30000);

  it('PER-ITERATION capture: a fresh loop-body local boxed each iteration', async () => {
    const src = [
      'local fns = {}',
      'for i = 1, 3 do',
      '  local v = i * 10',
      '  fns[i] = LUARIS_OMIT(function() local _m = "PERITER_MARK" return v + #_m * 0 end)',
      'end',
      'return fns[1]() + fns[2]() + fns[3]()'
    ].join('\n');
    const { result } = await obfRun(src);
    expect(result).toBe(await expectedResult(src)); // 10+20+30 = 60
    // Prove the per-iteration capture was lifted, not the safe fallback.
    expect(await coreOutput(src)).toContain('PERITER_MARK');
  }, 30000);

  it('a captured local shared between the omit fn AND obfuscated code stays in sync', async () => {
    const src = [
      'local c = 5',
      'local f = LUARIS_OMIT(function() return c end)',
      'c = c + 1',
      'return f() + c'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 6 + 6 = 12
  }, 30000);

  it('an omit fn returning a closure over a captured local is correct', async () => {
    const src = [
      'local secret = 42',
      'local make = LUARIS_OMIT(function() return function() return secret end end)',
      'return make()()'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 42
  }, 30000);

  it('a captured local FUNCTION is called correctly through its box', async () => {
    const src = [
      'local cb = function(n) return n * 3 end',
      'local run = LUARIS_OMIT(function(x) return cb(x) end)',
      'return run(7)'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 21
  }, 30000);

  it.each(['opal', 'onyx'] as const)('control flow inside the omit body with a captured counter is correct in %s', async implementation => {
    const src = [
      'local hits = 0',
      'local f = LUARIS_OMIT(function(x) if x > 0 then hits = hits + 1 end return hits end)',
      'f(1); f(-1)',
      'return f(2)'
    ].join('\n');
    expect((await obfRun(src, implementation)).result).toBe(await expectedResult(src)); // 2
  }, 30000);

  it('a captured TABLE mutated through the box is correct', async () => {
    const src = [
      'local t = {}',
      'local push = LUARIS_OMIT(function(v) t[#t + 1] = v end)',
      'push(10); push(20)',
      'return t[1] + t[2] + #t'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 10 + 20 + 2 = 32
  }, 30000);

  it('multiple captured locals box independently', async () => {
    const src = [
      'local a = 3',
      'local total = 0',
      'local step = LUARIS_OMIT(function() total = total + a; a = a + 1 end)',
      'step(); step(); step()',
      'return total * 100 + a'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // a:3,4,5,6 total:3+4+5=12 -> 1206
  }, 30000);
});

describe('true per-region omit — loop & parameter captures now LIFT (uniform boxing)', () => {
  it('captures the loop CONTROL variable per-iteration — lifted + correct', async () => {
    const src = [
      'local fns = {}',
      'for i = 1, 3 do fns[i] = LUARIS_OMIT(function() local _m = "LOOPVAR_MARK" return i + #_m * 0 end) end',
      'return fns[1]() + fns[2]() + fns[3]()'
    ].join('\n');
    const { result } = await obfRun(src);
    expect(result).toBe(await expectedResult(src)); // 1+2+3 = 6
    expect(await coreOutput(src)).toContain('LOOPVAR_MARK');
  }, 30000);

  it('captures an enclosing function PARAMETER — lifted + correct', async () => {
    const src = [
      'local function outer(p)',
      '  local g = LUARIS_OMIT(function() local _m = "PARAM_MARK" return p * 2 + #_m * 0 end)',
      '  return g()',
      'end',
      'return outer(21)'
    ].join('\n');
    const { result } = await obfRun(src);
    expect(result).toBe(await expectedResult(src)); // 42
    expect(await coreOutput(src)).toContain('PARAM_MARK');
  }, 30000);

  it('captures a multi-declaration local — lifted + correct', async () => {
    const src = [
      'local a, b = 7, 9',
      'local f = LUARIS_OMIT(function() return a * b end)',
      'a = a + 1',
      'return f()'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // (7+1)*9 = 72
  }, 30000);
});

describe('true per-region omit — genuinely unboxable falls back (still correct)', () => {
  it('nested omit → outer not lifted, still correct', async () => {
    const src = [
      'local f = LUARIS_OMIT(function(x)',
      '  local g = LUARIS_OMIT(function(y) return y * 2 end)',
      '  return g(x) + 1',
      'end)',
      'return f(5)'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 11
  }, 30000);
});

describe('true per-region omit — multiple + hot loop', () => {
  it('multiple omits (eligible + capturing) all run', async () => {
    const src = [
      'local k = 100',
      'local a = LUARIS_OMIT(function(n) return n * 2 end)',
      'local b = MV_OMIT(function(n) return n + k end)',
      'return a(5) + b(5)'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 10 + 105 = 115
  }, 30000);

  it('eligible omit in a hot loop runs correctly', async () => {
    const src = [
      'local step = LUARIS_OMIT(function(acc, n) return acc + n * n end)',
      'local total = 0',
      'for i = 1, 100 do total = step(total, i) end',
      'return total'
    ].join('\n');
    expect((await obfRun(src)).result).toBe(await expectedResult(src)); // 338350
  }, 30000);
});
