import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

// MethodProxy rewrites `a:b(...)` so the method name `b` becomes a pooled,
// encrypted string instead of a plaintext field. These tests pin (1) that the
// method name no longer leaks and (2) that every method-call shape keeps its
// exact semantics (single receiver eval, self passing, varargs, multi-return).

function opts(withVm: boolean) {
  const o = defaultLuarisOptions();
  for (const k of [
    'vm', 'splitStrings', 'constantArray', 'controlFlow', 'mba',
    'numbersToExpressions', 'antiTamper', 'antiExecutor', 'antiEmulation',
    'proxifyLocals', 'addVararg', 'wrapInFunction'
  ] as const) {
    o[k].enabled = false;
  }
  o.encryptStrings.enabled = true; // triggers MethodProxy
  if (withVm) o.vm.enabled = true;
  return o;
}

async function runLua(code: string): Promise<string[]> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...args: unknown[]) => log.push(args.map(String).join('\t')));
  try {
    await lua.doString(code);
    return log;
  } finally {
    lua.global.close();
  }
}

async function build(src: string, withVm = false) {
  const r = await obfuscate({
    source: src,
    target: 'LuaU',
    options: opts(withVm),
    keyId: 'mp-test',
    buildId: 'mp',
    seed: 5n,
    enableChecksum: false
  });
  return r.output;
}

const PROG = `
local Widget = {}
Widget.__index = Widget
function Widget.new(n) return setmetatable({ n = n, log = {} }, Widget) end
function Widget:ZZBumpValueQQ(d) self.n = self.n + d; return self end
function Widget:ZZReadValueQQ() return self.n end
function Widget:ZZPairQQ() return self.n, self.n * 2 end
function Widget:ZZVarargsQQ(...) return select('#', ...), (...) end

local w = Widget.new(10)
w:ZZBumpValueQQ(5):ZZBumpValueQQ(3)          -- chained, variable receiver
print(w:ZZReadValueQQ())                       -- 18
local a, b = w:ZZPairQQ()                       -- multi-return
print(a, b)                                     -- 18  36
local nested = { inner = w }
print(nested.inner:ZZReadValueQQ())            -- complex receiver -> helper
local function passer(...) return w:ZZVarargsQQ(...) end
print(passer("x", "y", "z"))                    -- varargs forwarded: 3  x
`;

describe('MethodProxy', () => {
  it('does not leak method names in plaintext (no VM)', async () => {
    const out = await build(PROG, false);
    for (const name of ['ZZBumpValueQQ', 'ZZReadValueQQ', 'ZZPairQQ', 'ZZVarargsQQ']) {
      expect(out, `method name ${name} leaked`).not.toContain(name);
    }
  });

  it('does not leak method names in plaintext (with VM)', async () => {
    const out = await build(PROG, true);
    for (const name of ['ZZBumpValueQQ', 'ZZReadValueQQ', 'ZZPairQQ', 'ZZVarargsQQ']) {
      expect(out, `method name ${name} leaked`).not.toContain(name);
    }
  }, 30000);

  it('preserves method-call semantics (no VM)', async () => {
    const log = await runLua(await build(PROG, false));
    expect(log).toContain('18');
    expect(log).toContain('18\t36');
    expect(log).toContain('3\tx');
  });

  it('preserves method-call semantics (with VM)', async () => {
    const log = await runLua(await build(PROG, true));
    expect(log).toContain('18');
    expect(log).toContain('18\t36');
    expect(log).toContain('3\tx');
  }, 30000);

  it('evaluates a complex receiver exactly once', async () => {
    // If the helper double-evaluated the receiver, the counter would advance
    // twice per call. side() returns an object whose method reads a shared count.
    const src = `
local calls = 0
local box = { hit = function(self) return "ok" end }
local function side() calls = calls + 1; return box end
print(side():hit())
print(calls)  -- must be exactly 1
`;
    const log = await runLua(await build(src, false));
    expect(log).toEqual(expect.arrayContaining(['ok', '1']));
  });
});
