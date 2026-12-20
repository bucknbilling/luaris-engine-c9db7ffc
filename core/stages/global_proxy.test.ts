import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions, starterLuarisOptions } from '../options.js';

// GlobalProxy routes global variable access through a captured environment so the
// global names a script touches become pooled/encrypted strings instead of
// plaintext. These pin (1) that custom global names no longer appear and (2)
// that reads, writes, calls, aliased builtins, and forward references (mutual
// recursion via globals) all keep their exact behavior.

function encOnly() {
  const o = defaultLuarisOptions();
  for (const k of [
    'vm', 'splitStrings', 'constantArray', 'controlFlow', 'mba',
    'numbersToExpressions', 'antiTamper', 'antiExecutor', 'antiEmulation',
    'proxifyLocals', 'addVararg', 'wrapInFunction'
  ] as const) {
    o[k].enabled = false;
  }
  o.encryptStrings.enabled = true;
  return o;
}

async function run(code: string): Promise<string> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...a: unknown[]) => log.push(a.map(String).join(' ')));
  await lua.doString('ZZExternReadQQ = 100; ZZExternCallQQ = function(x) return x * 2 end');
  try {
    await lua.doString(code);
    return log.join('\n');
  } finally {
    lua.global.close();
  }
}

const PROG = `
function ZZIsEvenQQ(n) if n == 0 then return true else return ZZIsOddQQ(n - 1) end end
function ZZIsOddQQ(n) if n == 0 then return false else return ZZIsEvenQQ(n - 1) end end
local a = ZZExternReadQQ + ZZExternReadQQ + ZZExternReadQQ  -- read-only, aliased
local b = ZZExternCallQQ(21)                                 -- external call
ZZMutQQ = 9                                                  -- write
ZZMutQQ = ZZMutQQ + 1                                        -- read+write
print(tostring(ZZIsEvenQQ(10)), tostring(ZZIsOddQQ(7)), a, b, ZZMutQQ)
`;

const CUSTOM_NAMES = ['ZZIsEvenQQ', 'ZZIsOddQQ', 'ZZExternReadQQ', 'ZZExternCallQQ', 'ZZMutQQ'];

describe('GlobalProxy', () => {
  it('keeps exact behavior including mutual recursion via globals (enc only)', async () => {
    const expected = await run(PROG);
    const r = await obfuscate({
      source: PROG, target: 'LuaU', options: encOnly(),
      keyId: 'gp', buildId: 'enc', seed: 3n, enableChecksum: false
    });
    const got = (await run(r.output)).split('\n').filter((l) => !l.includes('luaris.xyz')).join('\n');
    expect(got).toBe(expected);
    // Extreme preset ships threaded VM dispatch; the larger output compiles
    // slower in the wasmoon test runtime, so allow more time.
  }, 90000);

  it('keeps exact behavior at the extreme preset', async () => {
    const expected = await run(PROG);
    const r = await obfuscate({
      source: PROG, target: 'LuaU', options: starterLuarisOptions('extreme'),
      keyId: 'gp', buildId: 'ex', seed: 3n, enableChecksum: false
    });
    const got = (await run(r.output)).split('\n').filter((l) => !l.includes('luaris.xyz')).join('\n');
    expect(got).toBe(expected);
    // Extreme preset ships threaded VM dispatch; the larger output compiles
    // slower in the wasmoon test runtime, so allow more time.
  }, 90000);

  it('does not leak custom global names', async () => {
    const r = await obfuscate({
      source: PROG, target: 'LuaU', options: starterLuarisOptions('extreme'),
      keyId: 'gp', buildId: 'leak', seed: 3n, enableChecksum: false
    });
    for (const name of CUSTOM_NAMES) {
      expect(r.output, `global ${name} leaked`).not.toContain(name);
    }
  }, 90000);

  it('is disabled when hardcodeGlobals is on (no double transform)', async () => {
    const o = starterLuarisOptions('extreme');
    (o as any).hardcodeGlobals = true;
    const r = await obfuscate({
      source: PROG, target: 'LuaU', options: o,
      keyId: 'gp', buildId: 'hc', seed: 3n, enableChecksum: false
    });
    // Still must execute correctly (hardcodeGlobals path owns globals here).
    const expected = await run(PROG);
    const got = (await run(r.output)).split('\n').filter((l) => !l.includes('luaris.xyz')).join('\n');
    expect(got).toBe(expected);
    // Extreme preset ships threaded VM dispatch; the larger output compiles
    // slower in the wasmoon test runtime, so allow more time.
  }, 90000);
});
