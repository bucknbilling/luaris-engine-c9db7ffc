import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions, starterLuarisOptions } from '../options.js';

// The VM represented every multi-value (args, varargs, returns, call results)
// as {...}+unpack, which drops trailing nils — so select('#', ...) and exact
// argument counts were wrong under the VM. All multi-value containers now carry
// an explicit .n (table.pack semantics). These pin the counts against native.

function optsFor(flags: string[]) {
  const o = defaultLuarisOptions();
  for (const k of [
    'vm', 'splitStrings', 'encryptStrings', 'constantArray', 'controlFlow',
    'mba', 'numbersToExpressions', 'antiTamper', 'antiExecutor', 'antiEmulation',
    'proxifyLocals', 'addVararg', 'wrapInFunction'
  ] as const) {
    o[k].enabled = false;
  }
  for (const f of flags) (o as any)[f].enabled = true;
  return o;
}

async function run(code: string): Promise<string> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...a: unknown[]) => log.push(a.map(String).join(' ')));
  try {
    await lua.doString(code);
    return log.join('\n');
  } finally {
    lua.global.close();
  }
}

const PROG = `
local function count(...) return select('#', ...) end
print(count(1, nil, nil))              -- 3
print(count())                          -- 0
print(count(nil, nil))                  -- 2
local function forward(...) return count(...) end
print(forward(1, nil, nil))            -- 3
local function multi() return 1, nil, nil end
print(select('#', multi()))            -- 3
local function named(a, b, ...) return a, b, select('#', ...) end
print(named("x", nil, 9, nil))         -- x  nil  2
local t = table.pack(1, nil, 3, nil)
print(t.n, t[1], t[3])                  -- 4  1  3
local function passthrough(...) return ... end
print(select('#', passthrough(nil, nil, nil)))  -- 3
`;

describe('VM vararg trailing nils', () => {
  const configs: Array<[string, () => any]> = [
    ['none', () => optsFor([])],
    ['vm', () => optsFor(['vm'])],
    ['vm+n2e', () => optsFor(['vm', 'numbersToExpressions'])],
    ['vm+proxify', () => optsFor(['vm', 'proxifyLocals'])],
    ['extreme', () => starterLuarisOptions('extreme')]
  ];

  for (const [name, mk] of configs) {
    it(`preserves argument counts (${name})`, async () => {
      const expected = await run(PROG);
      const r = await obfuscate({
        source: PROG,
        target: 'LuaU',
        options: mk(),
        keyId: 'vn',
        buildId: name,
        seed: 7n,
        enableChecksum: false
      });
      const got = (await run(r.output))
        .split('\n')
        .filter((l) => !l.includes('luaris.xyz'))
        .join('\n');
      expect(got).toBe(expected);
    }, 30000);
  }
});
