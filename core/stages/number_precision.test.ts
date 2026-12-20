import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

// Two precision bugs used to silently corrupt numbers:
//  1. The unparser serialized folded numbers with %.14g, so `2^53` emitted
//     9007199254740992 as 9007199254741000 (off by 40).
//  2. NumbersToExpressions accepted decompositions within a 1e-9 epsilon, so
//     floats like 0.1+0.2 rewrote to a different double.
// Both are fixed; this pins the obfuscated output to match native execution.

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
print(2^53)
print(9007199254740992)
print(0.1 + 0.2)
print(123456789012345)
print(1e10, 0xFF, math.pi)
print(3.141592653589793)
print(-2^40, 2^40)
local sum = 0
for i = 1, 5 do sum = sum + 0.1 end
print(sum)
`;

describe('number precision', () => {
  const configs: Array<[string, string[]]> = [
    ['none', []],
    ['n2e', ['numbersToExpressions']],
    ['vm', ['vm']],
    ['n2e+vm', ['numbersToExpressions', 'vm']],
    ['all', ['vm', 'numbersToExpressions', 'mba', 'constantArray', 'encryptStrings']]
  ];

  for (const [name, flags] of configs) {
    it(`preserves exact values (${name})`, async () => {
      const expected = await run(PROG);
      const r = await obfuscate({
        source: PROG,
        target: 'LuaU',
        options: optsFor(flags),
        keyId: 'np',
        buildId: name,
        seed: 44n,
        enableChecksum: false
      });
      const got = (await run(r.output))
        .split('\n')
        .filter((l) => !l.includes('luaris.xyz'))
        .join('\n');
      expect(got).toBe(expected);
    });
  }
});
