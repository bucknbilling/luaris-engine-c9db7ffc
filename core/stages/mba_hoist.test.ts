// Execution test for MBA and N2E loop-invariant hoisting. MBA rewrites integer
// constants into bit32 expression trees; the hoisting pass lifts the ones
// inside loops to the top of the enclosing function so they compute once per
// call instead of once per iteration. Coverage is unchanged — this test just
// pins that a build with MBA on, over loops (including nested loops and
// constants inside a function called from a loop), still runs and produces the
// exact same result as the plain script. If the hoist ever corrupts scope or
// ordering, the output value changes or the chunk fails to load, and this
// catches it. The reference value 9225 was computed by running the plain
// script under luau.
import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { starterLuarisOptions, defaultLuarisOptions } from '../options.js';

const SCRIPT = `
local function mul(x) return x * 3 + 7 end
local total = 0
for i = 1, 50 do
  local s = 0
  for j = 1, 20 do
    s = (s + j * 5 + 100) % 997
  end
  total = (total + mul(i) + s + 42) % 1000000
end
print("total=" .. total)
`;
const EXPECTED = 'total=9225';

async function runObfuscated(seed: bigint, opts: ReturnType<typeof defaultLuarisOptions>): Promise<string> {
  const r = await obfuscate({ source: SCRIPT, target: 'LuaU', options: opts, keyId: 'k', buildId: 'b', seed, enableChecksum: false });
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...a: unknown[]) => log.push(a.map(String).join('\t')));
  try {
    await lua.doString(r.output);
    return log.join('\n');
  } finally { lua.global.close(); }
}

describe('MBA loop-invariant hoisting', () => {
  // MBA on, VM off — isolates the hoist so a scope/ordering bug surfaces as a
  // wrong value or a load failure rather than being masked by the VM.
  it('runs correctly with MBA over loops, VM off', async () => {
    for (const seed of [1n, 7n, 42n, 31337n]) {
      const opts = defaultLuarisOptions();
      opts.mba.enabled = true;
      opts.mba.threshold = 1;
      opts.vm.enabled = false;
      opts.controlFlow.enabled = false;
      opts.constantArray.enabled = false;
      opts.splitStrings.enabled = false;
      opts.encryptStrings.enabled = false;
      opts.antiTamper.enabled = false;
      opts.antiExecutor.enabled = false;
      opts.proxifyLocals.enabled = false;
      opts.addVararg.enabled = false;
      opts.wrapInFunction.enabled = false;
      opts.numbersToExpressions.enabled = false;
      const got = await runObfuscated(seed, opts);
      expect(got, `seed=${seed}`).toContain(EXPECTED);
    }
  }, 60000);

  // N2E hoisting, VM off — same isolation for NumbersToExpressions.
  it('runs correctly with N2E over loops, VM off', async () => {
    for (const seed of [1n, 7n, 42n, 31337n]) {
      const opts = defaultLuarisOptions();
      opts.numbersToExpressions.enabled = true;
      opts.numbersToExpressions.threshold = 1;
      opts.numbersToExpressions.passes = 2;
      opts.mba.enabled = false;
      opts.vm.enabled = false;
      opts.controlFlow.enabled = false;
      opts.constantArray.enabled = false;
      opts.splitStrings.enabled = false;
      opts.encryptStrings.enabled = false;
      opts.antiTamper.enabled = false;
      opts.antiExecutor.enabled = false;
      opts.proxifyLocals.enabled = false;
      opts.addVararg.enabled = false;
      opts.wrapInFunction.enabled = false;
      const got = await runObfuscated(seed, opts);
      expect(got, `seed=${seed}`).toContain(EXPECTED);
    }
  }, 60000);

  // Full extreme preset (MBA + N2E + VM + everything) still produces the same
  // result — the post-VM N2E pass must NOT hoist (would blow the local limit).
  it('runs correctly under the full extreme preset', async () => {
    for (const seed of [1n, 7n, 99n, 12345n]) {
      const got = await runObfuscated(seed, starterLuarisOptions('extreme'));
      expect(got, `seed=${seed}`).toContain(EXPECTED);
    }
  }, 60000);
});
