import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const ALL = ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction'];

const SCRIPT = `
local function fact(n)
  if n <= 1 then return 1 end
  return n * fact(n-1)
end
local function fib(n)
  if n < 2 then return n end
  return fib(n-1) + fib(n-2)
end
print("fact5=" .. fact(5))
print("fib10=" .. fib(10))
`;

async function runWithSeed(seed: bigint): Promise<{ ok: boolean; got: string; err?: string }> {
  const opts = defaultLuarisOptions();
  for (const f of ALL) (opts as any)[f].enabled = true;
  let r;
  try {
    r = await obfuscate({ source: SCRIPT, target: 'LuaU', options: opts, keyId: 'k', buildId: 'b', seed, enableChecksum: false });
  } catch (e) { return { ok: false, got: '', err: 'OBFUSCATE: ' + (e as Error).message }; }
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...a: unknown[]) => log.push(a.map(String).join('\t')));
  try {
    await lua.doString(r.output);
    return { ok: true, got: log.join('\n') };
  } catch (e) { return { ok: false, got: log.join('\n'), err: 'EXEC: ' + (e as Error).message }; }
  finally { lua.global.close(); }
}

describe('seed stability', () => {
  for (const seed of [1n, 7n, 42n, 100n, 999n, 31337n, 65537n, 1234567n, 99999999n]) {
    it(`seed=${seed}`, async () => {
      const r = await runWithSeed(seed);
      if (!r.ok) throw new Error(`seed=${seed}: ${r.err} | ${r.got.slice(0,200)}`);
      const lines = r.got.split('\n');
      expect(lines).toContain('fact5=120');
      expect(lines).toContain('fib10=55');
    }, 60000);
  }
});
