import { describe, it } from 'vitest';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const ALL = ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction'];

const SCRIPT = `print("hello world this is a test")`;

async function build(toggles: Record<string, boolean>): Promise<number> {
  const opts = defaultLuarisOptions();
  for (const f of ALL) (opts as any)[f].enabled = !!toggles[f];
  const r = await obfuscate({ source: SCRIPT, target: 'LuaU', options: opts, keyId: 'k', buildId: 'b', seed: 1n, enableChecksum: false, decoyFacade: false, bloat: false });
  return Buffer.byteLength(r.output, 'utf8');
}

describe('compositional size effects', () => {
  it('measure', async () => {
    const off = Object.fromEntries(ALL.map(f => [f, false]));
    const single = (f: string) => ({ ...off, [f]: true });

    const a = await build(off);
    const b = await build(single('vm'));
    const c = await build({ ...off, vm: true, antiTamper: true });
    const d = await build({ ...off, vm: true, antiTamper: true, mba: true });
    const e = await build({ ...off, vm: true, antiTamper: true, mba: true, controlFlow: true });
    const f = await build({ ...off, vm: true, antiTamper: true, mba: true, controlFlow: true, proxifyLocals: true });
    const g = await build({ ...off, vm: true, antiTamper: true, mba: true, controlFlow: true, proxifyLocals: true, numbersToExpressions: true });
    const h = await build(Object.fromEntries(ALL.map(x => [x, true])));

    console.log(`baseline: ${a}b`);
    console.log(`+vm: ${b}b (+${b-a})`);
    console.log(`+vm+at: ${c}b (+${c-b} from +at)`);
    console.log(`+vm+at+mba: ${d}b (+${d-c} from +mba)`);
    console.log(`+vm+at+mba+cfg: ${e}b (+${e-d} from +cfg)`);
    console.log(`+vm+at+mba+cfg+proxify: ${f}b (+${f-e} from +proxify)`);
    console.log(`+vm+at+mba+cfg+proxify+n2e: ${g}b (+${g-f} from +n2e)`);
    console.log(`all: ${h}b`);
  }, 60000);
});
