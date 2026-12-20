import { describe, it } from 'vitest';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const ALL = ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction'];

const SCRIPT = `print("hello world this is a test")`;

async function build(toggles: Record<string, boolean>, decoy=false, bloat=true): Promise<number> {
  const opts = defaultLuarisOptions();
  for (const f of ALL) (opts as any)[f].enabled = !!toggles[f];
  const r = await obfuscate({ source: SCRIPT, target: 'LuaU', options: opts, keyId: 'k', buildId: 'b', seed: 1n, enableChecksum: false, decoyFacade: decoy, bloat });
  return Buffer.byteLength(r.output, 'utf8');
}

describe('per-stage size contribution', () => {
  it('measure', async () => {
    const off = Object.fromEntries(ALL.map(f => [f, false]));
    const all = Object.fromEntries(ALL.map(f => [f, true]));

    const baseline = await build(off, false, false);
    const withDecoy = await build(off, true, false);
    const withBloat = await build(off, false, true);
    const onlyVm = await build({ ...off, vm: true }, false, false);
    const onlyAt = await build({ ...off, antiTamper: true }, false, false);
    const onlyCf = await build({ ...off, controlFlow: true }, false, false);
    const onlyEs = await build({ ...off, encryptStrings: true }, false, false);
    const onlyPl = await build({ ...off, proxifyLocals: true }, false, false);
    const fullAllOn = await build(all, true, true);

    console.log(`baseline (nothing): ${baseline}b`);
    console.log(`+decoyFacade only: ${withDecoy}b (delta +${withDecoy - baseline})`);
    console.log(`+bloat only: ${withBloat}b (delta +${withBloat - baseline})`);
    console.log(`+vm only: ${onlyVm}b (delta +${onlyVm - baseline})`);
    console.log(`+antiTamper only: ${onlyAt}b (delta +${onlyAt - baseline})`);
    console.log(`+controlFlow only: ${onlyCf}b (delta +${onlyCf - baseline})`);
    console.log(`+encryptStrings only: ${onlyEs}b (delta +${onlyEs - baseline})`);
    console.log(`+proxifyLocals only: ${onlyPl}b (delta +${onlyPl - baseline})`);
    console.log(`FULL (all + decoy + bloat): ${fullAllOn}b`);
  }, 60000);
});
