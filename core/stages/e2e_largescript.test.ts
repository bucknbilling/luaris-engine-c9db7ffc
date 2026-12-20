// E2E sanity check: obfuscate Romazhub-class scripts (14k+ lines) across
// several seeds and verify they all parse successfully via wasmoon. This
// catches the LZ EOF-alignment regression that previously caused
// intermittent "Sometimes it prints the Luaris startup brand, sometimes it
// doesn't" failures.
//
// Reads its source script from C:\Users\pealz\Downloads ... only if
// present. When the file is missing (CI / fresh checkout), the test SKIPS
// — local development on Pealz's box hits it, automated CI doesn't.

import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const TEST_SCRIPTS = [
  'C:\\Users\\pealz\\Downloads\\OpXOyuApWKTlFzrV (12)\\scripts\\RomazHub(OLD UI).luau'
];

async function loadsWithoutError(code: string): Promise<{ ok: boolean; err: string | null }> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  try {
    lua.global.set('_src', code);
    const result = (await lua.doString(`
      local fn, err = (loadstring or load)(_src)
      return fn ~= nil, err
    `)) as boolean | [boolean, string | null];
    if (Array.isArray(result)) {
      return { ok: !!result[0], err: typeof result[1] === 'string' ? result[1] : null };
    }
    return { ok: !!result, err: null };
  } catch (e) {
    return { ok: false, err: e instanceof Error ? e.message : String(e) };
  } finally {
    lua.global.close();
  }
}

describe('large-script E2E (Romazhub-class)', () => {
  for (const scriptPath of TEST_SCRIPTS) {
    if (!existsSync(scriptPath)) {
      it.skip(`SKIP: source not present at ${scriptPath}`, () => {});
      continue;
    }
    const source = readFileSync(scriptPath, 'utf8');
    const lineCount = source.split('\n').length;
    describe(`${scriptPath.split(/[\\/]/).pop()} (${lineCount} lines)`, () => {
      // 6 seeds — enough to hit the previous LZ tail-alignment bug
      // probabilistically. With the native Rust payload encoder fix every
      // seed should now load cleanly.
      const seeds = [1n, 7n, 42n, 100n, 9999n, 31337n];
      for (const seed of seeds) {
        it(`seed=${seed} loads via loadstring`, async () => {
          const opts = defaultLuarisOptions();
          for (const k of ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction','antiExecutor'] as const) {
            (opts[k] as { enabled: boolean }).enabled = true;
          }
          const result = await obfuscate({
            source,
            target: 'LuaU',
            options: opts,
            keyId: 'e2e',
            buildId: `b${seed}`,
            seed,
            enableChecksum: true,
            bloat: true,
            decoyFacade: true,
            loaderLayers: 1
          });
          const loaded = await loadsWithoutError(result.output);
          expect(loaded.ok, `seed=${seed} failed to load: ${loaded.err ?? ''}`).toBe(true);
        }, 240000);
      }
    });
  }
});
