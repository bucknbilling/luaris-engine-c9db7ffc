// End-to-end check: obfuscate Romazhub (14k+ lines) and load it through
// wasmoon. The previous LZ encoder/decoder bug caused intermittent
// `malformed number near nil` / `attempt to perform arithmetic on a nil
// value` failures inside `loadstring`. This script repeats the build N
// times to catch the alignment-dependent regression.
//
// Usage: node core/scripts/_e2e_largescript.mjs [iterations]

import { readFileSync } from 'node:fs';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';
import { LuaFactory } from 'wasmoon';

const SCRIPT_PATH = process.env.E2E_SCRIPT
  ?? 'C:\\Users\\pealz\\Downloads\\OpXOyuApWKTlFzrV (12)\\scripts\\RomazHub(OLD UI).luau';

async function tryLoad(code) {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  try {
    // We only want to verify the loader prologue + unpack succeeds and
    // returns a callable body, NOT actually run it (the script calls
    // Roblox APIs that don't exist in wasmoon). So we wrap in
    // `local fn, err = (loadstring or load)(src); return fn ~= nil, err`.
    lua.global.set('_src', code);
    const result = await lua.doString(`
      local fn, err = (loadstring or load)(_src)
      return fn ~= nil, err
    `);
    if (Array.isArray(result)) {
      return { ok: !!result[0], err: result[1] ?? null };
    }
    return { ok: !!result, err: null };
  } catch (e) {
    return { ok: false, err: String(e) };
  } finally {
    lua.global.close();
  }
}

async function main() {
  const iterations = Number(process.argv[2] ?? 1);
  const source = readFileSync(SCRIPT_PATH, 'utf8');
  console.log(`Source: ${SCRIPT_PATH}`);
  console.log(`Size:   ${(source.length / 1024).toFixed(1)} KiB, ${source.split('\n').length} lines`);
  console.log(`Iters:  ${iterations}`);

  let ok = 0, fail = 0;
  const opts = defaultLuarisOptions();
  // Enable the full feature set the user has on for Romazhub builds.
  for (const k of ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction','antiExecutor']) {
    if (opts[k]) opts[k].enabled = true;
  }

  for (let i = 0; i < iterations; i += 1) {
    const seed = BigInt(0x9E3779B9n + BigInt(i));
    const t0 = Date.now();
    let r;
    try {
      r = await obfuscate({
        source,
        target: 'LuaU',
        options: opts,
        keyId: 'e2e',
        buildId: `b${i}`,
        seed,
        enableChecksum: true,
        bloat: true,
        decoyFacade: true,
        loaderLayers: 1
      });
    } catch (e) {
      fail += 1;
      console.log(`[${i}] OBFUSCATE FAIL: ${(e instanceof Error ? e.message : String(e)).slice(0, 200)}`);
      continue;
    }
    const ms = Date.now() - t0;
    const loaded = await tryLoad(r.output);
    if (loaded.ok) {
      ok += 1;
      console.log(`[${i}] ok  out=${(r.output.length / 1024).toFixed(1)}KiB obf=${ms}ms`);
    } else {
      fail += 1;
      console.log(`[${i}] LOAD FAIL: ${String(loaded.err).slice(0, 200)}`);
    }
  }
  console.log(`---\n  pass: ${ok}/${iterations}\n  fail: ${fail}/${iterations}`);
  if (fail > 0) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
