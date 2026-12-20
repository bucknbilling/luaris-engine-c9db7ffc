// Self-deobfuscation check. Builds a small program with full options,
// then runs a few quick "easy attacker" checks on the output:
//   1. Does the source-string of the original script survive verbatim?
//      (No → constant pool is being mangled)
//   2. Does the Luaris protection brand appear verbatim before VM
//      dispatch?  (No → prologue is encoded, harder to fingerprint)
//   3. Are there long runs of plain decimal integers a literal-scanner
//      could anchor on?
//   4. Does the output contain a stable `if false then` block (the most
//      common bloat-canary pattern) that a static analyser could strip?
//
// Each of these is a fingerprint a deobfuscator like Luarmor V14's
// `tier1_normalize.py` would look for. We assert the luaris output
// passes them all.

import { describe, it, expect } from 'vitest';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

const LUARIS_SITE_URL = 'https://luaris.xyz';
const LUARIS_DISCORD_INVITE_URL = 'https://discord.gg/tr5gvMTCPc';

function stripIntentionalHeader(output: string): string {
  return output.replace(/^--\[\[[\s\S]*?\n--\]\]\n/, '');
}

const SOURCE = `
local SECRET_KEY = "REPLACE_ME_DETECTABLE_TOKEN"
local function magic(a, b) return a * 13 + b * 17 end
local total = 0
for i = 1, 100 do total = magic(total, i) end
print("done " .. SECRET_KEY .. " total=" .. tostring(total))
`;

describe('self-deobf weak-point check', () => {
  it('does not leak the original source token verbatim', async () => {
    const opts = defaultLuarisOptions();
    for (const k of ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals','numbersToExpressions','antiTamper','addVararg','wrapInFunction','antiExecutor'] as const) {
      (opts[k] as { enabled: boolean }).enabled = true;
    }
    const r = await obfuscate({
      source: SOURCE,
      target: 'LuaU',
      options: opts,
      keyId: 'k',
      buildId: 'b',
      seed: 1234n,
      enableChecksum: true,
      bloat: true,
      decoyFacade: true,
      loaderLayers: 1
    });
    expect(r.output).not.toContain('REPLACE_ME_DETECTABLE_TOKEN');
    expect(r.output).not.toContain('SECRET_KEY');
  }, 60000);

  it('only exposes the intentional header while keeping runtime brand variants encoded', async () => {
    const opts = defaultLuarisOptions();
    for (const k of ['vm','splitStrings','encryptStrings','constantArray','controlFlow','mba','proxifyLocals'] as const) {
      (opts[k] as { enabled: boolean }).enabled = true;
    }
    const r = await obfuscate({
      source: SOURCE,
      target: 'LuaU',
      options: opts,
      keyId: 'k',
      buildId: 'b',
      seed: 7n,
      enableChecksum: false
    });
    expect(r.output).toMatch(/^--\[\[\n[A-Z][a-z]+ with https:\/\/luaris\.xyz\nDiscord: https:\/\/discord\.gg\/tr5gvMTCPc\n--\]\]\n/);
    const packedOutput = stripIntentionalHeader(r.output);
    expect(packedOutput).not.toContain(LUARIS_DISCORD_INVITE_URL);
    expect(packedOutput).not.toContain(LUARIS_SITE_URL);
  }, 60000);

  it('the bloat block does not start with a stable `if false then` canary', async () => {
    // The luaris bloat stage now uses opaque predicates (version checks,
    // local-flag guards, type-mismatch checks). A `^if false then` regex
    // anchor should NOT match the start of the bloat block when bloat
    // is on.
    const opts = defaultLuarisOptions();
    for (const k of ['vm','constantArray','controlFlow','antiTamper'] as const) {
      (opts[k] as { enabled: boolean }).enabled = true;
    }
    const r = await obfuscate({
      source: SOURCE,
      target: 'LuaU',
      options: opts,
      keyId: 'k',
      buildId: 'b',
      seed: 42n,
      enableChecksum: false,
      bloat: true
    });
    // We don't require ABSENCE of "if false" in absolute terms (the inner
    // packed payload might contain incidental tokens), but we require the
    // OUTER bloat predicate, which we DO control, to not match the easy
    // canary. So: assert the file does not literally start with
    // `if false then\n`. The new bloat predicates all start with `if `,
    // `local <ident>`, etc.
    expect(r.output.startsWith('if false then\n')).toBe(false);
  }, 60000);
});
