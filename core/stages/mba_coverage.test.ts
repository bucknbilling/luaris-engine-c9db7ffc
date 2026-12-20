// Coverage test for the expanded MBA identity catalog. Runs the pipeline
// with MBA forced on at threshold=1 and verifies the output references
// each of the four bit32 method aliases we now emit (bxor, band, bor,
// bnot). Before the expansion only bxor+band would appear; if a future
// change removes bor or bnot the test will catch it.
//
// We don't try to validate the numerical identities themselves at this
// layer — that's the engine's job. We just check that the bit32 alias
// declarations show up so the new identities are reachable.

import { describe, it, expect } from 'vitest';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

describe('MixedBooleanArithmetic — expanded identity catalog', () => {
  it('emits bxor, band, bor, and bnot bit32 aliases when MBA is on', async () => {
    const options = defaultLuarisOptions();
    options.mba.enabled = true;
    options.mba.threshold = 1; // force every eligible number to be rewritten
    // Disable everything else that would obscure or eliminate the numbers
    // before MBA can see them. We want raw bit32 method names visible in
    // the post-engine output (renaming hasn't pooled them yet at this
    // assertion site because the build_prologue / packer layers haven't
    // run yet — but they have here, so we'll look for the bit32 calls
    // somewhere in the output).
    options.vm.enabled = false;
    options.controlFlow.enabled = false;
    options.constantArray.enabled = false;
    options.splitStrings.enabled = false;
    options.encryptStrings.enabled = false;
    options.antiTamper.enabled = false;
    options.antiExecutor.enabled = false;
    options.proxifyLocals.enabled = false;
    options.addVararg.enabled = false;
    options.wrapInFunction.enabled = false;
    options.numbersToExpressions.enabled = false;
    options.renameVariables = false;

    const source = [
      'local a = 17',
      'local b = 31',
      'local c = 42',
      'local d = 99',
      'local e = 256',
      'return a + b + c + d + e'
    ].join('\n');

    const result = await obfuscate({
      source,
      target: 'LuaU',
      options,
      keyId: 'mba-test', buildId: 'mba1', seed: 7n,
      enableChecksum: false
    });

    // Each bit32 method should appear at least once across the obfuscated
    // output. Because we disabled renameVariables the method-alias locals
    // get readable names and the bit32 indexes (`bit32.band` etc) survive.
    expect(result.output).toMatch(/\bbxor\b/);
    expect(result.output).toMatch(/\bband\b/);
    expect(result.output).toMatch(/\bbor\b/);
    expect(result.output).toMatch(/\bbnot\b/);
  }, 30000);
});
