import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { LuaFactory } from 'wasmoon';
import luaparse from 'luaparse';
import { luarisOptionsFromLegacyPreset } from './options.js';
import { obfuscate } from './pipeline.js';
import { LUARIS_RUST_PROTOCOL_VERSION } from './rust_config.js';

async function executeLua(code: string): Promise<unknown> {
  const lua = await new LuaFactory().createEngine();
  try {
    return await lua.doString(code);
  } finally {
    lua.global.close();
  }
}

function expectLua51Syntax(code: string): void {
  expect(() => luaparse.parse(code, {
    comments: false,
    luaVersion: '5.1'
  })).not.toThrow();
}

describe('Rust production cutover', () => {
  it('emits the complete protected shell through the Rust full-build boundary', async () => {
    const longText = 'luaris-rust-wrapper-proof-'.repeat(8);
    const options = luarisOptionsFromLegacyPreset('Minify');
    options.hardcodeGlobals = true;
    options.fragmentLongStrings = true;
    options.swizzleLookups = true;
    options.silentLaunch = true;
    options.branding = true;

    const result = await obfuscate({
      source: [
        'local originalLine = LUARIS_LINE',
        'local object = { answer = 40 }',
        `local text = ${JSON.stringify(longText)}`,
        'local rounded = math.floor(1.9) + math.floor(1.1)',
        'return originalLine * 100 + object.answer + #text + rounded'
      ].join('\n'),
      target: 'LuaU',
      options,
      keyId: 'rust-cutover-key',
      buildId: 'rust-cutover-build',
      seed: 0x1_0000_0000_0000_0001n,
      enableChecksum: false
    });

    // Macro expansion, compatibility transforms, the AST plan, branding, and
    // packing are one native build. TypeScript supplies protocol data only.
    expect(result.output).toMatch(/^--\[\[/);
    expect(result.output).not.toContain('LUARIS_LINE');
    expect(result.output).not.toContain('originalLine');
    await expect(executeLua(result.output)).resolves.toBe(100 + 40 + longText.length + 2);
  }, 30_000);

  it('keeps the locked-binary validator on the production JSON protocol', () => {
    const validator = readFileSync(
      new URL('../scripts/build-luaris-cli.mjs', import.meta.url),
      'utf8'
    );
    expect(validator).toContain(`const expectedJsonProtocol = ${LUARIS_RUST_PROTOCOL_VERSION};`);
  });

  it('runs a minimal Lua51 plan end to end', async () => {
    const options = luarisOptionsFromLegacyPreset('Minify');
    options.externalCompatibility = true;
    options.silentLaunch = true;
    const result = await obfuscate({
      source: 'local value = 6 * 7\nreturn value',
      target: 'Lua51',
      options,
      keyId: 'lua51-minimal',
      buildId: 'lua51-minimal',
      seed: 51n,
      enableChecksum: false
    });
    expectLua51Syntax(result.output);
    await expect(executeLua(result.output)).resolves.toBe(42);
  }, 30_000);

  it('runs a medium-strength Lua51-compatible plan end to end', async () => {
    const options = luarisOptionsFromLegacyPreset('Minify');
    options.splitStrings.enabled = true;
    options.splitStrings.threshold = 1;
    options.splitStrings.minLength = 2;
    options.splitStrings.maxLength = 4;
    options.splitStrings.concatenationType = 'custom';
    options.splitStrings.customFunctionType = 'local';
    options.splitStrings.customLocalFunctionsCount = 2;
    options.encryptStrings.enabled = true;
    options.constantArray.enabled = true;
    options.constantArray.threshold = 1;
    options.constantArray.stringsOnly = true;
    options.constantArray.shuffle = true;
    options.constantArray.rotate = true;
    options.wrapInFunction.enabled = true;
    options.externalCompatibility = true;
    options.silentLaunch = true;

    const result = await obfuscate({
      source: [
        'local payload = "portable-medium-payload"',
        'local object = { value = 42 }',
        'return payload .. ":" .. object.value'
      ].join('\n'),
      target: 'Lua51',
      options,
      keyId: 'lua51-medium',
      buildId: 'lua51-medium',
      seed: 5151n,
      enableChecksum: false
    });
    expectLua51Syntax(result.output);
    await expect(executeLua(result.output)).resolves.toBe('portable-medium-payload:42');
  }, 30_000);
});
