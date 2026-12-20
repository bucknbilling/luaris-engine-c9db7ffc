// Regression coverage for native full_moon handling of Luau interpolated
// strings and if-expressions. The Rust engine preserves Luau syntax through its
// AST passes, so these execute the complete protected output with the real Luau
// CLI and compare the exact runtime value.

import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

async function runObfuscated(source: string): Promise<string> {
  const opts = defaultLuarisOptions();
  for (const k of ['splitStrings', 'constantArray', 'proxifyLocals', 'wrapInFunction'] as const) {
    (opts[k] as { enabled: boolean }).enabled = true;
  }
  const result = await obfuscate({
    source,
    target: 'LuaU',
    options: opts,
    keyId: 'interp-test',
    buildId: 'interp',
    seed: 42n,
  });
  const dir = mkdtempSync(join(tmpdir(), 'luaris-interpolation-'));
  const script = join(dir, 'protected.luau');
  try {
    writeFileSync(script, [
      // A Lua chunk is variadic, even when this fixture supplies no arguments.
      'local __luaris_result = (function(...)',
      result.output,
      'end)()',
      'print("__LUARIS_RESULT__" .. tostring(__luaris_result))'
    ].join('\n'), 'utf8');
    const run = spawnSync(
      process.env.LUARIS_LUAU_BIN ?? process.env.LUARIS_LUAU_BIN ?? 'luau.exe',
      [script],
      { encoding: 'utf8', windowsHide: true, timeout: 30_000 }
    );
    if (run.status !== 0) {
      throw new Error(`Luau execution failed: ${run.stderr || run.error?.message || `exit ${run.status}`}`);
    }
    const line = run.stdout
      .split(/\r?\n/)
      .find(candidate => candidate.startsWith('__LUARIS_RESULT__'));
    if (line === undefined) throw new Error('Luau execution did not return a result marker');
    return line.slice('__LUARIS_RESULT__'.length);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('LuaU interpolated strings', () => {
  it('preserves value with a computed interpolation', async () => {
    const val = await runObfuscated('local n = 3\nreturn `sum is {n * 2}!`');
    expect(val).toBe('sum is 6!');
  }, 120000);

  it('handles multiple holes, escapes and adjacent interpolations', async () => {
    const val = await runObfuscated(
      'local a, b = "x", "y"\nreturn `[{a}{b}] brace \\{ ok tab:\\tend`'
    );
    expect(val).toBe('[xy] brace { ok tab:\tend');
  }, 120000);

  it('handles an empty interpolated string', async () => {
    const val = await runObfuscated('return ``');
    expect(val).toBe('');
  }, 120000);

  it('handles a table constructor inside an interpolation', async () => {
    const val = await runObfuscated('return `count={#({1, 2, 3, 4})}`');
    expect(val).toBe('count=4');
  }, 120000);

  it('traverses Luau if expressions after interpolated strings are tokenized', async () => {
    const val = await runObfuscated([
      'local character = {}',
      'local humanoid = if character then "Humanoid" else nil',
      'return `humanoid={humanoid}`',
    ].join('\n'));
    expect(val).toBe('humanoid=Humanoid');
  }, 120000);

  it('preserves lazy Luau if-expression branch semantics', async () => {
    const val = await runObfuscated([
      'local calls = 0',
      'local function bump(value) calls = calls + 1 return value end',
      'local falsy = if true then bump(false) else error("wrong true branch")',
      'local nilValue = if false then error("wrong false branch") else bump(nil)',
      'local nested = if true then if false then "wrong" else "nested" else "wrong"',
      'return tostring(falsy) .. ":" .. tostring(nilValue) .. ":" .. nested .. ":" .. calls',
    ].join('\n'));
    expect(val).toBe('false:nil:nested:2');
  }, 120000);
});
