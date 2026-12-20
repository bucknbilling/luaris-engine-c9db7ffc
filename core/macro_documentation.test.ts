import { readFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { MACRO_REFERENCE } from '../web/src/content/macro-reference.js';

describe('public macro reference', () => {
  it('covers every emitted compatibility shim and value spelling with examples', () => {
    const rust = readFileSync(fileURLToPath(new URL('../engine/crates/luaris-passes/src/macros.rs', import.meta.url)), 'utf8');
    const prelude = rust.split('const BASE_MACRO_PRELUDE: &str = r#"')[1].split('"#;')[0];
    const shims = [...prelude.matchAll(/local (?:function )?([A-Z][A-Z_]+)(?:\(| =)/g)].map(match => match[1]);
    const values = ['LUARIS', 'LPH', 'MV'].flatMap(prefix => ['OBFUSCATED', 'LINE', 'VERSION'].map(suffix => `${prefix}_${suffix}`));
    const expected = [...shims, ...values, 'LUARIS_ATTRIBUTES', 'LPH_ATTRIBUTES', 'LUARIS_STACKALLOC', 'LPH_STACKALLOC', 'LUARIS_TRACK', 'LUARIS_ON_UNLOAD', 'LUARIS_LICENSE', 'LUARIS_ASSUME', 'LPH_ASSUME'];
    const documented = MACRO_REFERENCE.flatMap(item => item.names);
    expect(new Set(documented).size).toBe(documented.length);
    expect([...documented].sort()).toEqual([...new Set(expected)].sort());
    expect(new Set(MACRO_REFERENCE.map(item => item.id)).size).toBe(MACRO_REFERENCE.length);
    for (const item of MACRO_REFERENCE) {
      expect(item.detail.length).toBeGreaterThan(40);
      expect(item.example.trim()).not.toBe('');
    }
  });

  it('all copyable examples parse as Luau', () => {
    const directory = mkdtempSync(join(tmpdir(), 'luaris-macro-docs-'));
    try {
      const compiler = process.env.LUAU_COMPILE_BIN ?? (process.platform === 'win32'
        ? join(process.env.USERPROFILE ?? '', 'scoop/apps/luau/current/luau-compile.exe')
        : 'luau-compile');
      const files = MACRO_REFERENCE.map(item => {
        const file = join(directory, `${item.id}.luau`);
        writeFileSync(file, item.example);
        return file;
      });
      const result = spawnSync(compiler, ['--null', ...files], { encoding: 'utf8', windowsHide: true });
      expect(result.error).toBeUndefined();
      expect(result.status, result.stderr).toBe(0);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
