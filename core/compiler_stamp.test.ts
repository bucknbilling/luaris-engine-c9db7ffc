import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, copyFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { it, expect } from 'vitest';

it('verifies the locked compiler digest before any prebuilt probe', () => {
  const dir = mkdtempSync(join(tmpdir(), 'luaris-stamp-'));
  try {
    const scripts = join(dir, 'scripts');
    const release = join(dir, 'engine', 'target', 'release');
    mkdirSync(scripts);
    mkdirSync(release, { recursive: true });
    const script = join(scripts, 'build-luaris-cli.mjs');
    copyFileSync(new URL('../scripts/build-luaris-cli.mjs', import.meta.url), script);
    const binary = join(release, process.platform === 'win32' ? 'luaris.exe' : 'luaris');
    writeFileSync(binary, 'fixture bytes');
    const spy = join(dir, 'probe.cjs');
    writeFileSync(spy, `const cp = require('node:child_process');
cp.spawnSync = (_file, args) => {
  process.stdout.write('probe ' + args[0] + '\\n');
  if (args[0] === 'clean') {
    if (process.env.TEST_LEAVE_BINARY !== '1') require('node:fs').rmSync(process.env.TEST_BINARY, {force:true});
    return {status:0};
  }
  if (args[0] === 'build') {
    require('node:fs').writeFileSync(process.env.TEST_BINARY, 'rebuilt fixture bytes');
    if (process.env.TEST_CHANGED_FILE) require('node:fs').writeFileSync(process.env.TEST_CHANGED_FILE, '[workspace]');
    const executable = process.env.TEST_REPORTED_BINARY ?? process.env.TEST_BINARY;
    return {status:0,stdout:JSON.stringify({reason:'compiler-artifact',target:{name:'luaris',kind:['bin']},executable})};
  }
  const text = {'--version':'luaris 1.0.0 (json protocol 2)', '--help':'luaris --json-stdio', '--list-presets':'max'};
  return {status:0,stdout:text[args[0]],stderr:''};
};
require('node:module').syncBuiltinESMExports();`);
    const run = (...args: string[]) => spawnSync(process.execPath, ['--require', spy, script, ...args], {
      encoding: 'utf8', env: { ...process.env, LUARIS_CLI_PREBUILT: '1' }
    });
    const unstamped = run();
    expect(unstamped.status).not.toBe(0);
    expect(unstamped.stdout).not.toContain('probe ');
    expect(run('--stamp-prebuilt').status).toBe(0);
    const stamp = join(release, 'luaris.build.json');
    expect(JSON.parse(readFileSync(stamp, 'utf8')).binarySha256).toBe(createHash('sha256').update('fixture bytes').digest('hex'));
    expect(run().stdout).toContain('validated prebuilt');
    const flagged = spawnSync(process.execPath, ['--require', spy, script], {
      encoding: 'utf8', env: { ...process.env, LUARIS_CLI_PREBUILT: '1', RUSTFLAGS: '--cfg fixture_stamp_override' }
    });
    expect(flagged.status).not.toBe(0);
    expect(flagged.stdout).not.toContain('probe ');
    mkdirSync(join(dir, 'engine', '.cargo'));
    for (const [file, contents] of [
      [join(dir, 'engine', '.cargo', 'config.toml'), '[build]\njobs = 2\n'],
      [join(dir, 'rust-toolchain'), 'stable\n']
    ]) {
      writeFileSync(file, contents);
      const stale = run();
      expect(stale.status).not.toBe(0);
      expect(stale.stdout).not.toContain('probe ');
      rmSync(file);
    }
    expect(run().stdout).toContain('validated prebuilt');
    writeFileSync(binary, 'changed fixture bytes');
    const changed = run();
    expect(changed.status).not.toBe(0);
    expect(changed.stdout).not.toContain('probe ');
    writeFileSync(join(dir, process.platform === 'win32' ? 'cargo.exe' : 'cargo'), '', { mode: 0o700 });
    const rebuild = (leave: boolean, changedFile = '', reportedBinary = binary) => spawnSync(process.execPath, ['--require', spy, script], {
      encoding: 'utf8', env: { ...process.env, PATH: dir + delimiter + (process.env.PATH ?? ''), LUARIS_CLI_PREBUILT: '0', TEST_BINARY: binary, TEST_LEAVE_BINARY: leave ? '1' : '0', TEST_CHANGED_FILE: changedFile, TEST_REPORTED_BINARY: reportedBinary }
    });
    const stillPresent = rebuild(true);
    expect(stillPresent.status).not.toBe(0);
    expect(stillPresent.stdout.trim()).toBe('probe clean');
    const rebuilt = rebuild(false);
    expect(rebuilt.status).toBe(0);
    expect(rebuilt.stdout).toMatch(/probe clean\r?\nprobe build\r?\nprobe --version/);
    expect(JSON.parse(readFileSync(stamp, 'utf8')).binarySha256).toBe(createHash('sha256').update('rebuilt fixture bytes').digest('hex'));
    rmSync(binary);
    const relink = rebuild(false);
    expect(relink.status).toBe(0);
    expect(relink.stdout).toMatch(/probe clean\r?\nprobe build/);
    writeFileSync(stamp, 'null');
    expect(run().stdout).not.toContain('probe ');
    const redirected = rebuild(false, '', join(dir, 'other', 'luaris'));
    expect(redirected.status).not.toBe(0);
    expect(redirected.stderr).toContain('Cargo did not report the expected host executable');
    expect(readFileSync(stamp, 'utf8')).toBe('null');
    const changedDuringBuild = rebuild(false, join(dir, 'engine', 'Cargo.toml'));
    expect(changedDuringBuild.status).not.toBe(0);
    expect(changedDuringBuild.stderr).toContain('compiler inputs changed');
    expect(readFileSync(stamp, 'utf8')).toBe('null');
    expect(rebuild(false).status).toBe(0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
