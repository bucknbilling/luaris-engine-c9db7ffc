// Post-cutover behavioral and strength sweep for the Rust/full_moon engine.
//
// Every luaris build is intentionally serialized. luaris-cli reserves a large
// parser stack, so parallel Maximum workers can exhaust a release machine.
//
// Usage (from engine/):
//   node parity-sweep.mjs
//   LUARIS_SWEEP_SEEDS=7,31337,9001 node parity-sweep.mjs

import { execFileSync } from 'node:child_process';
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';

const LUARIS_DIR = process.cwd();
const CORPUS = resolve(LUARIS_DIR, 'spike', 'corpus');
const executable = process.platform === 'win32' ? 'luaris.exe' : 'luaris';
const LUARIS_BIN = process.env.LUARIS_CLI_PATH
  ? resolve(process.env.LUARIS_CLI_PATH)
  : resolve(LUARIS_DIR, 'target', 'release', executable);
const LUAU_BIN = process.env.LUARIS_LUAU_BIN
  ?? process.env.LUARIS_LUAU_BIN // compatibility with existing local runners
  ?? (process.platform === 'win32' ? 'luau.exe' : 'luau');
const SEEDS = (process.env.LUARIS_SWEEP_SEEDS ?? '31337')
  .split(',')
  .map(value => value.trim())
  .filter(Boolean)
  .map(value => {
    if (!/^\d+$/.test(value)) throw new Error('invalid LUARIS_SWEEP_SEEDS value: ' + value);
    return value;
  });
const TMP = mkdtempSync(join(tmpdir(), 'luaris-sweep-'));
const MAX_BUFFER = 256 * 1024 * 1024;

function run(command, args, options = {}) {
  try {
    const output = execFileSync(command, args, {
      encoding: 'utf8',
      timeout: 180_000,
      maxBuffer: MAX_BUFFER,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      ...options
    });
    return { ok: true, output, code: 0 };
  } catch (error) {
    return {
      ok: false,
      output: String(error.stdout ?? '') + String(error.stderr ?? ''),
      code: error.status ?? null
    };
  }
}

function runLuau(path) {
  return run(LUAU_BIN, [path], { timeout: 60_000 });
}

function stringLeak(source, output) {
  const literals = [...source.matchAll(/"([^"\\\n]{4,})"|'([^'\\\n]{4,})'/g)]
    .map(match => match[1] ?? match[2]);
  const unique = [...new Set(literals)];
  if (unique.length === 0) return null;
  return unique.filter(value => output.includes(value)).length / unique.length;
}

function hasVm(output) {
  return /while[\s\S]{0,80}(?:do|~=|==)/.test(output)
    && ((output.match(/elseif/g) ?? []).length >= 2
      || /LUARIS_VM|__luaris_vm/i.test(output));
}

function average(values) {
  return values.length
    ? values.reduce((total, value) => total + value, 0) / values.length
    : 0;
}

const scripts = readdirSync(CORPUS)
  .filter(file => file.endsWith('.orig.lua'))
  .sort();
const rows = [];
const ratios = [];
const leaks = [];
let runnable = 0;
let passed = 0;
let failed = 0;
let engineErrors = 0;
let vmCount = 0;

try {
  for (const file of scripts) {
    const sourcePath = join(CORPUS, file);
    const source = readFileSync(sourcePath, 'utf8');
    const baseline = runLuau(sourcePath);
    if (!baseline.ok) continue;
    runnable += 1;

    for (const seed of SEEDS) {
      const outputPath = join(TMP, seed + '-' + basename(sourcePath));
      // Synchronous execution is deliberate: never overlap luaris-cli workers.
      const built = run(LUARIS_BIN, [
        '--seed', seed,
        sourcePath
      ]);
      if (!built.ok || built.output.startsWith('luaris:')) {
        engineErrors += 1;
        rows.push({
          name: file.replace('.orig.lua', ''),
          seed,
          status: 'ENGINE-ERR',
          detail: built.output.trim().slice(-180)
        });
        continue;
      }

      writeFileSync(outputPath, built.output, 'utf8');
      const protectedRun = runLuau(outputPath);
      const behaves = protectedRun.ok && protectedRun.output === baseline.output;
      if (behaves) passed += 1;
      else failed += 1;

      const ratio = Buffer.byteLength(built.output, 'utf8')
        / Math.max(1, Buffer.byteLength(source, 'utf8'));
      const leak = stringLeak(source, built.output);
      const vm = hasVm(built.output);
      ratios.push(ratio);
      if (leak !== null) leaks.push(leak);
      if (vm) vmCount += 1;
      rows.push({
        name: file.replace('.orig.lua', ''),
        seed,
        status: behaves ? 'OK' : 'BEHAVIOR-DIFF',
        ratio,
        leak,
        vm,
        detail: behaves ? '' : protectedRun.output.trim().slice(-180)
      });
    }
  }

  const cases = runnable * SEEDS.length;
  console.log(
    "\n=== Luaris Rust sweep | " + runnable + ' runnable / '
    + scripts.length + ' corpus | ' + SEEDS.length + ' seed(s), serialized ===\n'
  );
  console.log('script'.padEnd(28) + ' ' + 'seed'.padEnd(12) + ' result');
  for (const row of rows) {
    const detail = row.status === 'OK'
      ? 'OK  x' + row.ratio.toFixed(1)
        + ' leak' + (row.leak === null ? '-' : (row.leak * 100).toFixed(0) + '%')
        + ' vm' + (row.vm ? 'Y' : 'n')
      : row.status + (row.detail ? ': ' + row.detail : '');
    console.log(row.name.padEnd(28) + ' ' + row.seed.padEnd(12) + ' ' + detail);
  }
  console.log(
    '\nbehavioral ' + passed + '/' + (passed + failed) + ' pass, '
    + engineErrors + ' engine-error'
    + ' | avg size x' + average(ratios).toFixed(1)
    + ' | avg string-leak ' + (average(leaks) * 100).toFixed(0) + '%'
    + ' | VM present ' + vmCount + '/' + ratios.length
  );

  if (runnable === 0 || passed !== cases || engineErrors !== 0) {
    process.exitCode = 1;
  }
} finally {
  rmSync(TMP, { recursive: true, force: true });
}
