import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import luaparse from 'luaparse';
import { obfuscate } from '../pipeline.js';
import {
  buildLuarisPlan,
  defaultLuarisOptions,
  starterLuarisOptions,
  type LuarisOptions
} from '../options.js';
import { luarisPlanToRustConfig } from '../rust_config.js';
import { runLuarisRustStage } from './rust_runtime.js';

const LUAU_BIN = process.env.LUARIS_LUAU_BIN || 'luau.exe';
const RECOVERY_SENTINEL = 'ANTI_EMULATION_RECOVERY_7E2C';
let previousKillSwitch: string | undefined;

beforeAll(() => {
  previousKillSwitch = process.env.LUARIS_ANTI_EMULATION;
  delete process.env.LUARIS_ANTI_EMULATION;
});

afterAll(() => {
  if (previousKillSwitch === undefined) delete process.env.LUARIS_ANTI_EMULATION;
  else process.env.LUARIS_ANTI_EMULATION = previousKillSwitch;
});

type LuauRun = {
  status: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
};

function runLuau(code: string, timeout = 30_000): LuauRun {
  const dir = mkdtempSync(join(tmpdir(), 'luaris-anti-emulation-'));
  const file = join(dir, 'input.luau');
  try {
    writeFileSync(file, code, 'utf8');
    const result = spawnSync(LUAU_BIN, [file], {
      encoding: 'utf8',
      timeout,
      windowsHide: true
    });
    const errorCode = (result.error as NodeJS.ErrnoException | undefined)?.code;
    if (result.error && errorCode !== 'ETIMEDOUT') throw result.error;
    return {
      status: result.status,
      stdout: (result.stdout || '').replace(/\r\n/g, '\n'),
      stderr: (result.stderr || '').replace(/\r\n/g, '\n'),
      timedOut: errorCode === 'ETIMEDOUT'
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function payloadOutput(stdout: string): string {
  return stdout
    .split('\n')
    .filter((line) => !/luaris\.xyz/.test(line))
    .join('\n');
}

function vmOnlyOptions(enabled: boolean, implementation: LuarisOptions['vm']['implementation'] = 'opal'): LuarisOptions {
  const options = defaultLuarisOptions();
  options.renameVariables = false;
  for (const key of [
    'splitStrings',
    'encryptStrings',
    'antiTamper',
    'antiExecutor',
    'controlFlow',
    'constantArray',
    'mba',
    'proxifyLocals',
    'addVararg',
    'wrapInFunction'
  ] as const) {
    options[key].enabled = false;
  }
  options.numbersToExpressions.enabled = false;
  options.numbersToExpressions.passes = 0;
  options.vm.enabled = true;
  options.vm.implementation = implementation;
  options.antiEmulation.enabled = enabled;
  return options;
}

async function buildCore(source: string, enabled: boolean, seed: bigint,
  implementation: LuarisOptions['vm']['implementation'] = 'opal'): Promise<string> {
  const plan = buildLuarisPlan({
    source,
    target: 'LuaU',
    seed,
    options: vmOnlyOptions(enabled, implementation)
  });
  return runLuarisRustStage({
    source,
    config: luarisPlanToRustConfig(plan, seed)
  });
}

type RangedNode = {
  type?: string;
  range?: [number, number];
  base?: RangedNode;
  body?: RangedNode[];
  arguments?: RangedNode[];
  parameters?: RangedNode[];
  [key: string]: unknown;
};

function blankLiftedContext(code: string): { output: string; blanked: number; anchors: string } {
  const ast = luaparse.parse(code, {
    comments: false,
    locations: false,
    ranges: true,
    scope: true,
    luaVersion: '5.2'
  }) as RangedNode;
  // The Rust engine deliberately emits the VM as the chunk's only returned
  // IIFE. Match that exact boundary and its paired signature instead of the
  // removed Luaris wrapper's unrelated logical/table decoy arguments. This is
  // stricter than a recursive IIFE heuristic: nested payload IIFEs cannot be
  // mistaken for the security boundary under test.
  expect(ast.body, 'expected one top-level VM wrapper return').toHaveLength(1);
  const wrapperReturn = ast.body?.[0];
  expect(wrapperReturn?.type, 'expected top-level VM wrapper return').toBe('ReturnStatement');
  expect(wrapperReturn?.arguments, 'expected one returned VM wrapper').toHaveLength(1);
  const wrapper = wrapperReturn?.arguments?.[0];
  expect(wrapper?.type, 'expected returned VM wrapper invocation').toBe('CallExpression');
  expect(wrapper?.base?.type, 'expected returned VM wrapper function').toBe('FunctionDeclaration');

  const wrapperArguments = wrapper?.arguments || [];
  const wrapperParameters = wrapper?.base?.parameters || [];
  expect(wrapperArguments.length, 'wrapper arguments must pair with parameters').toBe(wrapperParameters.length);
  expect(wrapperArguments.at(-1)?.type, 'wrapper must forward invocation varargs').toBe('VarargLiteral');
  expect(wrapperParameters.at(-1)?.type, 'wrapper must receive invocation varargs').toBe('VarargLiteral');
  expect(
    wrapperArguments.slice(0, -1).every((argument) => argument.type === 'NumericLiteral'),
    'wrapper context arguments must be numeric anchors'
  ).toBe(true);
  expect(
    wrapperParameters.slice(0, -1).every((parameter) => parameter.type === 'Identifier'),
    'wrapper context parameters must bind every numeric anchor'
  ).toBe(true);

  const anchors = wrapperArguments
    .filter((arg) => arg.type === 'NumericLiteral' && arg.range)
    .map((arg) => code.slice(arg.range![0], arg.range![1]));
  const edits = wrapperArguments
    .filter((arg) => arg.type === 'NumericLiteral' && arg.range)
    .map((arg) => ({ start: arg.range![0], end: arg.range![1] }))
    .sort((a, b) => b.start - a.start);
  let output = code;
  for (const edit of edits) {
    output = output.slice(0, edit.start) + 'nil' + output.slice(edit.end);
  }
  return {
    output,
    blanked: edits.length,
    anchors: anchors.join(',')
  };
}

const POSITIVE_SOURCE = `
local function counter(start)
  local value = start
  return function(step) value = value + step return value end
end
local nextValue = counter(10)
local total = 0
for i = 1, 700 do
  total = (total + nextValue(i % 5 + 1) * i) % 1000003
end
local function spread(...) return select('#', ...), ... end
local count, first, second = spread(total, nextValue(3), "whole")
print("ANTI_EMULATION_INTACT", count, first, second)
`;

describe('context-entangled VM key binding', () => {
  for (const config of [
    { name: 'extreme core', shells: false },
    { name: 'extreme outer shells', shells: true }
  ]) {
    it(`keeps intact ${config.name} output byte-identical in Luau`, async () => {
      const plain = runLuau(POSITIVE_SOURCE);
      expect(plain.status, plain.stderr).toBe(0);
      for (const seed of [5n, 29n, 103n]) {
        const options = starterLuarisOptions('extreme');
        const result = await obfuscate({
          source: POSITIVE_SOURCE,
          target: 'LuaU',
          options,
          keyId: 'anti-emulation-test',
          buildId: `anti-emulation-${config.name}-${seed}`,
          seed,
          enableChecksum: false,
          bloat: config.shells,
          decoyFacade: config.shells,
          loaderLayers: config.shells ? 1 : 0
        });
        const protectedRun = runLuau(result.output);
        expect(protectedRun.status, `${config.name} seed=${seed}\n${protectedRun.stderr}`).toBe(0);
        expect(payloadOutput(protectedRun.stdout), `${config.name} seed=${seed}`).toBe(payloadOutput(plain.stdout));
      }
    }, 120_000);
  }

  it('prevents a lifted wrapper from recovering the payload without context anchors', async () => {
    const source = `print("${RECOVERY_SENTINEL}", 314159)`;
    const plain = runLuau(source);
    expect(plain.status, plain.stderr).toBe(0);

    const disabled = await buildCore(source, false, 41n);
    const disabledLift = blankLiftedContext(disabled);
    expect(disabledLift.blanked).toBe(0);
    expect(disabledLift.output).toBe(disabled);
    const disabledRun = runLuau(disabledLift.output);
    expect(disabledRun.status, disabledRun.stderr).toBe(0);
    expect(disabledRun.stdout).toBe(plain.stdout);

    const enabled = await buildCore(source, true, 41n);
    const enabledLift = blankLiftedContext(enabled);
    expect(enabled).not.toBe(disabled);
    expect(enabledLift.blanked).toBeGreaterThanOrEqual(3);
    expect(enabledLift.output).not.toBe(enabled);
    const enabledRun = runLuau(enabledLift.output, 5_000);
    expect(enabledRun.stdout).not.toContain(RECOVERY_SENTINEL);
    expect(enabledRun.status !== 0 || enabledRun.timedOut || enabledRun.stdout !== plain.stdout).toBe(true);
  }, 30_000);

  it('varies context anchor count and values by seed', async () => {
    const counts: number[] = [];
    const anchorVectors: string[] = [];
    for (const seed of [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n]) {
      const lifted = blankLiftedContext(await buildCore('return 17', true, seed));
      counts.push(lifted.blanked);
      anchorVectors.push(lifted.anchors);
    }
    expect(counts.every((count) => count >= 3 && count <= 6)).toBe(true);
    expect(new Set(counts).size).toBeGreaterThan(1);
    expect(new Set(anchorVectors).size).toBe(anchorVectors.length);
  }, 30_000);

  it('keeps Mixed admission bound even with customer instruction checks disabled', async () => {
    const source = `print("${RECOVERY_SENTINEL}", 314159)`;
    const output = await buildCore(source, false, 41n, 'mixed');
    const intact = runLuau(output);
    expect(intact.status, intact.stderr).toBe(0);
    expect(intact.stdout).toBe(runLuau(source).stdout);
    const lifted = blankLiftedContext(output);
    expect(lifted.blanked).toBeGreaterThanOrEqual(3);
    const tampered = runLuau(lifted.output, 5_000);
    expect(tampered.stdout).not.toContain(RECOVERY_SENTINEL);
    expect(tampered.status !== 0 || tampered.timedOut).toBe(true);
  }, 30_000);
});
