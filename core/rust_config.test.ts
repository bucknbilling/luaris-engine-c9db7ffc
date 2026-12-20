import { describe, expect, it } from 'vitest';
import { buildLuarisPlan, defaultLuarisOptions } from './options.js';
import {
  buildLuarisRustRequest,
  LUARIS_RUST_PROTOCOL_VERSION,
  LUARIS_RUST_OPTION_MAPPING,
  luarisRustCoreBuildConfig,
  luarisRustOptimizeBuildConfig,
  luarisPlanToRustConfig
} from './rust_config.js';

function leafPaths(value: unknown, prefix = ''): string[] {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return [prefix];
  return Object.entries(value as Record<string, unknown>)
    .flatMap(([key, child]) => leafPaths(child, prefix ? `${prefix}.${key}` : key));
}

describe('Luaris Rust option mapping', () => {
  it('accounts for every public LuarisOptions leaf exactly once', () => {
    const optionLeaves = leafPaths(defaultLuarisOptions()).sort();
    const mappedLeaves = LUARIS_RUST_OPTION_MAPPING.map(entry => entry.option).sort();
    expect(new Set(mappedLeaves).size).toBe(mappedLeaves.length);
    expect(mappedLeaves).toEqual(optionLeaves);
    expect(LUARIS_RUST_OPTION_MAPPING).not.toContainEqual(
      expect.objectContaining({ owner: 'typescript-pre' })
    );
    expect(LUARIS_RUST_OPTION_MAPPING).not.toContainEqual(
      expect.objectContaining({ owner: 'typescript-post' })
    );
  });

  it('maps the ordered plan without reducing it to a preset', () => {
    const plan = buildLuarisPlan({
      source: 'return 1',
      target: 'LuaU',
      seed: 7n,
      options: {
        antiTamper: { enabled: false },
        antiExecutor: { enabled: false },
        splitStrings: { enabled: false },
        encryptStrings: { enabled: false },
        vm: { enabled: false },
        constantArray: { enabled: false },
        numbersToExpressions: { enabled: false, passes: 0 },
        proxifyLocals: { enabled: false },
        wrapInFunction: { enabled: true }
      }
    });
    const config = luarisPlanToRustConfig(plan, 0x1_0000_0000_0000_0001n);
    expect(config.seed).toBe('1');
    expect(config.steps.map(step => step.name)).toEqual([
      'omit_regions', 'peephole_optimize', 'rename', 'wrap_in_function',
      'peephole_optimize', 'minify'
    ]);
  });

  it('rejects non-canonical wrapper ordering and unsupported printer controls', () => {
    const plan = buildLuarisPlan({ source: 'return 1', target: 'LuaU', seed: 7n });

    const misplacedOmit = structuredClone(plan);
    misplacedOmit.config.Steps = [
      misplacedOmit.config.Steps[1]!,
      misplacedOmit.config.Steps[0]!,
      ...misplacedOmit.config.Steps.slice(2)
    ];
    expect(() => luarisPlanToRustConfig(misplacedOmit, 7n)).toThrow(/OmitRegions first/);

    const pretty = structuredClone(plan);
    pretty.config.PrettyPrint = true;
    expect(() => luarisPlanToRustConfig(pretty, 7n)).toThrow(/PrettyPrint=false/);

    const prefixed = structuredClone(plan);
    prefixed.config.VarNamePrefix = 'customer_';
    expect(() => luarisPlanToRustConfig(prefixed, 7n)).toThrow(/VarNamePrefix/);
  });

  it('maps every AntiExecutor setting and preserves lifecycle values', () => {
    const plan = buildLuarisPlan({
      source: 'return 1', target: 'LuaU', seed: 99n,
      options: {
        antiExecutor: { enabled: true, strength: 'low', heartbeat: true, kickReason: 'stop' },
        externalCompatibility: true,
        antiTamper: { enabled: false, httpSpyGuard: false }
      }
    });
    const anti = luarisPlanToRustConfig(plan, 99n).steps.find(step => step.name === 'anti_executor');
    expect(anti?.settings).toMatchObject({
      strength: 'low', heartbeat: true, kickReason: 'stop', compatibilityMode: true,
      instrumentationGuard: true, httpSpyGuard: false,
      cleanupKey: '', revocationKey: '', revocationSinkKey: ''
    });
    // Without the HTTP guard the detections are inert, so nothing is sent.
    for (const key of ['prebootHookGuard', 'dumpGuard', 'httpExfilGuard']) {
      expect(anti?.settings).not.toHaveProperty(key);
    }
  });

  it('sends tamper detection settings only as opt-outs so older engines read default requests', () => {
    const lowered = (options?: Parameters<typeof buildLuarisPlan>[0]['options']) =>
      luarisPlanToRustConfig(buildLuarisPlan({ source: 'return 1', target: 'LuaU', seed: 98n, options }), 98n)
        .steps.find(step => step.name === 'anti_executor')?.settings;
    const defaults = lowered();
    expect(defaults).toMatchObject({ httpSpyGuard: true });
    for (const key of ['prebootHookGuard', 'dumpGuard', 'httpExfilGuard']) {
      expect(defaults).not.toHaveProperty(key);
    }
    const optedOut = lowered({ antiTamper: { dumpGuard: false } });
    expect(optedOut).toMatchObject({ httpSpyGuard: true, dumpGuard: false });
    expect(optedOut).not.toHaveProperty('prebootHookGuard');
    expect(optedOut).not.toHaveProperty('httpExfilGuard');
  });

  it('keeps generated large-input guards native after the Rust VM', () => {
    const plan = buildLuarisPlan({
      source: `return 1\n-- ${'padding'.repeat(10_000)}`,
      target: 'LuaU',
      seed: 703n,
      options: {
        vm: { enabled: true },
        addVararg: { enabled: true },
        wrapInFunction: { enabled: true },
        antiTamper: { enabled: true },
        antiExecutor: { enabled: true },
        proxifyLocals: { enabled: true }
      }
    });
    const names = luarisPlanToRustConfig(plan, 703n).steps.map(step => step.name);
    const vmIndex = names.indexOf('bytecode_vm');
    const varargIndex = names.indexOf('add_vararg');
    const wrapIndex = names.indexOf('wrap_in_function');
    const tamperIndex = names.indexOf('anti_tamper');
    const executorIndex = names.indexOf('anti_executor');
    const proxifyIndex = names.indexOf('proxify_locals');

    expect(vmIndex).toBeGreaterThan(1);
    expect(varargIndex).toBeGreaterThan(vmIndex);
    expect(wrapIndex).toBeGreaterThan(varargIndex);
    expect(tamperIndex).toBeGreaterThan(wrapIndex);
    expect(executorIndex).toBeGreaterThan(tamperIndex);
    expect(proxifyIndex).toBeGreaterThan(executorIndex);
  });

  it('maps every granular core setting with explicit defaults', () => {
    const plan = buildLuarisPlan({
      source: 'return 1', target: 'LuaU', seed: 123n,
      options: {
        splitStrings: {
          enabled: true, threshold: 0.61, minLength: 3, maxLength: 7,
          concatenationType: 'custom', customFunctionType: 'local',
          customLocalFunctionsCount: 3
        },
        antiTamper: {
          enabled: true, useDebugLibrary: true, httpSpyGuard: false,
          runtimeGuard: true
        },
        antiExecutor: {
          enabled: true, strength: 'medium', heartbeat: true,
          kickReason: 'mapped-kick'
        },
        antiEmulation: { enabled: true },
        vm: { enabled: true, decoyBlockCount: 12, poisonDecoys: true, threadedDispatch: true },
        controlFlow: {
          enabled: true, threshold: 0.42, minRunLength: 4,
          maxRunLength: 9, opaquePredicates: false
        },
        constantArray: {
          enabled: true, threshold: 0.73, stringsOnly: false, shuffle: false,
          rotate: false, localWrapperThreshold: 0.23, localWrapperCount: 2,
          localWrapperArgCount: 5, maxWrapperOffset: 777, encoding: 'base64'
        },
        numbersToExpressions: {
          enabled: true, passes: 2, threshold: 0.31, internalThreshold: 0.27
        },
        mba: { enabled: true, threshold: 0.37 },
        proxifyLocals: { enabled: true, literalType: 'any' },
        addVararg: { enabled: true },
        wrapInFunction: { enabled: true },
        externalCompatibility: true
      }
    });
    const steps = luarisPlanToRustConfig(plan, 123n).steps;
    const one = (name: typeof steps[number]['name']) => {
      const matches = steps.filter(step => step.name === name);
      expect(matches, `expected exactly one ${name} step`).toHaveLength(1);
      return matches[0]!;
    };

    expect(one('split_strings').settings).toEqual({
      threshold: 0.61, minLength: 3, maxLength: 7,
      concatenationType: 'custom', customFunctionType: 'local',
      customLocalFunctionsCount: 3
    });
    expect(one('control_flow_flatten').settings).toEqual({
      threshold: 0.42, minRunLength: 4, maxRunLength: 9,
      opaquePredicates: false
    });
    expect(one('mba').settings).toEqual({ threshold: 0.37 });
    expect(one('bytecode_vm').settings).toEqual({
      implementation: 'mixed',
      intenseStructure: true, errorHandling: true, staticEnvironment: false,
      decoyBlockCount: 12, poisonDecoys: true, stateChaining: true,
      dispatchLanes: 4, sparseUpvalues: true, antiEmulation: true,
      revocationKey: '', revocationSinkKey: ''
    });
    expect(one('constant_array').settings).toEqual({
      threshold: 0.73, stringsOnly: false, shuffle: false, rotate: false,
      localWrapperThreshold: 0.23, localWrapperCount: 2,
      localWrapperArgCount: 5, maxWrapperOffset: 777, encoding: 'base64'
    });
    const numberSteps = steps.filter(step => step.name === 'numbers_to_expressions');
    expect(numberSteps).toHaveLength(2);
    expect(numberSteps[0]!.settings).toEqual({
      threshold: 0.31, internalThreshold: 0.27, hoist: true
    });
    expect(numberSteps[1]!.settings).toEqual({
      threshold: 0.31, internalThreshold: 0.27, hoist: true
    });
    expect(steps.findLastIndex(step => step.name === 'numbers_to_expressions'))
      .toBeLessThan(steps.findIndex(step => step.name === 'bytecode_vm'));
    expect(one('anti_tamper').settings).toEqual({ useDebug: true, runtimeGuard: true });
    expect(one('anti_executor').settings).toMatchObject({
      strength: 'medium', heartbeat: true, kickReason: 'mapped-kick',
      compatibilityMode: true, instrumentationGuard: true, httpSpyGuard: false
    });
    expect(one('proxify_locals').settings).toEqual({ literalType: 'any' });
    expect(one('rename').settings).toEqual({ nameGenerator: 'MangledShuffled' });
    expect(one('add_vararg').settings).toEqual({});
    expect(one('wrap_in_function').settings).toEqual({});
    expect(steps[0]).toEqual({ name: 'omit_regions', settings: {} });
    expect(steps[1]).toEqual({ name: 'peephole_optimize', settings: { phase: 'pre', optimizationLevel: 2 } });
    expect(steps.at(-2)).toEqual({ name: 'peephole_optimize', settings: { phase: 'post', optimizationLevel: 2 } });
    expect(steps.at(-1)).toEqual({ name: 'minify', settings: {} });
  });

  it('keeps source out of process arguments by placing it only in the request body', () => {
    const plan = buildLuarisPlan({
      source: 'return "secret"', target: 'LuaU', seed: 1n,
      options: { antiTamper: { enabled: false }, antiExecutor: { enabled: false } }
    });
    const build = luarisRustCoreBuildConfig();
    const request = buildLuarisRustRequest('return "secret"', plan, 1n, build);
    expect(request.protocolVersion).toBe(LUARIS_RUST_PROTOCOL_VERSION);
    expect(request.build).toEqual(build);
    expect(request.build.outputMode).toBe('core');
    expect(request.source).toBe('return "secret"');
    expect(JSON.stringify(request.config)).not.toContain('secret');
  });

  it('requires every native pre and post setting in protocol v2', () => {
    expect(luarisRustCoreBuildConfig()).toEqual({
      outputMode: 'core',
      sourceOptimization: 'off',
      autoJitMacros: false,
      autoInlineSmallHelpers: false,
      keyId: 'core-diagnostic',
      buildId: 'core-diagnostic',
      enableChecksum: false,
      hardcodeGlobals: false,
      fragmentLongStrings: false,
      swizzleLookups: false,
      silentLaunch: true,
      branding: false,
      externalCompatibility: true,
      guardEnvironment: false,
      antiExecutorStrength: 'medium',
      cleanupKey: null,
      needsBit32: false,
      bloat: false,
      bloatDensity: 'balanced',
      bloatProfile: 'mixed',
      decoyFacade: false,
      loaderLayers: 0,
      allowLuauUnderscores: false
    });
    expect(luarisRustOptimizeBuildConfig({
      sourceOptimization: 'standard',
      autoJitMacros: true,
      autoInlineSmallHelpers: true
    })).toMatchObject({
      outputMode: 'optimize',
      sourceOptimization: 'standard',
      autoJitMacros: true,
      autoInlineSmallHelpers: true
    });
  });
});
