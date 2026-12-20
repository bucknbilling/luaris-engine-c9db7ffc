import { describe, expect, it } from 'vitest';
import {
  PUBLIC_PROTECTION_PRESETS,
  PUBLIC_PROTECTION_PRESET_INPUTS,
  budgetDecision,
  buildLuarisPlan,
  defaultLuarisOptions,
  luarisOptionsFromLegacyPreset,
  luarisOptionsFromPublicPreset,
  mergeLuarisOptions,
  normalizePublicProtectionPreset,
  sourceUsesLifecycleMacros,
  starterLuarisOptions,
  type LuarisOptionsInput
} from './options.js';
import { deriveLifecycleKeys } from './lifecycle.js';

describe('Luaris options', () => {
  it('varies wrapper scheduling reproducibly without omitting required protection families', () => {
    const plans = Array.from({ length: 32 }, (_, seed) => buildLuarisPlan({ source: 'return "a long source string"',
      target: 'LuaU', seed: BigInt(seed + 1), options: starterLuarisOptions('extreme') }));
    const orders = plans.map(plan => plan.config.Steps.map(step => step.Name));
    expect(new Set(orders.map(order => order.join(','))).size).toBeGreaterThanOrEqual(4);
    expect(new Set(orders.map(order => order.filter(name => name === 'SplitStrings').length))).toEqual(new Set([1, 2]));
    expect(new Set(orders.map(order => order.indexOf('AddVararg') < order.indexOf('WrapInFunction')))).toEqual(new Set([true, false]));
    for (const [index, order] of orders.entries()) {
      expect(order).toEqual(buildLuarisPlan({ source: 'return "a long source string"', target: 'LuaU',
        seed: BigInt(index + 1), options: starterLuarisOptions('extreme') }).config.Steps.map(step => step.Name));
      expect(order.filter(name => name === 'Vmify')).toHaveLength(1);
      for (const name of ['ControlFlowFlatten', 'MixedBooleanArithmetic', 'SharedStringPool', 'AntiTamper', 'AntiExecutor', 'ProxifyLocals']) expect(order).toContain(name);
      expect(order.indexOf('SharedStringPool')).toBeGreaterThan(order.lastIndexOf('SplitStrings'));
      expect(order.indexOf('SharedStringPool')).toBeGreaterThan(order.indexOf('MethodProxy'));
      expect(order.indexOf('ControlFlowFlatten')).toBeGreaterThan(order.indexOf('SharedStringPool'));
      expect(order.indexOf('MixedBooleanArithmetic')).toBeGreaterThan(order.indexOf('ControlFlowFlatten'));
      expect(order.indexOf('GlobalProxy')).toBeGreaterThan(order.indexOf('MethodProxy'));
      expect(order.indexOf('Vmify')).toBeGreaterThan(order.indexOf('ControlFlowFlatten'));
      expect(order.indexOf('ProxifyLocals')).toBeGreaterThan(order.indexOf('AntiExecutor'));
    }
  });
  it('publishes one compiler baseline and normalizes only recognized legacy inputs', () => {
    expect(PUBLIC_PROTECTION_PRESETS).toEqual(['luaris']);
    const baseline = luarisOptionsFromPublicPreset();
    expect(normalizePublicProtectionPreset(undefined)).toBe('luaris');
    for (const preset of PUBLIC_PROTECTION_PRESET_INPUTS) {
      expect(normalizePublicProtectionPreset(preset)).toBe('luaris');
      expect(luarisOptionsFromPublicPreset(preset)).toEqual(baseline);
    }
    for (const invalid of [null, '', 'Maximum', 'Luaris', 'unknown', false, 1, {}]) {
      expect(normalizePublicProtectionPreset(invalid)).toBeNull();
      expect(() => luarisOptionsFromPublicPreset(invalid as never)).toThrow('Unknown public protection preset');
    }
  });

  it('retains the former Scale density without enabling optional runtime requirements', () => {
    const baseline = luarisOptionsFromPublicPreset('luaris');
    expect(baseline).toMatchObject({
      vm: { enabled: true, implementation: 'mixed', decoyBlockCount: 14, poisonDecoys: true, threadedDispatch: true },
      antiEmulation: { enabled: true },
      antiTamper: { enabled: true, useDebugLibrary: true, httpSpyGuard: true },
      splitStrings: { threshold: 0.85, minLength: 2, maxLength: 4, concatenationType: 'custom', customFunctionType: 'local', customLocalFunctionsCount: 2 },
      controlFlow: { enabled: true, threshold: 0.8, opaquePredicates: true },
      constantArray: { threshold: 0.85, localWrapperCount: 2, encoding: 'base64' },
      numbersToExpressions: { enabled: true, passes: 3, threshold: 0.45, internalThreshold: 0.18 },
      mba: { enabled: true, threshold: 0.7 },
      proxifyLocals: { enabled: true, literalType: 'any' },
      useDebugLibrary: false, gcFixes: false, externalCompatibility: false,
      intenseVmStructure: true, vmCompression: false, staticEnvironment: false,
      hardcodeGlobals: false, disableLineInformation: false, optimizationLevel: 2
    });
    const plan = buildLuarisPlan({ source: 'return 7', target: 'LuaU', seed: 73n, options: baseline });
    expect(plan.config.Steps.filter(step => step.Name === 'Vmify')).toHaveLength(1);
    expect(plan.config.Steps.find(step => step.Name === 'Vmify')?.Settings?.Implementation).toBe('mixed');
  });

  it('maps legacy maximum to a seeded custom plan', () => {
    const plan = buildLuarisPlan({
      source: 'print("x")',
      target: 'LuaU',
      seed: 123n,
      options: luarisOptionsFromLegacyPreset('Maximum')
    });
    expect(plan.config.Seed).toBeGreaterThan(0);
    expect(plan.label).toContain('vm');
    expect(plan.config.Steps.some(step => step.Name === 'Vmify')).toBe(true);
    expect(plan.config.Steps.some(step => step.Name === 'ControlFlowFlatten')).toBe(true);
    expect(plan.config.Steps.some(step => step.Name === 'MixedBooleanArithmetic')).toBe(true);
  });

  it('keeps anti-emulation off by default and honors the engine kill switch', () => {
    const previous = process.env.LUARIS_ANTI_EMULATION;
    try {
      delete process.env.LUARIS_ANTI_EMULATION;
      const defaultPlan = buildLuarisPlan({
        source: 'print("default")',
        target: 'LuaU',
        seed: 11n
      });
      const defaultVm = defaultPlan.config.Steps.find((step) => step.Name === 'Vmify');
      expect(defaultPlan.options.antiEmulation.enabled).toBe(false);
      expect(defaultVm?.Settings?.AntiEmulation).toBe(false);

      const enabledPlan = buildLuarisPlan({
        source: 'print("enabled")',
        target: 'LuaU',
        seed: 12n,
        options: { antiEmulation: { enabled: true } }
      });
      const enabledVm = enabledPlan.config.Steps.find((step) => step.Name === 'Vmify');
      expect(enabledVm?.Settings?.AntiEmulation).toBe(true);

      process.env.LUARIS_ANTI_EMULATION = '0';
      const killedPlan = buildLuarisPlan({
        source: 'print("killed")',
        target: 'LuaU',
        seed: 13n,
        options: { antiEmulation: { enabled: true } }
      });
      const killedVm = killedPlan.config.Steps.find((step) => step.Name === 'Vmify');
      expect(killedVm?.Settings?.AntiEmulation).toBe(false);
    } finally {
      if (previous === undefined) delete process.env.LUARIS_ANTI_EMULATION;
      else process.env.LUARIS_ANTI_EMULATION = previous;
    }
  });

  it('enables the HTTP spy guard by default and honors both opt-outs', () => {
    const previous = process.env.LUARIS_ANTI_HTTP_SPY;
    try {
      delete process.env.LUARIS_ANTI_HTTP_SPY;
      const defaultPlan = buildLuarisPlan({
        source: 'print("default")',
        target: 'LuaU',
        seed: 21n
      });
      const defaultGuard = defaultPlan.config.Steps.find((step) => step.Name === 'AntiExecutor');
      const defaultVm = defaultPlan.config.Steps.find((step) => step.Name === 'Vmify');
      expect(defaultPlan.options.antiTamper.httpSpyGuard).toBe(true);
      expect(defaultGuard?.Settings?.HttpSpyGuard).toBe(true);
      expect(defaultGuard?.Settings?.CleanupKey).toBe('');
      expect(defaultGuard?.Settings?.RevocationKey).toMatch(/^__cfr_[a-z0-9]+$/);
      expect(defaultGuard?.Settings?.RevocationSinkKey).toMatch(/^__cfs_[a-z0-9]+$/);
      expect(defaultVm?.Settings?.RevocationKey).toBe(defaultGuard?.Settings?.RevocationKey);
      expect(defaultVm?.Settings?.RevocationSinkKey).toBe(defaultGuard?.Settings?.RevocationSinkKey);

      const lifecycleSeed = 24n;
      const lifecycleKeys = deriveLifecycleKeys(lifecycleSeed);
      const lifecyclePlan = buildLuarisPlan({
        source: 'local tracked = LUARIS_TRACK({})',
        target: 'LuaU',
        seed: lifecycleSeed
      });
      expect(lifecyclePlan.config.Steps.find((step) => step.Name === 'AntiExecutor')?.Settings?.CleanupKey)
        .toBe(lifecycleKeys.cleanupKey);

      const requestOptOut = buildLuarisPlan({
        source: 'print("request opt out")',
        target: 'LuaU',
        seed: 22n,
        options: { antiTamper: { httpSpyGuard: false } }
      });
      const requestOptOutGuard = requestOptOut.config.Steps.find((step) => step.Name === 'AntiExecutor');
      const requestOptOutVm = requestOptOut.config.Steps.find((step) => step.Name === 'Vmify');
      expect(requestOptOutGuard?.Settings?.HttpSpyGuard).toBe(false);
      expect(requestOptOutGuard?.Settings?.CleanupKey).toBe('');
      expect(requestOptOutGuard?.Settings?.RevocationKey).toBe('');
      expect(requestOptOutGuard?.Settings?.RevocationSinkKey).toBe('');
      expect(requestOptOutVm?.Settings?.RevocationKey).toBe('');
      expect(requestOptOutVm?.Settings?.RevocationSinkKey).toBe('');

      const httpOnly = defaultLuarisOptions();
      httpOnly.antiExecutor.enabled = false;
      const httpOnlyPlan = buildLuarisPlan({
        source: 'print("HTTP guard only")',
        target: 'LuaU',
        seed: 220n,
        options: httpOnly
      });
      const httpOnlyStep = httpOnlyPlan.config.Steps.find((step) => step.Name === 'AntiExecutor');
      expect(httpOnlyStep?.Settings?.InstrumentationGuard).toBe(false);
      expect(httpOnlyStep?.Settings?.HttpSpyGuard).toBe(true);
      expect(httpOnlyStep?.Settings?.CleanupKey).toBe('');
      expect(httpOnlyStep?.Settings?.RevocationSinkKey).toMatch(/^__cfs_[a-z0-9]+$/);
      expect(httpOnlyPlan.config.Steps.find((step) => step.Name === 'Vmify')?.Settings?.RevocationSinkKey)
        .toBe(httpOnlyStep?.Settings?.RevocationSinkKey);

      process.env.LUARIS_ANTI_HTTP_SPY = '0';
      const emergencyOptOut = buildLuarisPlan({
        source: 'print("emergency opt out")',
        target: 'LuaU',
        seed: 23n
      });
      const disabledGuard = emergencyOptOut.config.Steps.find((step) => step.Name === 'AntiExecutor');
      const disabledVm = emergencyOptOut.config.Steps.find((step) => step.Name === 'Vmify');
      expect(disabledGuard?.Settings?.HttpSpyGuard).toBe(false);
      expect(disabledGuard?.Settings?.CleanupKey).toBe('');
      expect(disabledGuard?.Settings?.RevocationKey).toBe('');
      expect(disabledGuard?.Settings?.RevocationSinkKey).toBe('');
      expect(disabledVm?.Settings?.RevocationKey).toBe('');
      expect(disabledVm?.Settings?.RevocationSinkKey).toBe('');
    } finally {
      if (previous === undefined) delete process.env.LUARIS_ANTI_HTTP_SPY;
      else process.env.LUARIS_ANTI_HTTP_SPY = previous;
    }
  });

  it('enables each tamper detection by default and honors its per-build and process-wide opt-outs', () => {
    const names = ['LUARIS_ANTI_PREBOOT_HOOK', 'LUARIS_ANTI_DUMP', 'LUARIS_ANTI_HTTP_EXFIL', 'LUARIS_ANTI_HTTP_SPY'] as const;
    const previous = Object.fromEntries(names.map(name => [name, process.env[name]]));
    const guardOf = (plan: ReturnType<typeof buildLuarisPlan>) =>
      plan.config.Steps.find((step) => step.Name === 'AntiExecutor')?.Settings;
    try {
      for (const name of names) delete process.env[name];
      expect(guardOf(buildLuarisPlan({ source: 'print(1)', target: 'LuaU', seed: 31n })))
        .toMatchObject({ PrebootHookGuard: true, DumpGuard: true, HttpExfilGuard: true });
      expect(guardOf(buildLuarisPlan({
        source: 'print(1)', target: 'LuaU', seed: 32n, options: { antiTamper: { dumpGuard: false } }
      }))).toMatchObject({ PrebootHookGuard: true, DumpGuard: false, HttpExfilGuard: true });
      // The detections reuse the HTTP guard's teardown, so they follow it off.
      expect(guardOf(buildLuarisPlan({
        source: 'print(1)', target: 'LuaU', seed: 33n, options: { antiTamper: { httpSpyGuard: false } }
      }))).toMatchObject({ HttpSpyGuard: false, PrebootHookGuard: false, DumpGuard: false, HttpExfilGuard: false });
      for (const [name, setting] of [
        ['LUARIS_ANTI_PREBOOT_HOOK', 'PrebootHookGuard'],
        ['LUARIS_ANTI_DUMP', 'DumpGuard'],
        ['LUARIS_ANTI_HTTP_EXFIL', 'HttpExfilGuard']
      ] as const) {
        process.env[name] = '0';
        const killed = guardOf(buildLuarisPlan({ source: 'print(1)', target: 'LuaU', seed: 34n }));
        expect(killed?.[setting]).toBe(false);
        expect(killed?.HttpSpyGuard).toBe(true);
        delete process.env[name];
      }
    } finally {
      for (const name of names) {
        if (previous[name] === undefined) delete process.env[name];
        else process.env[name] = previous[name];
      }
    }
  });

  it('flags builds that exceed the configured budget', () => {
    const options = starterLuarisOptions('balanced');
    options.sizeControl.maxOutputBytes = 1024;
    const decision = budgetDecision(options, {
      inputBytes: 100,
      outputBytes: 4096
    });
    expect(decision.exceeded).toBe(true);
  });

  it('strips the retired VM fallback flag from untrusted option objects', () => {
    const input = {
      sizeControl: { allowVmFallback: true }
    } as unknown as LuarisOptionsInput;
    const options = mergeLuarisOptions(defaultLuarisOptions(), input);
    expect(options.sizeControl).not.toHaveProperty('allowVmFallback');
  });

  it('keeps every requested protection family in mega-script plans', () => {
    const source = Array.from({ length: 14000 }, (_, i) => `local value_${i}=(${i}%17)+${i}`).join('\n');
    const plan = buildLuarisPlan({
      source,
      target: 'LuaU',
      seed: 123n,
      options: starterLuarisOptions('extreme')
    });
    const stepNames = plan.config.Steps.map((step) => step.Name);

    expect(plan.label).toContain('vm');
    expect(plan.label).toContain('cff');
    expect(plan.label).toContain('mba');
    expect(plan.label).toContain('proxy');
    expect(plan.config.Steps.some((step) => step.Name === 'SplitStrings')).toBe(true);
    expect(plan.config.Steps.some((step) => step.Name === 'SharedStringPool')).toBe(true);
    expect(stepNames).toContain('AntiTamper');
    expect(stepNames).toContain('AntiExecutor');
    expect(stepNames).toContain('ControlFlowFlatten');
    expect(stepNames).toContain('MixedBooleanArithmetic');
    expect(stepNames).toContain('NumbersToExpressions');
    expect(stepNames).toContain('Vmify');
    expect(stepNames).toContain('ConstantArray');
    expect(stepNames).toContain('ProxifyLocals');
    expect(stepNames).toContain('AddVararg');
    expect(stepNames).toContain('WrapInFunction');
    expect(plan.options.antiExecutor.heartbeat).toBe(false);
    expect(plan.options.antiExecutor.strength).toBe('high');
    expect(plan.options.antiTamper.httpSpyGuard).toBe(true);
    expect(plan.config.Steps.find((step) => step.Name === 'AntiExecutor')?.Settings?.HttpSpyGuard).toBe(true);
    expect(plan.options.vm.decoyBlockCount).toBe(8);
    expect(plan.options.vm.poisonDecoys).toBe(true);
    expect(plan.options.antiEmulation.enabled).toBe(true);
    expect(plan.config.Steps.find((step) => step.Name === 'Vmify')?.Settings?.AntiEmulation).toBe(true);
    expect(plan.options.numbersToExpressions.passes).toBe(2);
    expect(plan.options.sizeControl.maxOutputBytes).toBeGreaterThanOrEqual(64 * 1024 * 1024);
    expect(plan.warnings.join('\n')).not.toMatch(/disabled|reduced|lighter|stripped|fallback|skipped/i);
  });

  it('compiles large scripts into the VM after source-level protection passes', () => {
    // Large enough to defer the VM past the source-level passes (>64 KB).
    const source = Array.from({ length: 3000 }, (_, i) => `do local value=(${i}%17)+${i}; _G.__luaris_probe=(_G.__luaris_probe or 0)+value end`).join('\n');
    const plan = buildLuarisPlan({
      source,
      target: 'LuaU',
      seed: 456n,
      options: starterLuarisOptions('extreme')
    });
    const stepNames = plan.config.Steps.map((step) => step.Name);
    const vmIndex = stepNames.lastIndexOf('Vmify');

    // Source-level value/number/flow obfuscation still runs BEFORE the VM so the
    // user's logic carries those layers into the bytecode.
    expect(vmIndex).toBeGreaterThan(stepNames.indexOf('ConstantArray'));
    expect(vmIndex).toBeGreaterThan(stepNames.lastIndexOf('NumbersToExpressions'));
    // ProxifyLocals runs AFTER the VM: proxifying source locals means every
    // access becomes a metatable dispatch the VM re-interprets per instruction
    // (~20x runtime tax) and is redundant with the VM already hiding locals as
    // registers. Placed after Vmify, proxify wraps the dispatcher instead — the
    // same ordering small (VM-early) builds already use.
    expect(vmIndex).toBeLessThan(stepNames.indexOf('ProxifyLocals'));
    expect(vmIndex).toBeLessThan(stepNames.indexOf('AddVararg'));
    expect(vmIndex).toBeLessThan(stepNames.indexOf('WrapInFunction'));
    expect(vmIndex).toBeLessThan(stepNames.indexOf('AntiTamper'));
    expect(vmIndex).toBeLessThan(stepNames.indexOf('AntiExecutor'));
    expect(stepNames).toContain('ControlFlowFlatten');
    expect(stepNames).toContain('MixedBooleanArithmetic');
    expect(stepNames).toContain('ProxifyLocals');
  });

  it('keeps local protection on huge builds with the unified baseline', () => {
    const line = (i: number) => `do local value=(${i}%17)+${i}; _G.__probe=(_G.__probe or 0)+value end`;
    const steps = (count: number) =>
      buildLuarisPlan({
        source: Array.from({ length: count }, (_, i) => line(i)).join('\n'),
        target: 'LuaU',
        seed: 7n,
        options: luarisOptionsFromPublicPreset('luaris')
      }).config.Steps.map((step) => step.Name);

    for (const count of [2000, 9000]) {
      const names = steps(count);
      expect(names).toContain('ProxifyLocals');
      expect(names).toContain('Vmify');
      expect(names).toContain('ControlFlowFlatten');
      expect(names).toContain('MixedBooleanArithmetic');
    }
  });

  it('detects lifecycle calls without treating inert text or member names as macros', () => {
    expect(sourceUsesLifecycleMacros([
      '-- LUARIS_TRACK({})',
      'local quoted = "LUARIS_ON_UNLOAD(function() end)"',
      "local long = [=[LUARIS_TRACK({})]=]",
      'local interpolated = `LUARIS_TRACK({})`',
      'function LUARIS_TRACK(value) return value end',
      'registry.LUARIS_ON_UNLOAD(function() end)',
      'registry:LUARIS_TRACK({})'
    ].join('\n'))).toBe(false);

    expect(sourceUsesLifecycleMacros([
      'local tracked = LUARIS_TRACK -- permitted trivia',
      '  --[=[between name and arguments]=]',
      '  ({})'
    ].join('\n'))).toBe(true);
    expect(sourceUsesLifecycleMacros('LUARIS_ON_UNLOAD(function() end)')).toBe(true);
    expect(sourceUsesLifecycleMacros('return LUARIS_TRACK { connected = true }')).toBe(true);
    expect(sourceUsesLifecycleMacros('::again:: LUARIS_TRACK({})')).toBe(true);
  });

  it('publishes cleanup only for a lifecycle call in original source', () => {
    const inertSeed = 25n;
    const inertKeys = deriveLifecycleKeys(inertSeed);
    const inertPlan = buildLuarisPlan({
      source: '-- LUARIS_TRACK({})\nprint("LUARIS_ON_UNLOAD(function() end)")',
      target: 'LuaU',
      seed: inertSeed
    });
    expect(inertPlan.config.Steps.find((step) => step.Name === 'AntiExecutor')?.Settings?.CleanupKey)
      .toBe('');

    const activeSeed = 26n;
    const activeKeys = deriveLifecycleKeys(activeSeed);
    const activePlan = buildLuarisPlan({
      source: 'LUARIS_ON_UNLOAD(function() print("clean") end)',
      target: 'LuaU',
      seed: activeSeed
    });
    expect(activePlan.config.Steps.find((step) => step.Name === 'AntiExecutor')?.Settings?.CleanupKey)
      .toBe(activeKeys.cleanupKey);
    expect(inertKeys.cleanupKey).not.toBe(activeKeys.cleanupKey);
  });

  it('never compiles generated guard runtimes because comment trivia crosses the large-input threshold', () => {
    const options = defaultLuarisOptions();
    options.renameVariables = false;
    options.splitStrings.enabled = false;
    options.encryptStrings.enabled = false;
    options.constantArray.enabled = false;
    options.controlFlow.enabled = false;
    options.numbersToExpressions.enabled = false;
    options.mba.enabled = false;
    options.proxifyLocals.enabled = true;
    options.addVararg.enabled = true;
    options.wrapInFunction.enabled = true;
    options.vm.enabled = true;
    options.antiTamper.enabled = true;
    options.antiExecutor.enabled = true;

    const paddedSource = `print("ok")\n-- ${'padding'.repeat(10_000)}`;
    const plan = buildLuarisPlan({
      source: paddedSource,
      target: 'LuaU',
      seed: 703n,
      options
    });
    const names = plan.config.Steps.map(step => step.Name);
    const vmIndex = names.indexOf('Vmify');

    expect(Buffer.byteLength(paddedSource, 'utf8')).toBeGreaterThan(64 * 1024);
    expect(vmIndex).toBeLessThan(names.indexOf('AddVararg'));
    expect(vmIndex).toBeLessThan(names.indexOf('WrapInFunction'));
    expect(vmIndex).toBeLessThan(names.indexOf('AntiTamper'));
    expect(vmIndex).toBeLessThan(names.indexOf('AntiExecutor'));
    expect(vmIndex).toBeLessThan(names.indexOf('ProxifyLocals'));
  });

  it('routes external compatibility without removing protection layers', () => {
    const plan = buildLuarisPlan({
      source: 'print("compat")',
      target: 'LuaU',
      seed: 7n,
      options: { externalCompatibility: true }
    });
    const antiExecutor = plan.config.Steps.find((step) => step.Name === 'AntiExecutor');

    expect(plan.options.externalCompatibility).toBe(true);
    expect(plan.options.vm.enabled).toBe(true);
    expect(plan.options.antiTamper.enabled).toBe(true);
    expect(antiExecutor?.Settings?.CompatibilityMode).toBe(true);
    expect(antiExecutor?.Settings?.HttpSpyGuard).toBe(true);
  });

  it('emits compatibility warnings as valid Unicode text', () => {
    const plan = buildLuarisPlan({
      source: 'print("warning text")',
      target: 'LuaU',
      seed: 9n,
      options: {
        hardcodeGlobals: true,
        fragmentLongStrings: true
      }
    });
    const warnings = plan.warnings.join('\n');

    expect(warnings).toContain('Hardcode Globals is on —');
    expect(warnings).toContain('Fragment Long Strings is on —');
    expect(warnings).not.toContain('â');
  });
});
