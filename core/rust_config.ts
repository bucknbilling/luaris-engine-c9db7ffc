import type { LuarisCoreStep, LuarisPlan } from './options.js';

export const LUARIS_RUST_PROTOCOL_VERSION = 2 as const;

export const RUST_STEP_NAMES = [
  'omit_regions',
  'peephole_optimize',
  'rename',
  'split_strings',
  'method_proxy',
  'global_proxy',
  'string_encrypt',
  'control_flow_flatten',
  'mba',
  'numbers_to_expressions',
  'bytecode_vm',
  'vmify',
  'constant_array',
  'add_vararg',
  'wrap_in_function',
  'anti_tamper',
  'anti_executor',
  'proxify_locals',
  'minify',
] as const;
export type LuarisRustStepName = typeof RUST_STEP_NAMES[number];

export interface LuarisRustStep {
  name: LuarisRustStepName;
  settings: Record<string, string | number | boolean>;
}

export interface LuarisRustPipelineConfig {
  target: 'LuaU' | 'Lua51';
  /** Exact unsigned 64-bit seed. A decimal string avoids JavaScript precision loss. */
  seed: string;
  steps: LuarisRustStep[];
  stepSeedIndices?: number[];
}

export type LuarisRustOutputMode = 'full' | 'core' | 'optimize';
export type LuarisRustBuildStrength = 'low' | 'medium' | 'high';
export type LuarisRustBloatDensity = 'low' | 'balanced' | 'high';
export type LuarisRustBloatProfile = 'mixed' | 'ui' | 'runtime' | 'loader';
export type LuarisRustSourceOptimization = 'off' | 'standard';
export type LuarisEntryWrapper = 'method' | 'callable' | 'callable-locked';

/**
 * Complete native shell configuration for JSON protocol v2.
 *
 * All fields stay required so a stale caller cannot silently omit a newly
 * ported protection. `core` is reserved for focused diagnostics and startup
 * probes; production builds must explicitly request `full`.
 */
export interface LuarisRustBuildConfig {
  outputMode: LuarisRustOutputMode;
  sourceOptimization: LuarisRustSourceOptimization;
  autoJitMacros: boolean;
  autoInlineSmallHelpers: boolean;
  keyId: string;
  buildId: string;
  enableChecksum: boolean;
  hardcodeGlobals: boolean;
  staticEnvironment?: boolean;
  staticModule?: boolean;
  optimizationLevel?: 1 | 2 | 3;
  gcFixes?: boolean;
  vmCompression?: boolean;
  disableLineInformation?: boolean;
  useDebugLibrary?: boolean;
  fragmentLongStrings: boolean;
  swizzleLookups: boolean;
  silentLaunch: boolean;
  branding: boolean;
  externalCompatibility: boolean;
  guardEnvironment: boolean;
  antiExecutorStrength: LuarisRustBuildStrength;
  cleanupKey: string | null;
  needsBit32: boolean;
  bloat: boolean;
  bloatDensity: LuarisRustBloatDensity;
  bloatProfile: LuarisRustBloatProfile;
  decoyFacade: boolean;
  counterAnalysis?: boolean;
  loaderLayers: number;
  allowLuauUnderscores: boolean;
  /**
   * Anti-format: emit inert lexer-desync traps on the shipped surface so
   * beautifiers and lexer-based dumpers (e.g. Aspect's `lex()`) mis-tokenize
   * the loader. Zero runtime cost. Omitted means off. Kill-switch:
   * LUARIS_ANTI_FORMAT=0.
   */
  antiFormat?: boolean;
  /** Full builds default to callable-locked; method is the compatibility override. */
  entryWrapper?: LuarisEntryWrapper;
  /** Source dialect to normalize before parsing. Omitted means standard Lua. */
  dialect?: LuarisRustDialect;
  lua51Source?: boolean;
  luaLexicalEnv?: boolean;
}

/** Non-standard Lua dialects the engine normalizes before parsing. */
export type LuarisRustDialect = 'standard' | 'glua' | 'cfx';

export interface LuarisRustRequest {
  protocolVersion: typeof LUARIS_RUST_PROTOCOL_VERSION;
  source: string;
  config: LuarisRustPipelineConfig;
  build: LuarisRustBuildConfig;
}

export type LuarisOptionOwner =
  | 'rust-config'
  | 'typescript-budget'
  | 'plan-fanout'
  | 'compatibility-alias';

export interface LuarisOptionMapping {
  option: string;
  owner: LuarisOptionOwner;
  destination: string;
}

/**
 * Exhaustive source-of-truth for every LuarisOptions leaf.
 *
 * `rust-config` fields cross the process boundary and every Lua/Luau-emitting
 * pre/post transform is native. TypeScript owns only planning and budgets.
 * `compatibility-alias` is a retained API spelling that selects the stronger
 * replacement implemented by the Rust core.
 */
export const LUARIS_RUST_OPTION_MAPPING: readonly LuarisOptionMapping[] = [
  { option: 'renameVariables', owner: 'rust-config', destination: 'rename step' },
  { option: 'nameGenerator', owner: 'rust-config', destination: 'rename.nameGenerator' },
  { option: 'sizeControl.mode', owner: 'typescript-budget', destination: 'budgetDecision' },
  { option: 'sizeControl.maxOutputBytes', owner: 'typescript-budget', destination: 'budgetDecision' },
  { option: 'sizeControl.maxExpansionRatio', owner: 'typescript-budget', destination: 'budgetDecision' },
  { option: 'splitStrings.enabled', owner: 'rust-config', destination: 'split_strings inclusion' },
  { option: 'splitStrings.threshold', owner: 'rust-config', destination: 'split_strings.threshold' },
  { option: 'splitStrings.minLength', owner: 'rust-config', destination: 'split_strings.minLength' },
  { option: 'splitStrings.maxLength', owner: 'rust-config', destination: 'split_strings.maxLength' },
  { option: 'splitStrings.concatenationType', owner: 'rust-config', destination: 'split_strings.concatenationType' },
  { option: 'splitStrings.customFunctionType', owner: 'rust-config', destination: 'split_strings.customFunctionType' },
  { option: 'splitStrings.customLocalFunctionsCount', owner: 'rust-config', destination: 'split_strings.customLocalFunctionsCount' },
  { option: 'encryptStrings.enabled', owner: 'rust-config', destination: 'string_encrypt inclusion' },
  { option: 'encryptStrings.useSharedPool', owner: 'compatibility-alias', destination: 'SharedStringPool replacement selected whenever encryption is enabled' },
  { option: 'antiTamper.enabled', owner: 'rust-config', destination: 'anti_tamper inclusion' },
  { option: 'antiTamper.useDebugLibrary', owner: 'rust-config', destination: 'anti_tamper.useDebug' },
  { option: 'antiTamper.httpSpyGuard', owner: 'rust-config', destination: 'anti_executor.httpSpyGuard' },
  { option: 'antiTamper.prebootHookGuard', owner: 'rust-config', destination: 'anti_executor.prebootHookGuard' },
  { option: 'antiTamper.dumpGuard', owner: 'rust-config', destination: 'anti_executor.dumpGuard' },
  { option: 'antiTamper.httpExfilGuard', owner: 'rust-config', destination: 'anti_executor.httpExfilGuard' },
  { option: 'antiTamper.runtimeGuard', owner: 'rust-config', destination: 'anti_tamper.runtimeGuard' },
  { option: 'antiExecutor.enabled', owner: 'rust-config', destination: 'anti_executor.instrumentationGuard/inclusion' },
  { option: 'antiExecutor.strength', owner: 'rust-config', destination: 'anti_executor.strength' },
  { option: 'antiExecutor.heartbeat', owner: 'rust-config', destination: 'anti_executor.heartbeat' },
  { option: 'antiExecutor.kickReason', owner: 'rust-config', destination: 'anti_executor.kickReason' },
  { option: 'antiEmulation.enabled', owner: 'rust-config', destination: 'bytecode_vm.antiEmulation' },
  { option: 'vm.enabled', owner: 'rust-config', destination: 'bytecode_vm inclusion' },
  { option: 'vm.implementation', owner: 'rust-config', destination: 'bytecode_vm.implementation' },
  { option: 'vm.decoyBlockCount', owner: 'rust-config', destination: 'bytecode_vm.decoyBlockCount' },
  { option: 'vm.poisonDecoys', owner: 'rust-config', destination: 'bytecode_vm.poisonDecoys' },
  { option: 'vm.threadedDispatch', owner: 'rust-config', destination: 'bytecode_vm.dispatchLanes' },
  { option: 'controlFlow.enabled', owner: 'rust-config', destination: 'control_flow_flatten inclusion' },
  { option: 'controlFlow.threshold', owner: 'rust-config', destination: 'control_flow_flatten.threshold' },
  { option: 'controlFlow.minRunLength', owner: 'rust-config', destination: 'control_flow_flatten.minRunLength' },
  { option: 'controlFlow.maxRunLength', owner: 'rust-config', destination: 'control_flow_flatten.maxRunLength' },
  { option: 'controlFlow.opaquePredicates', owner: 'rust-config', destination: 'control_flow_flatten.opaquePredicates' },
  { option: 'constantArray.enabled', owner: 'rust-config', destination: 'constant_array inclusion' },
  { option: 'constantArray.threshold', owner: 'rust-config', destination: 'constant_array.threshold' },
  { option: 'constantArray.stringsOnly', owner: 'rust-config', destination: 'constant_array.stringsOnly' },
  { option: 'constantArray.shuffle', owner: 'rust-config', destination: 'constant_array.shuffle' },
  { option: 'constantArray.rotate', owner: 'rust-config', destination: 'constant_array.rotate' },
  { option: 'constantArray.localWrapperThreshold', owner: 'rust-config', destination: 'constant_array.localWrapperThreshold' },
  { option: 'constantArray.localWrapperCount', owner: 'rust-config', destination: 'constant_array.localWrapperCount' },
  { option: 'constantArray.localWrapperArgCount', owner: 'rust-config', destination: 'constant_array.localWrapperArgCount' },
  { option: 'constantArray.maxWrapperOffset', owner: 'rust-config', destination: 'constant_array.maxWrapperOffset' },
  { option: 'constantArray.encoding', owner: 'rust-config', destination: 'constant_array.encoding' },
  { option: 'numbersToExpressions.enabled', owner: 'rust-config', destination: 'numbers_to_expressions inclusion' },
  { option: 'numbersToExpressions.passes', owner: 'rust-config', destination: 'ordered repeated numbers_to_expressions steps' },
  { option: 'numbersToExpressions.threshold', owner: 'rust-config', destination: 'numbers_to_expressions.threshold' },
  { option: 'numbersToExpressions.internalThreshold', owner: 'rust-config', destination: 'numbers_to_expressions.internalThreshold' },
  { option: 'mba.enabled', owner: 'rust-config', destination: 'mba inclusion' },
  { option: 'mba.threshold', owner: 'rust-config', destination: 'mba.threshold' },
  { option: 'proxifyLocals.enabled', owner: 'rust-config', destination: 'proxify_locals inclusion' },
  { option: 'proxifyLocals.literalType', owner: 'rust-config', destination: 'proxify_locals.literalType' },
  { option: 'addVararg.enabled', owner: 'rust-config', destination: 'add_vararg inclusion' },
  { option: 'wrapInFunction.enabled', owner: 'rust-config', destination: 'wrap_in_function inclusion' },
  { option: 'compactOutput', owner: 'plan-fanout', destination: 'size/split/constant-array config before serialization' },
  { option: 'externalCompatibility', owner: 'rust-config', destination: 'build.externalCompatibility and anti_executor.compatibilityMode' },
  { option: 'hardcodeGlobals', owner: 'rust-config', destination: 'build.hardcodeGlobals' },
  { option: 'staticEnvironment', owner: 'rust-config', destination: 'build.staticEnvironment and bytecode_vm.staticEnvironment' },
  { option: 'optimizationLevel', owner: 'rust-config', destination: 'build.optimizationLevel and peephole_optimize.optimizationLevel' },
  { option: 'intenseVmStructure', owner: 'rust-config', destination: 'bytecode_vm.intenseStructure' },
  { option: 'gcFixes', owner: 'rust-config', destination: 'build.gcFixes' },
  { option: 'vmCompression', owner: 'rust-config', destination: 'build.vmCompression' },
  { option: 'disableLineInformation', owner: 'rust-config', destination: 'build.disableLineInformation and bytecode_vm.errorHandling' },
  { option: 'useDebugLibrary', owner: 'rust-config', destination: 'build.useDebugLibrary' },
  { option: 'fragmentLongStrings', owner: 'rust-config', destination: 'build.fragmentLongStrings' },
  { option: 'swizzleLookups', owner: 'rust-config', destination: 'build.swizzleLookups' },
  { option: 'silentLaunch', owner: 'rust-config', destination: 'build.silentLaunch' },
  { option: 'branding', owner: 'rust-config', destination: 'build.branding' }
] as const;

function lowerSettings(
  settings: Record<string, string | number | boolean> | undefined,
  keyMap: Record<string, string>
): Record<string, string | number | boolean> {
  const source = settings ?? {};
  const result: Record<string, string | number | boolean> = {};
  for (const [sourceKey, destinationKey] of Object.entries(keyMap)) {
    if (!(sourceKey in source)) {
      throw new Error(`Luaris Rust mapping is missing required ${sourceKey} setting`);
    }
    result[destinationKey] = source[sourceKey]!;
  }
  const unexpected = Object.keys(source).filter(key => !(key in keyMap));
  if (unexpected.length > 0) {
    throw new Error(`Luaris Rust mapping does not recognize setting(s): ${unexpected.join(', ')}`);
  }
  return result;
}

function mapCoreStep(
  step: LuarisCoreStep,
  peepholePhase?: 'pre' | 'post'
): LuarisRustStep[] {
  switch (step.Name) {
    case 'OmitRegions':
      return [{ name: 'omit_regions', settings: lowerSettings(step.Settings, {}) }];
    case 'PeepholeOptimize':
      lowerSettings(step.Settings, { OptimizationLevel: 'optimizationLevel' });
      if (!peepholePhase) {
        throw new Error('Luaris Rust mapping could not determine the PeepholeOptimize phase');
      }
      return [{ name: 'peephole_optimize', settings: { phase: peepholePhase, optimizationLevel: step.Settings?.OptimizationLevel ?? 2 } }];
    case 'SplitStrings':
      return [{ name: 'split_strings', settings: lowerSettings(step.Settings, {
        Treshold: 'threshold', MinLength: 'minLength', MaxLength: 'maxLength',
        ConcatenationType: 'concatenationType', CustomFunctionType: 'customFunctionType',
        CustomLocalFunctionsCount: 'customLocalFunctionsCount'
      }) }];
    case 'MethodProxy':
      return [{ name: 'method_proxy', settings: lowerSettings(step.Settings, {}) }];
    case 'GlobalProxy':
      return [{ name: 'global_proxy', settings: lowerSettings(step.Settings, {}) }];
    case 'SharedStringPool':
      return [{ name: 'string_encrypt', settings: lowerSettings(step.Settings, {}) }];
    case 'ControlFlowFlatten':
      return [{ name: 'control_flow_flatten', settings: lowerSettings(step.Settings, {
        Treshold: 'threshold', MinRunLength: 'minRunLength', MaxRunLength: 'maxRunLength',
        OpaquePredicates: 'opaquePredicates'
      }) }];
    case 'MixedBooleanArithmetic':
      return [{ name: 'mba', settings: lowerSettings(step.Settings, { Treshold: 'threshold' }) }];
    case 'NumbersToExpressions':
      return [{ name: 'numbers_to_expressions', settings: {
        ...lowerSettings(step.Settings, {
        Treshold: 'threshold', InternalTreshold: 'internalThreshold',
        ...(Object.prototype.hasOwnProperty.call(step.Settings ?? {}, 'Hoist') ? { Hoist: 'hoist' } : {})
        }),
        hoist: step.Settings?.Hoist ?? true
      } }];
    case 'Vmify': {
      const settings = lowerSettings(step.Settings, {
        Implementation: 'implementation',
        IntenseStructure: 'intenseStructure', ErrorHandling: 'errorHandling', StaticEnvironment: 'staticEnvironment',
        DecoyBlockCount: 'decoyBlockCount', PoisonDecoys: 'poisonDecoys',
        StateChaining: 'stateChaining', DispatchLanes: 'dispatchLanes',
        SparseUpvalues: 'sparseUpvalues', AntiEmulation: 'antiEmulation',
        RevocationKey: 'revocationKey', RevocationSinkKey: 'revocationSinkKey'
      });
      return [{ name: 'bytecode_vm', settings }];
    }
    case 'ConstantArray':
      return [{ name: 'constant_array', settings: lowerSettings(step.Settings, {
        Treshold: 'threshold', StringsOnly: 'stringsOnly', Shuffle: 'shuffle', Rotate: 'rotate',
        LocalWrapperTreshold: 'localWrapperThreshold', LocalWrapperCount: 'localWrapperCount',
        LocalWrapperArgCount: 'localWrapperArgCount', MaxWrapperOffset: 'maxWrapperOffset',
        Encoding: 'encoding'
      }) }];
    case 'AddVararg':
      return [{ name: 'add_vararg', settings: lowerSettings(step.Settings, {}) }];
    case 'WrapInFunction':
      return [{ name: 'wrap_in_function', settings: lowerSettings(step.Settings, {}) }];
    case 'AntiTamper':
      return [{ name: 'anti_tamper', settings: lowerSettings(step.Settings, {
        UseDebug: 'useDebug', RuntimeGuard: 'runtimeGuard'
      }) }];
    case 'AntiExecutor': {
      const { PrebootHookGuard, DumpGuard, HttpExfilGuard, ...guardSettings } = step.Settings ?? {};
      const settings = lowerSettings(guardSettings, {
        Strength: 'strength', Heartbeat: 'heartbeat', KickReason: 'kickReason',
        CompatibilityMode: 'compatibilityMode', InstrumentationGuard: 'instrumentationGuard',
        HttpSpyGuard: 'httpSpyGuard', CleanupKey: 'cleanupKey', RevocationKey: 'revocationKey',
        RevocationSinkKey: 'revocationSinkKey'
      });
      // The engine enables each detection with the HTTP guard unless told not
      // to, so only an opt-out is sent and default requests stay readable by
      // engines that predate these settings.
      for (const [value, key] of [
        [PrebootHookGuard, 'prebootHookGuard'], [DumpGuard, 'dumpGuard'], [HttpExfilGuard, 'httpExfilGuard']
      ] as const) {
        if (typeof value !== 'boolean') throw new Error(`Luaris Rust mapping is missing required ${key} setting`);
        if (settings.httpSpyGuard === true && !value) settings[key] = false;
      }
      return [{ name: 'anti_executor', settings }];
    }
    case 'ProxifyLocals':
      return [{ name: 'proxify_locals', settings: lowerSettings(step.Settings, { LiteralType: 'literalType' }) }];
    default:
      throw new Error(`Luaris Rust mapping does not recognize step ${step.Name}`);
  }
}

/** Convert the authoritative TypeScript plan into the explicit Rust pass list. */
export function luarisPlanToRustConfig(plan: LuarisPlan, seed: bigint): LuarisRustPipelineConfig {
  if (plan.config.PrettyPrint) {
    throw new Error('Luaris Rust production plans require PrettyPrint=false');
  }
  if (plan.config.VarNamePrefix !== '') {
    throw new Error('Luaris Rust rename does not support VarNamePrefix');
  }
  const mapped: LuarisRustStep[] = [];
  const peepholeIndices = plan.config.Steps
    .map((step, index) => step.Name === 'PeepholeOptimize' ? index : -1)
    .filter(index => index >= 0);
  if (peepholeIndices.length !== 2) {
    throw new Error(`Luaris Rust requires exactly two PeepholeOptimize phases (received ${peepholeIndices.length})`);
  }
  if (
    plan.config.Steps[0]?.Name !== 'OmitRegions'
    || peepholeIndices[0] !== 1
    || peepholeIndices[1] !== plan.config.Steps.length - 1
  ) {
    throw new Error('Luaris Rust requires OmitRegions first, peephole pre second, and peephole post last');
  }
  const leadingCount = 2;
  const seedIndices: number[] = [];

  for (let index = 0; index < plan.config.Steps.length; index += 1) {
    const peepholePhase = index === peepholeIndices[0]
      ? 'pre'
      : index === peepholeIndices[1]
        ? 'post'
        : undefined;
    const sourceIndex = plan.config.StepSeedIndices?.[index] ?? index;
    const converted = mapCoreStep(plan.config.Steps[index]!, peepholePhase);
    seedIndices.push(...converted.map((_, offset) => sourceIndex + (plan.config.RenameVariables && sourceIndex >= leadingCount ? 1 : 0) + offset));
    mapped.push(...converted);
    // Rust's source-level passes depend on scope-unique names, while omit macro
    // recognition must see pristine names. Make that phase boundary explicit.
    if (plan.config.RenameVariables && index + 1 === leadingCount) {
      mapped.push({
        name: 'rename',
        settings: { nameGenerator: plan.config.NameGenerator }
      });
      seedIndices.push(leadingCount);
    }
  }
  mapped.push({ name: 'minify', settings: {} });
  seedIndices.push(mapped.length - 1);

  return {
    target: plan.config.LuaVersion,
    seed: BigInt.asUintN(64, seed).toString(10),
    steps: mapped,
    ...(plan.config.StepSeedIndices ? { stepSeedIndices: seedIndices } : {})
  };
}

export function buildLuarisRustRequest(
  source: string,
  plan: LuarisPlan,
  seed: bigint,
  build: LuarisRustBuildConfig
): LuarisRustRequest {
  return {
    protocolVersion: LUARIS_RUST_PROTOCOL_VERSION,
    source,
    config: luarisPlanToRustConfig(plan, seed),
    build
  };
}

/** Minimal explicit shell config for core-only diagnostics and health probes. */
export function luarisRustCoreBuildConfig(): LuarisRustBuildConfig {
  return {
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
  };
}

/** Explicit source-only native optimization config for review mode. */
export function luarisRustOptimizeBuildConfig(input: {
  sourceOptimization?: LuarisRustSourceOptimization;
  autoJitMacros?: boolean;
  autoInlineSmallHelpers?: boolean;
} = {}): LuarisRustBuildConfig {
  return {
    ...luarisRustCoreBuildConfig(),
    outputMode: 'optimize',
    sourceOptimization: input.sourceOptimization ?? 'off',
    autoJitMacros: input.autoJitMacros ?? false,
    autoInlineSmallHelpers: input.autoInlineSmallHelpers ?? false
  };
}
