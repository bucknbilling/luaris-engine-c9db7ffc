import { performance } from 'node:perf_hooks';
import {
  buildLuarisPlan,
  budgetDecision,
  defaultLuarisOptions,
  mergeLuarisOptions,
  sourceUsesLifecycleMacros,
  type LuarisOptionsInput,
  type LuarisPlan,
  type LuarisTarget
} from './options.js';
import {
  RUST_STEP_NAMES,
  luarisPlanToRustConfig,
  luarisRustOptimizeBuildConfig,
  type LuarisRustBuildConfig,
  type LuarisEntryWrapper,
  type LuarisRustDialect
} from './rust_config.js';
import {
  LUARIS_NATIVE_STAGES,
  checkLuarisBuildInput,
  runLuarisRustBuild,
  type LuarisNativeStage,
  type LuarisRustBuildResult,
  type LuarisRustStageMetrics
} from './stages/rust_runtime.js';
import { deriveLifecycleKeys } from './lifecycle.js';
import type { SourceOptimizationOptions } from './source_optimization.js';
import type { BloatDensity, BloatProfile } from './wrapper_options.js';
import { MIXED_ROUTING_VERSION, VM_FAMILIES } from './vm_families.js';

export type PipelineStage = LuarisNativeStage;
export const supportsEngineOptions = true;
export const supportsQuartzRouting = true;

// Retained pipelines advertise this independently of account rollout status.
export const reportsNativeStageEvents = true;
export const supportsMixedRouting = true;
export const supportsModernLuaSource = true;
/** The native macro stage lowers LUARIS_LICENSE into a protected startup check. */
export const supportsLicenseLock = true;
/** The native macro stage removes LUARIS_ASSUME and shims LUARIS_OPAQUE (and LPH_ aliases). */
export const supportsCompileHints = true;
export const supportedVmFamilies = VM_FAMILIES;
export const mixedRoutingVersion = MIXED_ROUTING_VERSION;

export type PipelineProgress =
  | { kind: 'stage'; stage: PipelineStage; status: 'start' }
  | { kind: 'stage'; stage: PipelineStage; status: 'done'; ms: number }
  | { kind: 'hint'; message: string };

export interface ObfuscateInput {
  source: string;
  target: LuarisTarget;
  options?: LuarisOptionsInput;
  keyId: string;
  buildId: string;
  seed: bigint;
  enableChecksum?: boolean;
  decoyFacade?: boolean;
  bloat?: boolean;
  bloatDensity?: BloatDensity;
  bloatProfile?: BloatProfile;
  loaderLayers?: number;
  optimization?: SourceOptimizationOptions;
  /** Non-standard source dialect (GLua/Cfx) normalized before parsing. */
  dialect?: LuarisRustDialect;
  staticModule?: boolean;
  lua51Source?: boolean;
  luaLexicalEnv?: boolean;
  /** Defaults to callable-locked; changes stack/debug behavior and requires setmetatable. */
  entryWrapper?: LuarisEntryWrapper;
  signal?: AbortSignal;
  /** Per-build engine timeout override (ms). Background callers raise it above
   * the 500s interactive default for large bundles; bounded by the engine. */
  timeoutMs?: number;
  onProgress?: (event: PipelineProgress) => void;
}

export interface ObfuscateResult {
  output: string;
  totalMs: number;
  stageMs: { macros: number; core: number; antitamper: number };
  warnings: string[];
  compilerLog?: string[];
  plan: {
    label: string;
    usedFallback: boolean;
  };
}

export interface SourceOptimizationReviewInput {
  source: string;
  target: LuarisTarget;
  dialect?: LuarisRustDialect;
  lua51Source?: boolean;
  luaLexicalEnv?: boolean;
  options?: SourceOptimizationOptions;
  signal?: AbortSignal;
}

export interface SourceOptimizationReviewResult {
  source: string;
  notes: string[];
  ms: number;
}

function isHttpSpyGuardEnabled(options: LuarisPlan['options']): boolean {
  return options.antiTamper.enabled
    && options.antiTamper.httpSpyGuard
    && process.env.LUARIS_ANTI_HTTP_SPY !== '0';
}

function requiresRobloxEnvironmentGuard(options: LuarisPlan['options']): boolean {
  return options.antiExecutor.enabled || isHttpSpyGuardEnabled(options);
}

function cleanupKeyForPlan(plan: LuarisPlan): string | null {
  const value = plan.config.Steps
    .find(step => step.Name === 'AntiExecutor')
    ?.Settings?.CleanupKey;
  return typeof value === 'string' && value.length > 0 ? value : null;
}

export function nativeBuildConfig(
  input: ObfuscateInput,
  plan: LuarisPlan
): LuarisRustBuildConfig {
  const optimization = input.optimization ?? {};
  return {
    outputMode: 'full',
    entryWrapper: input.entryWrapper ?? 'callable-locked',
    sourceOptimization: optimization.sourceOptimization ?? 'off',
    autoJitMacros: optimization.autoJitMacros ?? false,
    autoInlineSmallHelpers: optimization.autoInlineSmallHelpers ?? false,
    keyId: input.keyId,
    buildId: input.buildId,
    enableChecksum: input.enableChecksum ?? false,
    hardcodeGlobals: plan.options.hardcodeGlobals,
    staticEnvironment: plan.options.staticEnvironment,
    optimizationLevel: plan.options.optimizationLevel,
    gcFixes: plan.options.gcFixes,
    vmCompression: plan.options.vmCompression,
    disableLineInformation: plan.options.disableLineInformation,
    useDebugLibrary: plan.options.useDebugLibrary,
    fragmentLongStrings: plan.options.fragmentLongStrings,
    swizzleLookups: plan.options.swizzleLookups,
    silentLaunch: plan.options.silentLaunch,
    branding: plan.options.branding,
    externalCompatibility: plan.options.externalCompatibility,
    guardEnvironment: requiresRobloxEnvironmentGuard(plan.options),
    antiExecutorStrength: plan.options.antiExecutor.strength,
    cleanupKey: cleanupKeyForPlan(plan),
    needsBit32: plan.options.mba.enabled && input.target === 'LuaU',
    bloat: input.bloat ?? false,
    bloatDensity: input.bloatDensity ?? 'high',
    bloatProfile: input.bloatProfile ?? 'mixed',
    decoyFacade: input.decoyFacade ?? false,
    counterAnalysis: plan.options.vm.enabled && process.env.LUARIS_COUNTER_ANALYSIS !== '0',
    loaderLayers: input.loaderLayers ?? 0,
    allowLuauUnderscores:
      input.target === 'LuaU' && process.env.LUARIS_LUA_UNDERSCORE_SEP === '1',
    // Anti-format rides the runtime-guard tier (same anti-dump intent) and is
    // free at runtime, so it defaults on wherever the guard is active.
    antiFormat:
      plan.options.antiTamper.enabled &&
      plan.options.antiTamper.runtimeGuard &&
      process.env.LUARIS_ANTI_FORMAT !== '0',
    dialect: input.dialect ?? 'standard',
    staticModule: input.staticModule,
    lua51Source: input.lua51Source,
    luaLexicalEnv: input.luaLexicalEnv
  };
}

function addStageMetrics(total: LuarisRustStageMetrics, next: LuarisRustStageMetrics): void {
  total.pre += next.pre;
  total.core += next.core;
  total.post += next.post;
}

/** Run source optimization through the same locked Rust binary as production. */
export async function reviewSourceOptimization(
  input: SourceOptimizationReviewInput
): Promise<SourceOptimizationReviewResult> {
  const started = performance.now();
  const result = await runLuarisRustBuild({
    source: input.source,
    config: {
      target: input.target,
      seed: '1',
      steps: []
    },
    build: {
      ...luarisRustOptimizeBuildConfig(input.options),
      dialect: input.dialect,
      lua51Source: input.lua51Source,
      luaLexicalEnv: input.luaLexicalEnv,
    },
    signal: input.signal
  });
  return {
    source: result.output,
    notes: result.warnings,
    ms: performance.now() - started
  };
}

export async function obfuscate(input: ObfuscateInput): Promise<ObfuscateResult> {
  checkLuarisBuildInput(input.source, input.signal);
  const emit = input.onProgress ?? (() => {});
  const started = performance.now();
  const aggregate: LuarisRustStageMetrics = { pre: 0, core: 0, post: 0 };

  // Planning stays in TypeScript because it emits only protocol data. Every
  // Lua/Luau byte, including macro/compat/attestation and outer loaders, is
  // generated and syntax-validated by the Rust/full_moon worker.
  const effective = mergeLuarisOptions(defaultLuarisOptions(), input.options);
  const httpSpyGuardEnabled = isHttpSpyGuardEnabled(effective);
  const lifecycleKeys = deriveLifecycleKeys(input.seed);
  const sourceHasLifecycle = sourceUsesLifecycleMacros(input.source);

  const activePlan = buildLuarisPlan({
    source: input.source,
    target: input.target,
    seed: input.seed,
    options: input.options
  });
  const warnings = [...activePlan.warnings];

  // Turn future planner/macro drift into a failed build instead of silently
  // weakening teardown publication.
  const expectedCleanupKey = httpSpyGuardEnabled && sourceHasLifecycle
    ? lifecycleKeys.cleanupKey
    : null;
  if (cleanupKeyForPlan(activePlan) !== expectedCleanupKey) {
    throw new Error('Luaris lifecycle cleanup planning disagreed with the native build boundary');
  }

  const config = luarisPlanToRustConfig(activePlan, input.seed);
  let receivedProgress = 0;
  const runAttempt = async (plan: LuarisPlan): Promise<LuarisRustBuildResult> => {
    const result = await runLuarisRustBuild({
      source: input.source,
      config,
      build: nativeBuildConfig(input, plan),
      signal: input.signal,
      timeoutMs: input.timeoutMs,
      onProgress: input.onProgress ? event => {
        receivedProgress++;
        emit({ kind: 'stage', ...event });
      } : undefined
    });
    addStageMetrics(aggregate, result.metrics.stageMs);
    return result;
  };

  const nativeResult = await runAttempt(activePlan);
  const initialBudget = budgetDecision(activePlan.options, {
    inputBytes: nativeResult.metrics.preBytes,
    outputBytes: nativeResult.metrics.coreBytes
  });

  if (initialBudget.exceeded) {
    warnings.push(
      `Output size advisory: ${initialBudget.reason}. The compiler kept the selected plan.`
    );
  }

  warnings.push(...nativeResult.warnings);
  const totalMs = performance.now() - started;
  const accounted = aggregate.pre + aggregate.core + aggregate.post;
  // Process launch, JSON transport, and planning are real build time. Attribute
  // their bounded overhead to core so stage totals match user-visible wall time.
  if (totalMs > accounted) aggregate.core += totalMs - accounted;

  const compilerLog: string[] = [];
  const { completedCorePasses, startupVmFamilies } = nativeResult.metrics;
  if (completedCorePasses && startupVmFamilies) {
    compilerLog.push(`Core passes completed (in order): ${completedCorePasses.join(', ') || 'none'}.`);
    for (const reason of nativeResult.metrics.skippedCorePasses ?? []) compilerLog.push(`Compiler skipped a core pass: ${reason}.`);
    const requested = new Set(config.steps.map(step => step.name));
    const omitted = RUST_STEP_NAMES.filter(name => !requested.has(name));
    if (omitted.length) compilerLog.push(`Core steps skipped by this build plan: ${omitted.join(', ')}.`);
    if (config.steps.some(step => step.name === 'peephole_optimize' && step.settings.optimizationLevel === 1)) {
      compilerLog.push('Peephole optimization skipped at the selected optimization level.');
    }
    const absent = VM_FAMILIES.filter(name => !startupVmFamilies.includes(name));
    compilerLog.push(`Startup VM families emitted: ${startupVmFamilies.length}/${VM_FAMILIES.length}. ` +
      (absent.length ? `Absent: ${absent.join(', ')}. ` : '') +
      'Each virtualized function runs on its assigned VM.');
    compilerLog.push(`Outer loader layers emitted: ${nativeResult.metrics.loaderLayers}. Payload packs: ${nativeResult.metrics.payloadPackCount}.`);
    if (input.staticModule && !activePlan.options.vmCompression && !input.loaderLayers) {
      compilerLog.push('Skipped automatic payload packing so Roblox clients can load the module without loadstring.');
    }
    const { bloatBytes, decoyFacadeBytes, appliedCompatFlags } = nativeResult.metrics;
    if (input.bloat && bloatBytes === 0) compilerLog.push('Requested padding skipped. The compiler emitted zero padding bytes.');
    if (input.decoyFacade && decoyFacadeBytes === 0) compilerLog.push('Requested facade skipped. The compiler emitted zero facade bytes.');
    compilerLog.push(`Output additions: ${bloatBytes} padding bytes, ${decoyFacadeBytes} facade bytes. Compatibility rewrites: ${appliedCompatFlags.join(', ') || 'none'}.`);
    compilerLog.push('Pass completion records a compiler visit. A pass may leave individual expressions unchanged.');
  } else {
    compilerLog.push('This compiler did not report individual core passes or startup VM coverage.');
  }
  if (input.onProgress && receivedProgress < LUARIS_NATIVE_STAGES.length * 2) {
    compilerLog.push('The compiler returned incomplete stage timing events.');
  }

  return {
    output: nativeResult.output,
    compilerLog,
    totalMs,
    stageMs: {
      macros: aggregate.pre,
      core: aggregate.core,
      antitamper: aggregate.post
    },
    warnings,
    plan: {
      label: activePlan.label,
      usedFallback: false
    }
  };
}
