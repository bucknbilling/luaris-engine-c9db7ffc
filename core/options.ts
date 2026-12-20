import { deriveLifecycleKeys } from './lifecycle.js';
import { COMPACT_OUTPUT_FANOUT } from './option_tables.js';
import { Rng } from './seed.js';
import { isVmImplementation, type VmImplementation } from './vm_families.js';

export const LEGACY_PRESETS = ['Minify', 'Weak', 'Medium', 'Strong', 'Vmify', 'Maximum'] as const;
export const PUBLIC_PROTECTION_PRESETS = ['luaris'] as const;
/** Accepted only when reading older requests or saved workspace settings. */
export const LEGACY_PUBLIC_PROTECTION_PRESETS = ['basic', 'plus', 'max', 'scale'] as const;
export const PUBLIC_PROTECTION_PRESET_INPUTS = [...PUBLIC_PROTECTION_PRESETS, ...LEGACY_PUBLIC_PROTECTION_PRESETS] as const;
export const LUARIS_TARGETS = ['LuaU', 'Lua51'] as const;
export const NAME_GENERATORS = ['MangledShuffled', 'Mangled', 'Confuse', 'Number', 'Il'] as const;
export const STRING_CONCAT_TYPES = ['strcat', 'table', 'custom'] as const;
export const STRING_CUSTOM_FUNCTION_TYPES = ['global', 'local', 'inline'] as const;
export const CONSTANT_ENCODINGS = ['none', 'base64'] as const;
export const PROXIFY_LITERAL_TYPES = ['dictionary', 'number', 'string', 'any'] as const;
export const SIZE_CONTROL_MODES = ['off', 'safe', 'strict'] as const;

export type LegacyPreset = typeof LEGACY_PRESETS[number];
export type PublicProtectionPreset = typeof PUBLIC_PROTECTION_PRESETS[number];
export type PublicProtectionPresetInput = typeof PUBLIC_PROTECTION_PRESET_INPUTS[number];

/** Missing selections use the common engine; unknown values remain invalid. */
export function normalizePublicProtectionPreset(value: unknown): PublicProtectionPreset | null {
  if (value === undefined) return 'luaris';
  return typeof value === 'string' && PUBLIC_PROTECTION_PRESET_INPUTS.some(preset => preset === value)
    ? 'luaris' : null;
}
export type LuarisTarget = typeof LUARIS_TARGETS[number];
export type NameGenerator = typeof NAME_GENERATORS[number];
export type StringConcatType = typeof STRING_CONCAT_TYPES[number];
export type StringCustomFunctionType = typeof STRING_CUSTOM_FUNCTION_TYPES[number];
export type ConstantEncoding = typeof CONSTANT_ENCODINGS[number];
export type ProxifyLiteralType = typeof PROXIFY_LITERAL_TYPES[number];
export type SizeControlMode = typeof SIZE_CONTROL_MODES[number];

export interface LuarisOptions {
  renameVariables: boolean;
  nameGenerator: NameGenerator;
  sizeControl: {
    mode: SizeControlMode;
    maxOutputBytes: number;
    maxExpansionRatio: number;
  };
  splitStrings: {
    enabled: boolean;
    threshold: number;
    minLength: number;
    maxLength: number;
    concatenationType: StringConcatType;
    customFunctionType: StringCustomFunctionType;
    customLocalFunctionsCount: number;
  };
  encryptStrings: {
    enabled: boolean;
    useSharedPool: boolean;
  };
  antiTamper: {
    enabled: boolean;
    useDebugLibrary: boolean;
    /**
     * Roblox-only HTTP transport integrity monitor. Captures supported
     * request slots before customer code starts, then fails closed if those
     * slots are replaced or a standard executor reports them as hooked.
     */
    httpSpyGuard: boolean;
    /**
     * Roblox-only, rides httpSpyGuard's teardown. Fails closed when the
     * executor compiler is a Lua wrapper before start; other pre-start hooks
     * are telemetry only. Kill-switch: LUARIS_ANTI_PREBOOT_HOOK=0.
     */
    prebootHookGuard: boolean;
    /**
     * Roblox-only, rides httpSpyGuard's teardown. Refuses file and clipboard
     * writes that carry this session's canary. Kill-switch: LUARIS_ANTI_DUMP=0.
     */
    dumpGuard: boolean;
    /**
     * Roblox-only, rides httpSpyGuard's teardown. Refuses HTTP requests that
     * carry this session's canary, only where hooking the transport cannot
     * disturb other guards' baselines. Kill-switch: LUARIS_ANTI_HTTP_EXFIL=0.
     */
    httpExfilGuard: boolean;
    /**
     * Capability-gated anti-emulator / anti-dump runtime battery emitted at
     * load, before the VM decrypts any customer opcode. Every probe skips a
     * missing api and strikes only on definitively-wrong behaviour, so a
     * genuine Roblox executor (or a portable non-Roblox Luau runtime) scores
     * zero — only stub/emulated dumper runtimes trip it. Kill-switch:
     * LUARIS_RUNTIME_GUARD=0.
     */
    runtimeGuard: boolean;
  };
  antiExecutor: {
    enabled: boolean;
    /**
     * 'low' | 'medium' | 'high'. Controls heartbeat cadence and how many
     * integrity checks fire per re-check round. 'high' is the default for
     * paid customers; downgrade to 'medium' or 'low' if heartbeat overhead
     * becomes visible.
     */
    strength: 'low' | 'medium' | 'high';
    /**
     * If true, install a sparse post-load re-check so an exploiter that
     * patches our internals AFTER initial load is still caught. Disabled by
     * default because some Roblox executors hitch on debug probes.
     */
    heartbeat: boolean;
    /**
     * The string passed to Players.LocalPlayer:Kick when tampering is
     * detected. Empty string => generate a per-build nonce so customer
     * scripts can't be grep'd by signature.
     */
    kickReason: string;
  };
  antiEmulation: {
    enabled: boolean;
  };
  vm: {
    enabled: boolean;
    implementation: VmImplementation;
    decoyBlockCount: number;
    poisonDecoys: boolean;
    // Table-threaded basic-block dispatch. Removes the reusable per-function
    // dispatch loop entirely (the strongest anchor automated devirtualizers
    // key on) at a measured ~4.3x runtime and ~5.8x size cost, so it is an
    // explicit opt-in and never implied by another setting.
    threadedDispatch: boolean;
  };
  controlFlow: {
    enabled: boolean;
    threshold: number;
    minRunLength: number;
    maxRunLength: number;
    opaquePredicates: boolean;
  };
  constantArray: {
    enabled: boolean;
    threshold: number;
    stringsOnly: boolean;
    shuffle: boolean;
    rotate: boolean;
    localWrapperThreshold: number;
    localWrapperCount: number;
    localWrapperArgCount: number;
    maxWrapperOffset: number;
    encoding: ConstantEncoding;
  };
  numbersToExpressions: {
    enabled: boolean;
    passes: number;
    threshold: number;
    internalThreshold: number;
  };
  mba: {
    enabled: boolean;
    threshold: number;
  };
  proxifyLocals: {
    enabled: boolean;
    literalType: ProxifyLiteralType;
  };
  addVararg: {
    enabled: boolean;
  };
  wrapInFunction: {
    enabled: boolean;
  };
  /**
   * Trades surface obfuscation in strings/constants for a smaller protected
   * output: forces strict size control, plain `..` concat (no per-char
   * helpers), and raw constant pool (no base64). Useful for executors with
   * payload-size limits, or when the user just wants a leaner output.
   */
  compactOutput: boolean;
  /**
   * Compatibility path for external executors that expose Roblox/Luau
   * built-ins through Lua wrappers. Keeps the protection pipeline enabled,
   * but replaces C-closure/origin assumptions in loader guards and skips the
   * optional iscclosure/debug.getconstants AntiExecutor probes.
   */
  externalCompatibility: boolean;
  /**
   * Emits direct global references, exposing their names. Reads remain dynamic
   * unless Static Environment explicitly permits caching immutable globals.
   */
  hardcodeGlobals: boolean;
  /** Promise that globals and the function environment will not change. */
  staticEnvironment: boolean;
  /** Conservative, standard, or repeated safe source optimization. */
  optimizationLevel: 1 | 2 | 3;
  intenseVmStructure: boolean;
  /** Preserve supported literal finalizer callbacks outside interpreter frames. */
  gcFixes: boolean;
  /** Strong native compression with an explicit runtime compiler requirement. */
  vmCompression: boolean;
  disableLineInformation: boolean;
  /** Require and exercise the host's complete standard debug library. */
  useDebugLibrary: boolean;
  /**
   * Splits long string literals in the user source into fragments that
   * get rejoined at runtime BEFORE the obfuscation engine sees them, so
   * the engine then encrypts/pools the fragments instead of one large
   * blob. Defeats memory-grep attacks that look for known long strings
   * (URLs, webhook hashes, key patterns) in the runtime constant table.
   */
  fragmentLongStrings: boolean;
  /**
   * Rewrites dotted field access (`foo.bar` → `foo['bar']`) in the user source
   * BEFORE the engine runs, so member names become string literals that the
   * string-encryption / constant-array stages then encrypt. Member names stop
   * appearing in cleartext. Behavior-preserving (function-definition names,
   * method colons, numbers, concat/vararg, and strings/comments are left
   * untouched). Off by default.
   */
  swizzleLookups: boolean;
  /**
   * Suppresses the `pcall(print, "protected with https://luaris.xyz")` line in the
   * build prologue. With this off (the default) every protected script
   * announces its origin in the executor console on startup, which makes
   * the script trivial to fingerprint and filter. Customers shipping to
   * users who shouldn't see the Luaris protection trace in their console
   * should turn this on. The per-build forensic watermark variable is
   * still emitted (silently) so we can still trace leaked builds.
   */
  silentLaunch: boolean;
  /**
   * Master switch for the Luaris protection startup print. Default
   * true (preserves the free-tier brand announce). Set false to emit NO brand
   * trace at all — no local, no print, no encoded brand bytes — independent of
   * silentLaunch. The forensic watermark is always emitted regardless.
   */
  branding: boolean;
}

export interface LuarisCoreStep {
  Name: string;
  Settings?: Record<string, string | number | boolean>;
}

export interface LuarisCoreConfig {
  LuaVersion: LuarisTarget;
  PrettyPrint: boolean;
  RenameVariables: boolean;
  VarNamePrefix: string;
  NameGenerator: NameGenerator;
  Seed: number;
  Steps: LuarisCoreStep[];
  StepSeedIndices?: number[];
}

export interface LuarisPlan {
  label: string;
  warnings: string[];
  options: LuarisOptions;
  config: LuarisCoreConfig;
}

export interface LuarisBudgetCheck {
  outputBytes: number;
  inputBytes: number;
}

export interface LuarisBudgetDecision {
  exceeded: boolean;
  reason: string | null;
}

export type LuarisOptionsInput = Partial<{
  [K in keyof LuarisOptions]:
    LuarisOptions[K] extends Record<string, unknown> ? Partial<LuarisOptions[K]> : LuarisOptions[K]
}>;

function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

function positiveInt(value: number, fallback: number, min = 1, max = Number.MAX_SAFE_INTEGER): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.trunc(clamp(value, min, max));
}

function positiveRatio(value: number, fallback: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return fallback;
  return clamp(value, min, max);
}


function luaSeed(seed: bigint): number {
  const normalized = Number(seed % 2147483647n);
  return normalized <= 0 ? 1 : normalized;
}

const LIFECYCLE_MACRO_NAMES = new Set(['LUARIS_ON_UNLOAD', 'LUARIS_TRACK']);

function isIdentifierStart(character: string | undefined): boolean {
  return character !== undefined && /[A-Za-z_]/.test(character);
}

function isIdentifierContinue(character: string | undefined): boolean {
  return character !== undefined && /[A-Za-z0-9_]/.test(character);
}

function longBracketAt(source: string, index: number): { close: string; openLength: number } | null {
  if (source[index] !== '[') return null;
  let cursor = index + 1;
  while (source[cursor] === '=') cursor += 1;
  if (source[cursor] !== '[') return null;
  return {
    close: `]${source.slice(index + 1, cursor)}]`,
    openLength: cursor - index + 1
  };
}

function skipQuotedString(source: string, index: number, quote: string): number {
  let cursor = index + 1;
  while (cursor < source.length) {
    const character = source[cursor];
    if (character === '\\') {
      cursor = Math.min(source.length, cursor + 2);
      continue;
    }
    cursor += 1;
    if (character === quote) break;
  }
  return cursor;
}

function skipLongBracket(source: string, index: number): number | null {
  const bracket = longBracketAt(source, index);
  if (!bracket) return null;
  const closeAt = source.indexOf(bracket.close, index + bracket.openLength);
  return closeAt < 0 ? source.length : closeAt + bracket.close.length;
}

/**
 * Move across whitespace and comments while preserving the next executable
 * token. Lifecycle calls may legally place either between the macro name and
 * its argument list, so a plain regular expression is not sufficient here.
 */
function skipLuaTrivia(source: string, index: number): number {
  let cursor = index;
  while (cursor < source.length) {
    if (/\s/.test(source[cursor]!)) {
      cursor += 1;
      continue;
    }
    if (source[cursor] !== '-' || source[cursor + 1] !== '-') break;

    const longCommentEnd = skipLongBracket(source, cursor + 2);
    if (longCommentEnd !== null) {
      cursor = longCommentEnd;
      continue;
    }
    const newlineAt = source.indexOf('\n', cursor + 2);
    cursor = newlineAt < 0 ? source.length : newlineAt + 1;
  }
  return cursor;
}

function startsLuaCallArgument(source: string, index: number): boolean {
  const character = source[index];
  if (character === '(' || character === '{' || character === '"' || character === "'" || character === '`') {
    return true;
  }
  return character === '[' && longBracketAt(source, index) !== null;
}

/**
 * Detect a direct lifecycle macro call in original Luau source.
 *
 * Rust expands the macros later, so planning cannot search for the generated
 * cleanup key. This scanner intentionally ignores comments and every Lua/Luau
 * string form, and rejects declarations/member accesses that merely reuse a
 * lifecycle name. It accepts Lua's parenthesized, table, and string call forms.
 */
export function sourceUsesLifecycleMacros(source: string): boolean {
  let index = 0;
  let previousToken: string | null = null;

  while (index < source.length) {
    const triviaEnd = skipLuaTrivia(source, index);
    if (triviaEnd !== index) {
      index = triviaEnd;
      continue;
    }

    const character = source[index]!;
    if (character === '"' || character === "'" || character === '`') {
      index = skipQuotedString(source, index, character);
      previousToken = '<string>';
      continue;
    }

    const longStringEnd = character === '[' ? skipLongBracket(source, index) : null;
    if (longStringEnd !== null) {
      index = longStringEnd;
      previousToken = '<string>';
      continue;
    }

    if (isIdentifierStart(character)) {
      let cursor = index + 1;
      while (isIdentifierContinue(source[cursor])) cursor += 1;
      const identifier = source.slice(index, cursor);
      if (
        LIFECYCLE_MACRO_NAMES.has(identifier)
        && previousToken !== '.'
        && previousToken !== ':'
        && previousToken !== 'function'
        && startsLuaCallArgument(source, skipLuaTrivia(source, cursor))
      ) {
        return true;
      }
      previousToken = identifier;
      index = cursor;
      continue;
    }

    if (character === ':' && source[index + 1] === ':') {
      previousToken = '::';
      index += 2;
    } else {
      previousToken = character;
      index += 1;
    }
  }

  return false;
}

// Shared fan-out tables live in option_tables.ts (node-free so the web
// workspace UI can import them too). Re-export so existing consumers of
// options.ts don't need a second import.
export {
  COMPACT_OUTPUT_FANOUT,
  VM_DECOY_COUNT,
  SPLIT_INTENSITY,
  FLOW_INTENSITY,
  MBA_INTENSITY
} from './option_tables.js';

export function defaultLuarisOptions(): LuarisOptions {
  return {
    renameVariables: true,
    nameGenerator: 'MangledShuffled',
    sizeControl: {
      mode: 'strict',
      maxOutputBytes: 64 * 1024 * 1024,
      maxExpansionRatio: 128
    },
    splitStrings: {
      enabled: true,
      threshold: 0.45,
      minLength: 5,
      maxLength: 9,
      concatenationType: 'strcat',
      customFunctionType: 'global',
      customLocalFunctionsCount: 1
    },
    encryptStrings: {
      enabled: true,
      useSharedPool: true
    },
    antiTamper: {
      enabled: true,
      useDebugLibrary: false,
      httpSpyGuard: true,
      prebootHookGuard: true,
      dumpGuard: true,
      httpExfilGuard: true,
      runtimeGuard: true
    },
    antiExecutor: {
      enabled: true,
      strength: 'high',
      heartbeat: false,
      kickReason: ''
    },
    antiEmulation: {
      enabled: false
    },
    vm: {
      enabled: true,
      implementation: 'mixed',
      decoyBlockCount: 0,
      poisonDecoys: false,
      threadedDispatch: false
    },
    controlFlow: {
      enabled: false,
      threshold: 0.5,
      minRunLength: 3,
      maxRunLength: 8,
      opaquePredicates: true
    },
    constantArray: {
      enabled: true,
      threshold: 0.5,
      stringsOnly: true,
      shuffle: true,
      rotate: true,
      localWrapperThreshold: 0,
      localWrapperCount: 0,
      localWrapperArgCount: 8,
      maxWrapperOffset: 4096,
      encoding: 'none'
    },
    numbersToExpressions: {
      enabled: true,
      passes: 1,
      threshold: 0.18,
      internalThreshold: 0.3
    },
    mba: {
      enabled: false,
      threshold: 0.3
    },
    proxifyLocals: {
      enabled: false,
      literalType: 'string'
    },
    addVararg: {
      enabled: false
    },
    wrapInFunction: {
      enabled: true
    },
    compactOutput: false,
    externalCompatibility: false,
    hardcodeGlobals: false,
    staticEnvironment: false,
    optimizationLevel: 2,
    intenseVmStructure: true,
    gcFixes: false,
    vmCompression: false,
    disableLineInformation: false,
    useDebugLibrary: false,
    fragmentLongStrings: false,
    swizzleLookups: false,
    silentLaunch: false,
    branding: true
  };
}

export function starterLuarisOptions(kind: 'compact' | 'balanced' | 'extreme'): LuarisOptions {
  const base = defaultLuarisOptions();
  if (kind === 'compact') {
    return mergeLuarisOptions(base, {
      sizeControl: { mode: 'strict', maxOutputBytes: 16 * 1024 * 1024, maxExpansionRatio: 64 },
      splitStrings: {
        threshold: 0.25,
        minLength: 7,
        maxLength: 12,
        concatenationType: 'strcat',
        customFunctionType: 'global'
      },
      antiTamper: { enabled: true },
      vm: { enabled: false, decoyBlockCount: 0, poisonDecoys: false },
      constantArray: {
        threshold: 0.25,
        encoding: 'none'
      },
      numbersToExpressions: {
        passes: 1,
        threshold: 0.08,
        internalThreshold: 0.45
      }
    });
  }
  if (kind === 'extreme') {
    return mergeLuarisOptions(base, {
      sizeControl: { mode: 'safe', maxOutputBytes: 64 * 1024 * 1024, maxExpansionRatio: 128 },
      splitStrings: {
        threshold: 0.8,
        minLength: 2,
        maxLength: 4,
        concatenationType: 'custom',
        customFunctionType: 'local',
        customLocalFunctionsCount: 2
      },
      vm: {
        decoyBlockCount: 8,
        poisonDecoys: true,
        // Maximum ships table-threaded block dispatch: the reusable per-function
        // dispatch loop is gone, which is the strongest anchor automated
        // devirtualizers rely on. It is intrinsic to Maximum, not a toggle.
        threadedDispatch: true
      },
      antiEmulation: {
        enabled: true
      },
      controlFlow: {
        enabled: true,
        threshold: 0.65,
        minRunLength: 3,
        maxRunLength: 8,
        opaquePredicates: true
      },
      constantArray: {
        threshold: 0.8,
        localWrapperThreshold: 0.35,
        localWrapperCount: 1,
        localWrapperArgCount: 8,
        maxWrapperOffset: 4096
      },
      numbersToExpressions: {
        passes: 2,
        threshold: 0.45,
        internalThreshold: 0.18
      },
      mba: {
        enabled: true,
        threshold: 0.45
      },
      proxifyLocals: {
        enabled: true,
        literalType: 'any'
      },
      addVararg: {
        enabled: true
      }
    });
  }
  return base;
}

/** Controls customers cannot change on any public route: the startup print and the
 * function wrapper stay on. Internal builds (tree modules, probes) keep their own values. */
export function customerFixedControls(options: LuarisOptions): LuarisOptions {
  return { ...options, silentLaunch: false, branding: true, wrapInFunction: { ...options.wrapInFunction, enabled: true } };
}

export function mergeLuarisOptions(base: LuarisOptions, input: LuarisOptionsInput = {}): LuarisOptions {
  const merged: LuarisOptions = {
    renameVariables: input.renameVariables ?? base.renameVariables,
    nameGenerator: input.nameGenerator ?? base.nameGenerator,
    sizeControl: {
      mode: input.sizeControl?.mode ?? base.sizeControl.mode,
      maxOutputBytes: input.sizeControl?.maxOutputBytes ?? base.sizeControl.maxOutputBytes,
      maxExpansionRatio: input.sizeControl?.maxExpansionRatio ?? base.sizeControl.maxExpansionRatio
    },
    splitStrings: {
      ...base.splitStrings,
      ...input.splitStrings
    },
    encryptStrings: {
      ...base.encryptStrings,
      ...input.encryptStrings
    },
    antiTamper: {
      ...base.antiTamper,
      ...input.antiTamper
    },
    antiExecutor: {
      ...base.antiExecutor,
      ...input.antiExecutor
    },
    antiEmulation: {
      ...base.antiEmulation,
      ...input.antiEmulation
    },
    vm: {
      ...base.vm,
      ...input.vm,
      implementation: input.vm?.implementation === undefined ? base.vm.implementation : input.vm.implementation
    },
    controlFlow: {
      ...base.controlFlow,
      ...input.controlFlow
    },
    constantArray: {
      ...base.constantArray,
      ...input.constantArray
    },
    numbersToExpressions: {
      ...base.numbersToExpressions,
      ...input.numbersToExpressions
    },
    mba: {
      ...base.mba,
      ...input.mba
    },
    proxifyLocals: {
      ...base.proxifyLocals,
      ...input.proxifyLocals
    },
    addVararg: {
      ...base.addVararg,
      ...input.addVararg
    },
    wrapInFunction: {
      ...base.wrapInFunction,
      ...input.wrapInFunction
    },
    compactOutput: input.compactOutput ?? base.compactOutput,
    externalCompatibility: input.externalCompatibility ?? base.externalCompatibility,
    hardcodeGlobals: input.hardcodeGlobals ?? base.hardcodeGlobals,
    // Retired controls: always-on structure and automatic packing for every
    // caller (dashboard, API, stored recipe or internal build).
    staticEnvironment: false,
    optimizationLevel: input.optimizationLevel ?? base.optimizationLevel,
    intenseVmStructure: true,
    gcFixes: input.gcFixes ?? base.gcFixes,
    vmCompression: false,
    disableLineInformation: input.disableLineInformation ?? base.disableLineInformation,
    useDebugLibrary: input.useDebugLibrary ?? base.useDebugLibrary,
    fragmentLongStrings: input.fragmentLongStrings ?? base.fragmentLongStrings,
    swizzleLookups: input.swizzleLookups ?? base.swizzleLookups,
    silentLaunch: input.silentLaunch ?? base.silentLaunch,
    branding: input.branding ?? base.branding
  };

  merged.sizeControl.maxOutputBytes = positiveInt(merged.sizeControl.maxOutputBytes, base.sizeControl.maxOutputBytes, 64 * 1024, 64 * 1024 * 1024);
  merged.sizeControl.maxExpansionRatio = positiveRatio(merged.sizeControl.maxExpansionRatio, base.sizeControl.maxExpansionRatio, 2, 128);

  merged.splitStrings.threshold = positiveRatio(merged.splitStrings.threshold, base.splitStrings.threshold, 0, 1);
  merged.splitStrings.minLength = positiveInt(merged.splitStrings.minLength, base.splitStrings.minLength, 1, 64);
  merged.splitStrings.maxLength = positiveInt(merged.splitStrings.maxLength, base.splitStrings.maxLength, merged.splitStrings.minLength, 128);
  merged.splitStrings.customLocalFunctionsCount = positiveInt(merged.splitStrings.customLocalFunctionsCount, base.splitStrings.customLocalFunctionsCount, 1, 8);
  if (!isVmImplementation(merged.vm.implementation)) throw new Error('Unknown VM implementation');
  merged.vm.decoyBlockCount = positiveInt(merged.vm.decoyBlockCount, base.vm.decoyBlockCount, 0, 64);
  merged.controlFlow.threshold = positiveRatio(merged.controlFlow.threshold, base.controlFlow.threshold, 0, 1);
  merged.controlFlow.minRunLength = positiveInt(merged.controlFlow.minRunLength, base.controlFlow.minRunLength, 2, 12);
  merged.controlFlow.maxRunLength = positiveInt(merged.controlFlow.maxRunLength, base.controlFlow.maxRunLength, merged.controlFlow.minRunLength, 24);

  merged.constantArray.threshold = positiveRatio(merged.constantArray.threshold, base.constantArray.threshold, 0, 1);
  merged.constantArray.localWrapperThreshold = positiveRatio(merged.constantArray.localWrapperThreshold, base.constantArray.localWrapperThreshold, 0, 1);
  merged.constantArray.localWrapperCount = positiveInt(merged.constantArray.localWrapperCount, base.constantArray.localWrapperCount, 0, 8);
  merged.constantArray.localWrapperArgCount = positiveInt(merged.constantArray.localWrapperArgCount, base.constantArray.localWrapperArgCount, 1, 64);
  merged.constantArray.maxWrapperOffset = positiveInt(merged.constantArray.maxWrapperOffset, base.constantArray.maxWrapperOffset, 0, 65535);

  merged.numbersToExpressions.passes = positiveInt(merged.numbersToExpressions.passes, base.numbersToExpressions.passes, 0, 3);
  merged.numbersToExpressions.threshold = positiveRatio(merged.numbersToExpressions.threshold, base.numbersToExpressions.threshold, 0, 1);
  merged.numbersToExpressions.internalThreshold = positiveRatio(merged.numbersToExpressions.internalThreshold, base.numbersToExpressions.internalThreshold, 0, 0.8);
  merged.mba.threshold = positiveRatio(merged.mba.threshold, base.mba.threshold, 0, 1);

  return merged;
}

/**
 * Maps the top-level VM-tuning toggles onto the pipeline knobs they
 * fan out into. Runs after merge so the user's explicit settings still
 * win for fields not claimed by a toggle.
 */
function applyTopLevelToggles(options: LuarisOptions): LuarisOptions {
  let result = options;
  if (result.compactOutput) {
    // Pull from the shared COMPACT_OUTPUT_FANOUT table, but soften the
    // size-control/split caps so a user who explicitly set tighter values
    // (e.g. lower maxExpansionRatio) doesn't get them loosened.
    result = mergeLuarisOptions(result, {
      sizeControl: {
        mode: COMPACT_OUTPUT_FANOUT.sizeControl.mode,
        maxExpansionRatio: Math.min(
          result.sizeControl.maxExpansionRatio,
          COMPACT_OUTPUT_FANOUT.sizeControl.maxExpansionRatio
        )
      },
      splitStrings: {
        concatenationType: COMPACT_OUTPUT_FANOUT.splitStrings.concatenationType,
        minLength: Math.max(
          result.splitStrings.minLength,
          COMPACT_OUTPUT_FANOUT.splitStrings.minLength
        ),
        maxLength: Math.max(
          result.splitStrings.maxLength,
          COMPACT_OUTPUT_FANOUT.splitStrings.maxLength
        )
      },
      constantArray: { encoding: COMPACT_OUTPUT_FANOUT.constantArray.encoding }
    });
  }
  return result;
}

export function luarisOptionsFromLegacyPreset(
  preset: LegacyPreset,
  settings: Record<string, boolean> = {}
): LuarisOptions {
  let options: LuarisOptions;
  switch (preset) {
    case 'Minify':
      options = mergeLuarisOptions(defaultLuarisOptions(), {
        splitStrings: { enabled: false },
        encryptStrings: { enabled: false },
        antiTamper: { enabled: false },
        antiExecutor: { enabled: false },
        vm: { enabled: false },
        constantArray: { enabled: false },
        numbersToExpressions: { enabled: false, passes: 0 },
        proxifyLocals: { enabled: false },
        addVararg: { enabled: false },
        wrapInFunction: { enabled: false }
      });
      break;
    case 'Weak':
      options = mergeLuarisOptions(defaultLuarisOptions(), {
        splitStrings: { enabled: false },
        encryptStrings: { enabled: false },
        antiTamper: { enabled: false },
        antiExecutor: { enabled: false },
        numbersToExpressions: { enabled: false, passes: 0 },
        constantArray: {
          enabled: true,
          threshold: 1,
          stringsOnly: true,
          shuffle: false,
          rotate: false
        }
      });
      break;
    case 'Medium':
      options = mergeLuarisOptions(defaultLuarisOptions(), {
        splitStrings: { enabled: false },
        constantArray: {
          enabled: true,
          threshold: 1,
          stringsOnly: true,
          shuffle: true,
          rotate: true
        },
        numbersToExpressions: {
          enabled: true,
          passes: 1,
          threshold: 1,
          internalThreshold: 0.2
        }
      });
      break;
    case 'Vmify':
      options = mergeLuarisOptions(defaultLuarisOptions(), {
        splitStrings: { enabled: false },
        encryptStrings: { enabled: false },
        antiTamper: { enabled: false },
        antiExecutor: { enabled: false },
        constantArray: { enabled: false },
        numbersToExpressions: { enabled: false, passes: 0 },
        proxifyLocals: { enabled: false },
        addVararg: { enabled: false },
        wrapInFunction: { enabled: false }
      });
      break;
    case 'Maximum':
      options = starterLuarisOptions('extreme');
      break;
    case 'Strong':
    default:
      options = mergeLuarisOptions(defaultLuarisOptions(), {
        splitStrings: {
          enabled: true,
          threshold: 1,
          minLength: 2,
          maxLength: 5,
          concatenationType: 'custom',
          customFunctionType: 'global',
          customLocalFunctionsCount: 1
        },
        constantArray: {
          threshold: 1,
          stringsOnly: true,
          shuffle: true,
          rotate: true
        },
        numbersToExpressions: {
          enabled: true,
          passes: 1,
          threshold: 1,
          internalThreshold: 0.2
        }
      });
      break;
  }

  if (settings.COMPACT_OUTPUT || settings.VM_COMPRESSION) {
    // VM_COMPRESSION is the legacy name; both map to the same knob set.
    // Single source of truth: COMPACT_OUTPUT_FANOUT (above in this file).
    options = mergeLuarisOptions(options, COMPACT_OUTPUT_FANOUT);
  }
  if (settings.USE_DEBUG_LIBRARY) {
    options = mergeLuarisOptions(options, {
      antiTamper: {
        useDebugLibrary: true
      }
    });
  }

  return options;
}

export function summarizeLuarisOptions(options: LuarisOptions): string {
  const parts = ['luaris'];
  if (options.vm.enabled) parts.push('vm');
  if (options.controlFlow.enabled) parts.push('cff');
  if (options.splitStrings.enabled) parts.push(`split${options.splitStrings.minLength}-${options.splitStrings.maxLength}`);
  if (options.encryptStrings.enabled) parts.push('enc');
  if (options.constantArray.enabled) parts.push('const');
  if (options.numbersToExpressions.enabled && options.numbersToExpressions.passes > 0) parts.push(`n2e${options.numbersToExpressions.passes}`);
  if (options.mba.enabled) parts.push('mba');
  if (options.proxifyLocals.enabled) parts.push('proxy');
  if (options.antiTamper.enabled) parts.push('tamper');
  if (options.antiExecutor.enabled) parts.push(`axe${options.antiExecutor.strength.charAt(0)}`);
  if (options.externalCompatibility) parts.push('external');
  return parts.join('+');
}

function adaptiveSimplify(options: LuarisOptions, sourceBytes: number): { options: LuarisOptions; warnings: string[] } {
  const warnings: string[] = [];
  const next = mergeLuarisOptions(options, {});

  if (options.sizeControl.mode === 'off') return { options: next, warnings };

  const strict = options.sizeControl.mode === 'strict';
  const largeThreshold = strict ? 32 * 1024 : 64 * 1024;
  const hugeThreshold = strict ? 128 * 1024 : 256 * 1024;

  if (sourceBytes < largeThreshold) return { options: next, warnings };

  next.sizeControl.maxOutputBytes = Math.max(
    next.sizeControl.maxOutputBytes,
    sourceBytes >= hugeThreshold ? 64 * 1024 * 1024 : 16 * 1024 * 1024
  );
  next.sizeControl.maxExpansionRatio = Math.max(
    next.sizeControl.maxExpansionRatio,
    sourceBytes >= hugeThreshold ? 128 : 64
  );
  warnings.push(
    sourceBytes >= hugeThreshold
      ? 'Large script detected; Luaris kept all requested protection layers enabled and raised the size budget for this build.'
      : 'Large script detected; Luaris kept all requested protection layers enabled.'
  );
  return { options: next, warnings };

}

export function buildLuarisPlan(input: {
  target: LuarisTarget;
  seed: bigint;
  source: string;
  options?: LuarisOptionsInput;
}): LuarisPlan {
  const sourceBytes = Buffer.byteLength(input.source, 'utf8');
  let base = mergeLuarisOptions(defaultLuarisOptions(), input.options);
  base = applyTopLevelToggles(base);
  const adapted = adaptiveSimplify(base, sourceBytes);
  const finalOptions = adapted.options;
  const warnings = [...adapted.warnings];
  if (finalOptions.hardcodeGlobals) {
    warnings.push('Hardcode Globals is on — global names remain visible. Reads stay dynamic unless Static Environment also permits caching.');
  }
  if (finalOptions.staticEnvironment) {
    warnings.push('Static Environment is deprecated and will be removed in a future update. Use LUARIS_ATTRIBUTES(UNSAFE_ENVIRONMENT) on the functions or chunk whose globals never change.');
  }
  if (finalOptions.fragmentLongStrings) {
    warnings.push('Fragment Long Strings is on — large string literals are split before obfuscation. This raises the obfuscated output size slightly in exchange for harder memory-grep recovery.');
  }
  if (finalOptions.externalCompatibility) {
    warnings.push('Xeno / low-UNC support is on: generated runtime checks stay capability-based, and AntiExecutor skips only closure-origin/debug-constant probes that wrapped or partial APIs can misreport.');
  }

  // OmitRegions runs first: it lifts eligible omit-wrapped functions out as
  // native code BEFORE any obfuscation step sees them. Always present so omit
  // macros are honored on every build.
  const steps: LuarisCoreStep[] = [
    { Name: 'OmitRegions', Settings: {} },
    { Name: 'PeepholeOptimize', Settings: { OptimizationLevel: finalOptions.optimizationLevel } }
  ];
  const deferVmUntilAfterSourceTransforms = finalOptions.vm.enabled && sourceBytes >= 64 * 1024;
  const httpSpyGuardEnabled = finalOptions.antiTamper.enabled
    && finalOptions.antiTamper.httpSpyGuard
    && process.env.LUARIS_ANTI_HTTP_SPY !== '0';
  // The tamper detections reuse the HTTP guard's revocation and teardown.
  const prebootHookGuardEnabled = httpSpyGuardEnabled
    && finalOptions.antiTamper.prebootHookGuard
    && process.env.LUARIS_ANTI_PREBOOT_HOOK !== '0';
  const dumpGuardEnabled = httpSpyGuardEnabled
    && finalOptions.antiTamper.dumpGuard
    && process.env.LUARIS_ANTI_DUMP !== '0';
  const httpExfilGuardEnabled = httpSpyGuardEnabled
    && finalOptions.antiTamper.httpExfilGuard
    && process.env.LUARIS_ANTI_HTTP_EXFIL !== '0';
  const lifecycleKeys = deriveLifecycleKeys(input.seed);
  // Only publish teardown bridges when a matching consumer exists. This keeps
  // no-VM/no-lifecycle builds from leaving otherwise-unused sink closures in a
  // client environment for the lifetime of a clean script.
  const vmRevocationEnabled = httpSpyGuardEnabled && finalOptions.vm.enabled;
  const lifecycleCleanupEnabled = httpSpyGuardEnabled && sourceUsesLifecycleMacros(input.source);

  function pushVmStep() {
    steps.push({
      Name: 'Vmify',
      Settings: {
        Implementation: finalOptions.vm.implementation,
        IntenseStructure: finalOptions.intenseVmStructure,
        ErrorHandling: !finalOptions.disableLineInformation,
        StaticEnvironment: finalOptions.staticEnvironment,
        DecoyBlockCount: finalOptions.vm.decoyBlockCount,
        PoisonDecoys: finalOptions.vm.poisonDecoys,
        StateChaining: true,
        DispatchLanes: finalOptions.vm.threadedDispatch ? 4 : 3,
        SparseUpvalues: true,
        AntiEmulation: finalOptions.antiEmulation.enabled && process.env.LUARIS_ANTI_EMULATION !== '0',
        RevocationKey: vmRevocationEnabled ? lifecycleKeys.revocationKey : '',
        RevocationSinkKey: vmRevocationEnabled ? lifecycleKeys.revocationSinkKey : ''
      }
    });
  }

  if (finalOptions.splitStrings.enabled) {
    steps.push({
      Name: 'SplitStrings',
      Settings: {
        Treshold: finalOptions.splitStrings.threshold,
        MinLength: finalOptions.splitStrings.minLength,
        MaxLength: finalOptions.splitStrings.maxLength,
        ConcatenationType: finalOptions.splitStrings.concatenationType,
        CustomFunctionType: finalOptions.splitStrings.customFunctionType,
        CustomLocalFunctionsCount: finalOptions.splitStrings.customLocalFunctionsCount
      }
    });
  }

  if (finalOptions.encryptStrings.enabled) {
    // MethodProxy runs first so `a:b(...)` method names become poolable string
    // constants BEFORE the pool encrypts them. Without it every method name a
    // script calls is emitted in plaintext (a full dump of its API surface).
    // Gated on the same flag as string encryption (the two are complementary)
    // with an env kill-switch matching the other risk-managed protections.
    if (process.env.LUARIS_METHOD_PROXY !== '0') {
      steps.push({ Name: 'MethodProxy', Settings: {} });
    }
    // GlobalProxy hides global names (game, getgenv, custom globals) by routing
    // them through a captured environment so the names become pooled strings.
    // Runs after MethodProxy (so method receivers keep the direct fast path) and
    // before the pool. Skipped when hardcodeGlobals is on (that text-layer step
    // owns global handling), with an env kill-switch like the other protections.
    if (!finalOptions.hardcodeGlobals && !finalOptions.staticEnvironment && process.env.LUARIS_GLOBAL_PROXY !== '0') {
      steps.push({ Name: 'GlobalProxy', Settings: {} });
    }
    // SharedStringPool uses independently sealed lexical literal records.
    // Reads validate and reseal values without retaining a plaintext pool.
    // useSharedPool remains a compatibility spelling; it does not select an
    // older decoder. Performance depends on the complete build and workload.
    steps.push({ Name: 'SharedStringPool', Settings: {} });
  }

  if (finalOptions.controlFlow.enabled) {
    steps.push({
      Name: 'ControlFlowFlatten',
      Settings: {
        Treshold: finalOptions.controlFlow.threshold,
        MinRunLength: finalOptions.controlFlow.minRunLength,
        MaxRunLength: finalOptions.controlFlow.maxRunLength,
        OpaquePredicates: finalOptions.controlFlow.opaquePredicates
      }
    });
  }

  if (finalOptions.mba.enabled) {
    steps.push({
      Name: 'MixedBooleanArithmetic',
      Settings: {
        Treshold: finalOptions.mba.threshold
      }
    });
  }

  const numberSettings = {
    Treshold: finalOptions.numbersToExpressions.threshold,
    InternalTreshold: finalOptions.numbersToExpressions.internalThreshold
  };

  if (finalOptions.numbersToExpressions.enabled && finalOptions.numbersToExpressions.passes > 0) {
    // Apply every requested numeric pass to source before VM emission. Expanding
    // the generated dispatch/record integers again multiplies startup and size
    // without strengthening the encoded instructions or their integrity checks.
    for (let i = 0; i < finalOptions.numbersToExpressions.passes; i += 1) {
      steps.push({ Name: 'NumbersToExpressions', Settings: numberSettings });
    }
  }

  if (finalOptions.vm.enabled && !deferVmUntilAfterSourceTransforms) {
    pushVmStep();
  }

  if (finalOptions.constantArray.enabled) {
    steps.push({
      Name: 'ConstantArray',
      Settings: {
        Treshold: finalOptions.constantArray.threshold,
        StringsOnly: finalOptions.constantArray.stringsOnly,
        Shuffle: finalOptions.constantArray.shuffle,
        Rotate: finalOptions.constantArray.rotate,
        LocalWrapperTreshold: finalOptions.constantArray.localWrapperThreshold,
        LocalWrapperCount: finalOptions.constantArray.localWrapperCount,
        LocalWrapperArgCount: finalOptions.constantArray.localWrapperArgCount,
        MaxWrapperOffset: finalOptions.constantArray.maxWrapperOffset,
        Encoding: finalOptions.constantArray.encoding
      }
    });
  }

  // "VM last" means last among transforms of the customer's source. Generated
  // wrappers and protection runtimes must remain outside the VM: compiling
  // AntiTamper/AntiExecutor into bytecode makes a harmless large comment cross
  // the raw-size threshold and need hundreds of MiB more memory, while adding
  // no protection to the customer's logic. This boundary also keeps synthetic
  // varargs out of bytecode argument-count analysis.
  if (finalOptions.vm.enabled && deferVmUntilAfterSourceTransforms) {
    pushVmStep();
  }

  if (finalOptions.addVararg.enabled) {
    steps.push({ Name: 'AddVararg', Settings: {} });
  }

  if (finalOptions.wrapInFunction.enabled) {
    steps.push({ Name: 'WrapInFunction', Settings: {} });
  }

  if (finalOptions.antiTamper.enabled) {
    steps.push({
      Name: 'AntiTamper',
      Settings: {
        UseDebug: finalOptions.antiTamper.useDebugLibrary,
        RuntimeGuard:
          finalOptions.antiTamper.runtimeGuard &&
          process.env.LUARIS_RUNTIME_GUARD !== '0'
      }
    });
  }

  if (finalOptions.antiExecutor.enabled || httpSpyGuardEnabled) {
    steps.push({
      Name: 'AntiExecutor',
      Settings: {
        Strength: finalOptions.antiExecutor.strength,
        Heartbeat: finalOptions.antiExecutor.enabled && finalOptions.antiExecutor.heartbeat,
        KickReason: finalOptions.antiExecutor.kickReason,
        CompatibilityMode: finalOptions.externalCompatibility,
        InstrumentationGuard: finalOptions.antiExecutor.enabled,
        HttpSpyGuard: httpSpyGuardEnabled,
        PrebootHookGuard: prebootHookGuardEnabled,
        DumpGuard: dumpGuardEnabled,
        HttpExfilGuard: httpExfilGuardEnabled,
        CleanupKey: lifecycleCleanupEnabled ? lifecycleKeys.cleanupKey : '',
        RevocationKey: vmRevocationEnabled ? lifecycleKeys.revocationKey : '',
        RevocationSinkKey: vmRevocationEnabled ? lifecycleKeys.revocationSinkKey : ''
      }
    });
  }

  // ProxifyLocals runs AFTER AntiTamper/AntiExecutor so its setMetatable +
  // mt-pool + emptyFunc declarations land at body.statements[1..3], ahead
  // of antiTamper/antiExecutor at [4..5]. That ordering matters because the
  // mt-pool variables are body-scope upvalues — referenced by every proxy
  // setmetatable call — and in earlier orderings the cells could be observed
  // before init on certain Roblox executors, producing
  // "attempt to perform arithmetic (<op>) on table and string/number" at
  // runtime. Both anti passes wrap their generated scopes in exact
  // LUARIS_SKIP_PROXIFY markers so their internal locals are not proxied
  // (which would break AntiTamper's sentinel metatable trap).
  // ProxifyLocals always follows the VM so it wraps the compact dispatcher,
  // not the source logic. Proxifying source locals means every access becomes
  // a metatable dispatch that the VM re-interprets per instruction (~20x
  // runtime tax), redundant with the VM's opaque registers.
  if (finalOptions.proxifyLocals.enabled) {
    steps.push({
      Name: 'ProxifyLocals',
      Settings: {
        LiteralType: finalOptions.proxifyLocals.literalType
      }
    });
  }

  steps.push({ Name: 'PeepholeOptimize', Settings: { OptimizationLevel: finalOptions.optimizationLevel } });

  // Moving one pass must not rerandomize every unrelated VM and guard afterward.
  const seedIndices = new Map(steps.map((step, index) => [step, index]));
  const originalStepCount = steps.length;
  const variation = new Rng(input.seed ^ 0x53544147454fn);
  const varargIndex = steps.findIndex(step => step.Name === 'AddVararg');
  const wrapIndex = steps.findIndex(step => step.Name === 'WrapInFunction');
  if (varargIndex >= 0 && wrapIndex >= 0 && variation.pickInt(2) === 1) {
    [steps[varargIndex], steps[wrapIndex]] = [steps[wrapIndex]!, steps[varargIndex]!];
  }
  const splitIndex = steps.findIndex(step => step.Name === 'SplitStrings');
  // Only sealed custom fragments can skip repeated work without resplitting plaintext chunks.
  if (splitIndex >= 0 && variation.pickInt(3) === 0 && finalOptions.splitStrings.concatenationType === 'custom') {
    const split = steps[splitIndex]!;
    steps.splice(splitIndex + 1, 0, { ...split, Settings: { ...split.Settings } });
  }

  return {
    label: summarizeLuarisOptions(finalOptions),
    warnings,
    options: finalOptions,
    config: {
      LuaVersion: input.target,
      PrettyPrint: false,
      RenameVariables: finalOptions.renameVariables,
      VarNamePrefix: '',
      NameGenerator: finalOptions.nameGenerator,
      Seed: luaSeed(input.seed),
      Steps: steps,
      StepSeedIndices: steps.map(step => seedIndices.get(step) ?? originalStepCount)
    }
  };
}

// Lower bound at which the expansion-ratio check makes sense. The Luaris VM
// interpreter is ~3-5KB regardless of input, so a 10-byte input ballooning
// to 5KB is a 500x ratio that says nothing useful. We only enforce the
// ratio when there's enough source for the ratio to be meaningful, AND we
// always allow up to BUDGET_MIN_OUTPUT_BYTES of absolute output before the
// ratio gate fires. The absolute byte cap (`maxOutputBytes`) still applies.
const BUDGET_MIN_INPUT_BYTES = 2048;
const BUDGET_MIN_OUTPUT_BYTES = 64 * 1024;

export function budgetDecision(options: LuarisOptions, sizes: LuarisBudgetCheck): LuarisBudgetDecision {
  if (options.sizeControl.mode === 'off') return { exceeded: false, reason: null };
  if (sizes.outputBytes > options.sizeControl.maxOutputBytes) {
    return {
      exceeded: true,
      reason: `output exceeded ${(options.sizeControl.maxOutputBytes / 1024).toFixed(0)}KB budget`
    };
  }
  if (sizes.inputBytes < BUDGET_MIN_INPUT_BYTES || sizes.outputBytes < BUDGET_MIN_OUTPUT_BYTES) {
    return { exceeded: false, reason: null };
  }
  const ratio = sizes.outputBytes / Math.max(1, sizes.inputBytes);
  if (ratio > options.sizeControl.maxExpansionRatio) {
    return {
      exceeded: true,
      reason: `output expanded ${ratio.toFixed(1)}x, above ${options.sizeControl.maxExpansionRatio.toFixed(1)}x budget`
    };
  }
  return { exceeded: false, reason: null };
}

/**
 * Stable public API profiles. Programmatic callers choose one profile instead
 * of sending internal engine knobs whose meaning changes between releases.
 */
/**
 * Per-bundle "performance" profile for Tree builds. Strong static obfuscation —
 * string splitting + encryption, constant-array pooling, numbers-to-expressions
 * — but the bytecode VM and local-proxy metatables are OFF. Those two layers are
 * the dominant per-frame runtime tax (measured ~40x vs ~1x native on a hot
 * loop), and they protect against devirtualization/local recovery, not against
 * reading plain combat math. Intended only for hot, non-secret bundles (per-
 * frame combat/visual logic); sensitive bundles keep the full VM preset. This
 * never RAISES protection, so it is always allowed regardless of tier.
 */
export function performancePresetOptions(): LuarisOptions {
  return mergeLuarisOptions(luarisOptionsFromLegacyPreset('Strong'), {
    vm: { enabled: false, decoyBlockCount: 0, poisonDecoys: false, threadedDispatch: false },
    proxifyLocals: { enabled: false },
    controlFlow: { enabled: true, threshold: 0.4, minRunLength: 3, maxRunLength: 8, opaquePredicates: false }
  });
}

/**
 * Per-bundle "data" profile for Tree builds. For bundles that are a large static
 * lookup table (parry timings, asset maps) rather than logic. Every per-constant
 * transform — string split/encrypt, constant-array pooling, numbers-to-
 * expressions, MBA — rewrites each of the thousands of literals into a much
 * larger form, so a 250 KB table balloons past 15 MB and dominates load time
 * while protecting values that are public game data. This drops those transforms
 * and the VM, keeping anti-tamper and anti-executor. Result is near source size.
 * Reserved for pure-data bundles; only lowers protection, so always allowed.
 */
export function dataPresetOptions(): LuarisOptions {
  return mergeLuarisOptions(luarisOptionsFromLegacyPreset('Strong'), {
    splitStrings: { enabled: false },
    encryptStrings: { enabled: false },
    constantArray: { enabled: false },
    numbersToExpressions: { enabled: false },
    mba: { enabled: false },
    controlFlow: { enabled: false },
    proxifyLocals: { enabled: false },
    vm: { enabled: false, decoyBlockCount: 0, poisonDecoys: false, threadedDispatch: false }
  });
}

export function luarisOptionsFromPublicPreset(preset?: PublicProtectionPresetInput): LuarisOptions {
  if (!normalizePublicProtectionPreset(preset)) throw new Error('Unknown public protection preset');
  // One compiler baseline, using the former Scale settings. Billing controls
  // quotas and optional features; older preset names are input aliases only.
  return mergeLuarisOptions(luarisOptionsFromLegacyPreset('Strong'), {
    vm: { enabled: true, implementation: 'mixed', decoyBlockCount: 14, poisonDecoys: true, threadedDispatch: true },
    antiEmulation: { enabled: true },
    antiTamper: { useDebugLibrary: true },
    splitStrings: { threshold: 0.85, minLength: 2, maxLength: 4, concatenationType: 'custom', customFunctionType: 'local', customLocalFunctionsCount: 2 },
    controlFlow: { enabled: true, threshold: 0.8, minRunLength: 3, maxRunLength: 8, opaquePredicates: true },
    constantArray: { threshold: 0.85, localWrapperThreshold: 0.35, localWrapperCount: 2, localWrapperArgCount: 6, maxWrapperOffset: 4096, encoding: 'base64' },
    numbersToExpressions: { enabled: true, passes: 3, threshold: 0.45, internalThreshold: 0.18 },
    mba: { enabled: true, threshold: 0.7 },
    proxifyLocals: { enabled: true, literalType: 'any' },
    addVararg: { enabled: true }
  });
}
