export const SOURCE_OPTIMIZATION_MODES = ['off', 'standard'] as const;
export type SourceOptimizationMode = typeof SOURCE_OPTIMIZATION_MODES[number];

/** Protocol-only settings. Rust/full_moon owns every source rewrite. */
export interface SourceOptimizationOptions {
  sourceOptimization?: SourceOptimizationMode;
  autoJitMacros?: boolean;
  autoInlineSmallHelpers?: boolean;
}
