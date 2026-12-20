// Shared fan-out tables — single source of truth for the magic numbers
// that map user-facing dials to pipeline knobs.
//
// This file is deliberately node-free (no Buffer, no fs, no path) so it
// can be imported from the browser-side workspace UI as well as the
// server-side options.ts. If you add helpers here, keep them pure.

/**
 * "Compact output" fan-out — applied when the `compactOutput` toggle or
 * the legacy `VM_COMPRESSION`/`COMPACT_OUTPUT` setting is on. Shrinks
 * the protected payload by trading surface obfuscation in the
 * strings/constants tables for a leaner output (strict size budget,
 * direct `..` concat, no extra base64 representation). Constant records remain
 * sealed even when their optional outer encoding is `none`.
 */
export const COMPACT_OUTPUT_FANOUT = {
  sizeControl: { mode: 'strict' as const, maxExpansionRatio: 12 },
  splitStrings: { minLength: 5, maxLength: 10, concatenationType: 'strcat' as const },
  constantArray: { encoding: 'none' as const }
};

/** Decoy block count per workspace `vmDecoys` level. */
export const VM_DECOY_COUNT = { off: 0, low: 3, med: 6, high: 9, extreme: 14 } as const;

/** SplitStrings threshold per workspace `splitIntensity` level. */
export const SPLIT_INTENSITY = { low: 0.25, med: 0.5, high: 0.85 } as const;

/** ControlFlowFlatten threshold per workspace `flowIntensity` level. */
export const FLOW_INTENSITY = { low: 0.3, med: 0.55, high: 0.8 } as const;

/** MixedBooleanArithmetic threshold per workspace `mbaIntensity` level. */
export const MBA_INTENSITY = { low: 0.2, med: 0.45, high: 0.7 } as const;
