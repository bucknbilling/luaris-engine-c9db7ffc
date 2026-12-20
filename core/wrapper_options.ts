/** Public request values for Rust-owned outer-shell generation. */
export const BLOAT_DENSITIES = ['low', 'balanced', 'high'] as const;
export const BLOAT_PROFILES = ['mixed', 'ui', 'runtime', 'loader'] as const;

export type BloatDensity = typeof BLOAT_DENSITIES[number];
export type BloatProfile = typeof BLOAT_PROFILES[number];
