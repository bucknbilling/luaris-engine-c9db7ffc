const MASK_64 = (1n << 64n) - 1n;

function mix64(value: bigint): bigint {
  let mixed = value & MASK_64;
  mixed ^= mixed >> 30n;
  mixed = (mixed * 0xbf58476d1ce4e5b9n) & MASK_64;
  mixed ^= mixed >> 27n;
  mixed = (mixed * 0x94d049bb133111ebn) & MASK_64;
  mixed ^= mixed >> 31n;
  return mixed & MASK_64;
}

/** Hidden, per-build environment slots shared by the inner VM and outer guard. */
export function deriveLifecycleKeys(seed: bigint): {
  cleanupKey: string;
  revocationKey: string;
  revocationSinkKey: string;
} {
  const cleanup = mix64(seed ^ 0x6a09e667f3bcc909n).toString(36);
  const revocation = mix64(seed ^ 0xbb67ae8584caa73bn).toString(36);
  const revocationSink = mix64(seed ^ 0x3c6ef372fe94f82bn).toString(36);
  return {
    cleanupKey: `__cfl_${cleanup}`,
    revocationKey: `__cfr_${revocation}`,
    revocationSinkKey: `__cfs_${revocationSink}`
  };
}
