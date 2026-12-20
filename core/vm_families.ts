export const VM_FAMILIES = Object.freeze(['opal', 'onyx', 'quartz', 'mica', 'garnet', 'spinel', 'iolite', 'beryl'] as const);
export const VM_IMPLEMENTATIONS = Object.freeze(['mixed', ...VM_FAMILIES] as const);
export const MIXED_ROUTING_VERSION = 2 as const;

export type VmFamily = typeof VM_FAMILIES[number];
export type VmImplementation = typeof VM_IMPLEMENTATIONS[number];

export function isVmFamily(value: unknown): value is VmFamily {
  return typeof value === 'string' && VM_FAMILIES.some(family => family === value);
}

export function isVmImplementation(value: unknown): value is VmImplementation {
  return value === 'mixed' || isVmFamily(value);
}

/** Advertised capabilities are authoritative; malformed metadata cannot downgrade a build. */
export function validateVmFamilies(value: unknown): readonly VmFamily[] {
  const families=Array.isArray(value) ? [...value] : [];
  if (!families.length || !families.every(isVmFamily) || new Set(families).size !== families.length) {
    throw new Error('Invalid supported VM family metadata');
  }
  return Object.freeze(families);
}
