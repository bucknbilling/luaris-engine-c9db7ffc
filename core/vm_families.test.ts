import { describe, expect, it } from 'vitest';
import { isVmFamily, isVmImplementation, validateVmFamilies, VM_FAMILIES, VM_IMPLEMENTATIONS } from './vm_families.js';
import { buildLuarisPlan, defaultLuarisOptions, luarisOptionsFromPublicPreset, mergeLuarisOptions, PUBLIC_PROTECTION_PRESETS } from './options.js';
import { luarisPlanToRustConfig } from './rust_config.js';

describe('VM family contract',()=>{
  it.each(VM_FAMILIES)('recognizes only the exact %s identifier',family=>{
    expect(isVmFamily(family)).toBe(true);
    expect(isVmImplementation(family)).toBe(true);
    expect(isVmFamily(family.toUpperCase())).toBe(false);
  });
  it('keeps mixed separate from actual machine families',()=>{
    expect(isVmFamily('mixed')).toBe(false);
    expect(isVmImplementation('mixed')).toBe(true);
    expect(VM_IMPLEMENTATIONS).toEqual(['mixed',...VM_FAMILIES]);
  });
  it.each([undefined,null,[],['opal','opal'],['unknown'],['mixed'],['opal',undefined],new Array(1)])('rejects malformed advertised families %j',value=>{
    expect(()=>validateVmFamilies(value)).toThrow('metadata');
  });
  it('copies and freezes valid metadata without inventing unsupported families',()=>{
    const input=['mica','opal'];
    const actual=validateVmFamilies(input);
    input.push('unknown');
    expect(actual).toEqual(['mica','opal']);
    expect(Object.isFrozen(actual)).toBe(true);
  });
  it('rejects unknown internal selections instead of allowing a native fallback',()=>{
    expect(()=>mergeLuarisOptions(defaultLuarisOptions(),{vm:{implementation:'unknown' as never}})).toThrow('Unknown VM implementation');
    expect(mergeLuarisOptions(defaultLuarisOptions(),{vm:{implementation:undefined}}).vm.implementation).toBe('mixed');
  });
  it.each(PUBLIC_PROTECTION_PRESETS)('%s defaults to mixed and retains explicit internal family selection',preset=>{
    const options=luarisOptionsFromPublicPreset(preset);
    const baseline=buildLuarisPlan({source:'return 7',target:'LuaU',seed:73n,options});
    expect(baseline.options.vm.implementation).toBe('mixed');
    for (const implementation of VM_IMPLEMENTATIONS) {
      const plan=buildLuarisPlan({source:'return 7',target:'LuaU',seed:73n,options:mergeLuarisOptions(options,{vm:{implementation}})});
      expect(plan.options.vm.implementation).toBe(implementation);
      expect(luarisPlanToRustConfig(plan,73n).steps.find(step=>step.name==='bytecode_vm')?.settings.implementation).toBe(implementation);
    }
  });
});
