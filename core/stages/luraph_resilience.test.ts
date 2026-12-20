import { describe, expect, it } from 'vitest';
import { LuaFactory } from 'wasmoon';
import {
  buildLuarisPlan,
  defaultLuarisOptions,
  mergeLuarisOptions
} from '../options.js';
import { luarisPlanToRustConfig } from '../rust_config.js';
import { runLuarisRustStage } from './rust_runtime.js';

async function executeLua(code: string): Promise<unknown> {
  const lua = await new LuaFactory().createEngine();
  try {
    return await lua.doString(code);
  } finally {
    lua.global.close();
  }
}

function focusedOptions() {
  const options = mergeLuarisOptions(defaultLuarisOptions(), {
    antiTamper: { enabled: false },
    antiExecutor: { enabled: false }
  });
  options.renameVariables = false;
  options.splitStrings.enabled = false;
  options.encryptStrings.enabled = false;
  options.constantArray.enabled = false;
  options.numbersToExpressions.enabled = false;
  options.mba.enabled = false;
  options.proxifyLocals.enabled = false;
  options.addVararg.enabled = false;
  options.wrapInFunction.enabled = false;
  return options;
}

async function protectCore(source: string, seed: bigint, configure: (options: ReturnType<typeof focusedOptions>) => void) {
  const options = focusedOptions();
  configure(options);
  const plan = buildLuarisPlan({ source, target: 'LuaU', seed, options });
  const output = await runLuarisRustStage({
    source,
    config: luarisPlanToRustConfig(plan, seed)
  });
  return { output, plan };
}

describe('Luraph-evidence resilience', () => {
  it('runs branch, loop, and closure-heavy code through rolling multi-lane VM states', async () => {
    const source = [
      'local function makeCounter(base)',
      '  local total = base',
      '  return function(limit)',
      '    for i = 1, limit do',
      '      if i % 2 == 0 then total = total + i else total = total - 1 end',
      '    end',
      '    return total',
      '  end',
      'end',
      'local counter = makeCounter(10)',
      'return tostring(counter(6)) .. ":" .. tostring(counter(2))'
    ].join('\n');

    for (const seed of [5n, 19n, 31337n]) {
      const { output, plan } = await protectCore(source, seed, options => {
        options.vm.enabled = true;
        options.controlFlow.enabled = false;
      });
      const vm = plan.config.Steps.find(step => step.Name === 'Vmify');
      expect(vm?.Settings).toMatchObject({
        StateChaining: true,
        DispatchLanes: 3,
        SparseUpvalues: true
      });
      expect(output).toMatch(/16777213|0[xX]0*fffffd/i);
      expect(output).not.toContain('LUARIS_VM_');
      await expect(executeLua(output)).resolves.toBe('19:20');
    }
  }, 30000);

  it('encodes flattened states with a rolling key and lane selector before VM compilation', async () => {
    const source = [
      'local value = 1',
      'value = value + 1',
      'value = value + 2',
      'value = value + 3',
      'value = value * 2',
      'return value'
    ].join('\n');
    const { output } = await protectCore(source, 71n, options => {
      options.vm.enabled = false;
      options.controlFlow.enabled = true;
      options.controlFlow.threshold = 1;
    });

    expect(output).toMatch(/1048573|0[xX]0*ffffd/i);
    expect(output).toMatch(/while\s+true\s+do/);
    await expect(executeLua(output)).resolves.toBe(14);
  }, 30000);
});
