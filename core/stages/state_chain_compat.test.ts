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

function vmOnlyOptions() {
  const options = mergeLuarisOptions(defaultLuarisOptions(), {
    antiTamper: { enabled: false },
    antiExecutor: { enabled: false }
  });
  options.renameVariables = false;
  options.splitStrings.enabled = false;
  options.encryptStrings.enabled = false;
  options.controlFlow.enabled = false;
  options.constantArray.enabled = false;
  options.numbersToExpressions.enabled = false;
  options.mba.enabled = false;
  options.proxifyLocals.enabled = false;
  options.addVararg.enabled = false;
  options.wrapInFunction.enabled = false;
  options.vm.enabled = true;
  return options;
}

const SOURCE = [
  'local function fact(n)',
  '  if n <= 1 then return 1 end',
  '  return n * fact(n - 1)',
  'end',
  'local saved',
  'do',
  '  local mode = "origin"',
  '  local map = { Ring = "ring" }',
  '  local speed = 10',
  '  local angle = 0',
  '  local function fire(fn) fn("Ring", 20) end',
  '  fire(function(label, value)',
  '    mode = map[label] or "origin"',
  '    speed = value',
  '  end)',
  '  saved = function(dt)',
  '    angle = angle + dt * speed * 0.5',
  '    return mode .. ":" .. tostring(math.floor(angle * 1000 + 0.5))',
  '  end',
  'end',
  'return tostring(fact(5)) .. ":" .. saved(0.2)'
].join('\n');

describe('rolling VM state compatibility', () => {
  const cases: Array<[string, (options: ReturnType<typeof vmOnlyOptions>) => void]> = [
    ['vm only', () => {}],
    ['constant array after VM', options => { options.constantArray.enabled = true; }],
    ['number rewriting after VM', options => {
      options.numbersToExpressions.enabled = true;
      options.numbersToExpressions.passes = 3;
    }],
    ['add-vararg after VM', options => { options.addVararg.enabled = true; }],
    ['wrapper after VM', options => { options.wrapInFunction.enabled = true; }],
    ['proxified source before VM', options => {
      options.proxifyLocals.enabled = true;
      options.proxifyLocals.literalType = 'any';
    }],
    ['combined post-VM transforms', options => {
      options.constantArray.enabled = true;
      options.numbersToExpressions.enabled = true;
      options.numbersToExpressions.passes = 3;
      options.addVararg.enabled = true;
      options.wrapInFunction.enabled = true;
      options.proxifyLocals.enabled = true;
      options.proxifyLocals.literalType = 'any';
    }]
  ];

  for (const [name, configure] of cases) {
    it(name, async () => {
      const options = vmOnlyOptions();
      configure(options);
      const plan = buildLuarisPlan({ source: SOURCE, target: 'LuaU', seed: 31337n, options });
      const output = await runLuarisRustStage({
        source: SOURCE,
        config: luarisPlanToRustConfig(plan, 31337n)
      });
      await expect(executeLua(output)).resolves.toBe('120:ring:2000');
    });
  }
});
