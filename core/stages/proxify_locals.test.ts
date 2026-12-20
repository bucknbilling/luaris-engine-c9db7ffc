import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

function proxifyOnlyOptions() {
  const opts = defaultLuarisOptions();
  for (const key of [
    'vm',
    'splitStrings',
    'encryptStrings',
    'constantArray',
    'controlFlow',
    'mba',
    'numbersToExpressions',
    'antiTamper',
    'antiExecutor',
    'addVararg',
    'wrapInFunction'
  ] as const) {
    opts[key].enabled = false;
  }
  opts.proxifyLocals.enabled = true;
  opts.proxifyLocals.literalType = 'number';
  return opts;
}

async function runLua(code: string): Promise<string[]> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...args: unknown[]) => log.push(args.map(String).join('\t')));
  try {
    await lua.doString(code);
    return log;
  } finally {
    lua.global.close();
  }
}

describe('ProxifyLocals', () => {
  it('preserves tail returns in multi-local declarations', async () => {
    const source = `
local ok, value = pcall(function()
  return 41
end)
if not ok then error(value) end
print(value + 1)
`;

    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: proxifyOnlyOptions(),
      keyId: 'proxify-test',
      buildId: 'multi-return',
      seed: 19n,
      enableChecksum: false
    });

    await expect(runLua(result.output)).resolves.toContain('42');
  }, 30000);

  it('keeps captured callback locals proxified', async () => {
    const source = `
local captured = 41
local function reader()
  return captured
end
_G.reader = reader
local _, upvalue = debug.getupvalue(reader, 1)
print(type(upvalue), reader())
`;

    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: proxifyOnlyOptions(),
      keyId: 'proxify-test',
      buildId: 'captured-upvalue',
      seed: 31n,
      enableChecksum: false
    });

    await expect(runLua(result.output)).resolves.toContain('table\t41');
  }, 30000);

  it('keeps callback proxy upvalues stable after garbage collection', async () => {
    const source = `
local captured = 41
local function reader()
  return captured
end
collectgarbage()
collectgarbage()
print(reader())
`;

    const result = await obfuscate({
      source,
      target: 'LuaU',
      options: proxifyOnlyOptions(),
      keyId: 'proxify-test',
      buildId: 'gc-proxy-upvalue',
      seed: 31n,
      enableChecksum: false
    });

    await expect(runLua(result.output)).resolves.toContain('41');
  }, 30000);
});
