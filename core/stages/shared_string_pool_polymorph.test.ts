import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions } from '../options.js';

// The string pool seals literals per function. Its transport alphabet can be
// public, so check that the finished build hides the source literal and runs.
const pooledText = 'hello world this is a pooled string constant';

function encryptOnlyOptions() {
  const opts = defaultLuarisOptions();
  for (const k of [
    'vm', 'splitStrings', 'constantArray', 'controlFlow', 'mba',
    'numbersToExpressions', 'antiTamper', 'antiExecutor', 'antiEmulation',
    'proxifyLocals', 'addVararg', 'wrapInFunction'
  ] as const) {
    opts[k].enabled = false;
  }
  opts.encryptStrings.enabled = true;
  opts.silentLaunch = true;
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

async function build(seed: bigint) {
  const r = await obfuscate({
    source: `print("${pooledText}")`,
    target: 'LuaU',
    options: encryptOnlyOptions(),
    keyId: 'ssp-test',
    buildId: `b${seed}`,
    seed,
    enableChecksum: false
  });
  return r.output;
}

describe('SharedStringPool polymorphism', () => {
  it('seals the literal across distinct builds and round-trips its bytes', async () => {
    const a = await build(101n);
    const b = await build(202n);
    expect(a).not.toEqual(b);
    for (const output of [a, b]) {
      expect(output).not.toContain(pooledText);
      expect(await runLua(output)).toEqual([pooledText]);
    }
  });
});
