import { describe, expect, it } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { obfuscate } from './pipeline.js';
import { luarisOptionsFromPublicPreset } from './options.js';

async function run(source: string) {
  const options = luarisOptionsFromPublicPreset('basic');
  // CLI fixture host lacks Roblox APIs; production guard options stay intact.
  options.antiTamper.enabled = false;
  options.antiExecutor.enabled = false;
  options.antiEmulation.enabled = false;
  options.branding = false;
  options.silentLaunch = true;
  const result = await obfuscate({ source, target: 'LuaU', options,
    keyId: 'lrh-regression', buildId: 'lrh-regression', seed: 714n,
    bloat: false, decoyFacade: false, loaderLayers: 1,
    optimization: { sourceOptimization: 'off' } });
  const directory = mkdtempSync(join(tmpdir(), 'lrh-macros-'));
  try {
    const file = join(directory, 'fixture.luau');
    writeFileSync(file, result.output);
    const child = spawnSync(process.env.LUARIS_LUAU_BIN || 'luau.exe', [file], {
      encoding: 'utf8', timeout: 10000, windowsHide: true,
    });
    expect(child.error).toBeUndefined();
    expect(child.status, child.stderr).toBe(0);
    return child.stdout.replace(/\r/g, '');
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

describe('LRH public macros', () => {
  it('preserves values, lexical shims, data fields and source line numbers through the full pipeline', async () => {
    expect(await run(`-- source line 1
local line=LUARIS_LINE
local text=LUARIS_ENCSTR("ready",1337,1337)
local t={LUARIS_CONST=false}
local function shim(LUARIS_CONST) return LUARIS_CONST(7) end
local count=0
local f=LUARIS_NO_UPVALUES(function() return false,nil end)
local r=table.pack(f())
assert(LUARIS_OBFUSCATED and type(LUARIS_VERSION)=="number")
assert(line==2 and text=="ready" and t.LUARIS_CONST==false)
assert(shim(function(x) count=count+1 return x end)==7 and count==1)
assert(r.n==2 and r[1]==false and r[2]==nil)
print("LUARIS_VALUES_PASS")`)).toBe('LUARIS_VALUES_PASS\n');
  }, 120000);

  it('lifts LRH prechecks and retains attributes and lifecycle semantics', async () => {
    expect(await run(`LUARIS_PRECHECK(function() return 7 end,7)
local function f(x) LUARIS_ATTRIBUTES(VM(NONE)) return x,nil,false end
local t={}
assert(LUARIS_TRACK(t)==t)
local cleanup=function() end
assert(LUARIS_ON_UNLOAD(cleanup)==cleanup)
local r=table.pack(f(9))
assert(r.n==3 and r[1]==9 and r[2]==nil and r[3]==false)
print("LUARIS_PRECHECK_PASS")`)).toBe('LUARIS_PRECHECK_PASS\n');
  }, 120000);

  it('stops each CRASH spelling with a catchable error and no host hang', async () => {
    expect(await run(`local stops={LUARIS_CRASH,LUARIS_CRASH,LPH_CRASH,MV_CRASH}
for i=1,4 do
local stop=stops[i]
assert(type(stop)=="function")
local continued=false
local ok,err=pcall(function() stop() continued=true end)
assert(not ok and type(err)=="string" and string.find(err,"LUARIS_STOP",1,true) and not continued)
end
print("LUARIS_STOP_PASS")`)).toBe('LUARIS_STOP_PASS\n');
  }, 120000);
});
