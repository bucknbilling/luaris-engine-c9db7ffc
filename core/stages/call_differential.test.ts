// Differential execution safety net for the VM call path (and control flow).
//
// For every script we run the PLAIN source to get a reference output, then
// obfuscate it under several configs and seeds and assert the obfuscated output
// is byte-identical. This is self-checking (no hardcoded expected values) and
// exercises the parts of the compiler that are otherwise thinly covered:
// closure creation, upvalue capture/mutation, varargs, multiple returns, method
// calls, deep/mutual recursion, and — critically — loops that run well past 512
// VM dispatches so the sampled state-witness gate actually fires mid-run.
//
// This is the guard that lets us safely optimize the call path: any change that
// corrupts a call shape, an upvalue, or the state chain turns some script's
// output wrong here, across configs and seeds.
import { describe, it, expect } from 'vitest';
import { LuaFactory } from 'wasmoon';
import { obfuscate } from '../pipeline.js';
import { defaultLuarisOptions, starterLuarisOptions, luarisOptionsFromLegacyPreset, type LuarisOptions } from '../options.js';

async function runLua(code: string): Promise<string> {
  const factory = new LuaFactory();
  const lua = await factory.createEngine();
  const log: string[] = [];
  lua.global.set('print', (...a: unknown[]) => log.push(a.map((x) => String(x)).join('\t')));
  try {
    await lua.doString(code);
    // Drop the obfuscator's branding banner line so we compare only real output.
    return log.filter((l) => !/luaris\.xyz/.test(l)).join('\n');
  } finally {
    lua.global.close();
  }
}

function vmOnly(): LuarisOptions {
  const o = defaultLuarisOptions();
  for (const k of ['splitStrings', 'encryptStrings', 'antiTamper', 'antiExecutor', 'controlFlow', 'constantArray', 'mba', 'proxifyLocals', 'addVararg', 'wrapInFunction'] as const) {
    (o[k] as { enabled: boolean }).enabled = false;
  }
  o.numbersToExpressions.enabled = false;
  o.numbersToExpressions.passes = 0;
  o.vm.enabled = true;
  return o;
}

function vmProxify(): LuarisOptions {
  const o = vmOnly();
  o.proxifyLocals.enabled = true;
  return o;
}

// Each script must be portable Lua (runs in wasmoon) and print deterministic
// output. Several push past 512 VM dispatches on purpose.
const CORPUS: { name: string; src: string }[] = [
  {
    name: '0-arg calls in a hot loop (>512 dispatches)',
    src: `local g=0 local function tick() g=g+1 end for i=1,900 do tick() end print(g)`
  },
  {
    name: 'multi-arg calls returning values',
    src: `local function add(a,b,c) return a+b+c end local s=0 for i=1,800 do s=s+add(i,i*2,i*3) end print(s)`
  },
  {
    name: 'varargs + select + table.pack/unpack',
    src: `local function sum(...) local t={...} local s=0 for i=1,#t do s=s+t[i] end return s,select('#',...) end
local a,b=sum(1,2,3,4,5) print(a,b) local c=sum() print(c)`
  },
  {
    name: 'method / self calls',
    src: `local o={n=0} function o:inc(x) self.n=self.n+x return self.n end local last=0 for i=1,700 do last=o:inc(i) end print(o.n,last)`
  },
  {
    name: 'multiple return values + spread into call',
    src: `local function two() return 10,20 end
local a,b=two() print(a,b)
local function cat(...) return table.concat({...},",") end
print(cat(two(),two())) print(cat((two()),two()))`
  },
  {
    name: 'nested closures + upvalue mutation across calls',
    src: `local function counter(start) local n=start return function() n=n+1 return n end end
local c=counter(100) local d=counter(0) local acc=0 for i=1,600 do acc=acc+c()+d() end print(acc, c(), d())`
  },
  {
    name: 'deep recursion',
    src: `local function fact(n) if n<=1 then return 1 end return n*fact(n-1) end
local function fib(n) if n<2 then return n end return fib(n-1)+fib(n-2) end print(fact(12), fib(20))`
  },
  {
    name: 'mutual recursion',
    src: `local isEven,isOdd
isEven=function(n) if n==0 then return true else return isOdd(n-1) end end
isOdd=function(n) if n==0 then return false else return isEven(n-1) end end
print(tostring(isEven(50)), tostring(isOdd(51)))`
  },
  {
    name: 'closures stored and called later',
    src: `local fns={} for i=1,20 do local k=i fns[i]=function(x) return x*k end end
local s=0 for j=1,20 do for i=1,20 do s=s+fns[i](j) end end print(s)`
  },
  {
    name: 'pcall + error handling',
    src: `local function risky(n) if n%7==0 then error("boom"..n) end return n*2 end
local ok_count,sum=0,0 for i=1,300 do local ok,v=pcall(risky,i) if ok then ok_count=ok_count+1 sum=sum+v end end print(ok_count,sum)`
  },
  {
    name: 'metatables __index / __add',
    src: `local V={} V.__index=V V.__add=function(a,b) return setmetatable({x=a.x+b.x},V) end
function V.new(x) return setmetatable({x=x},V) end function V:get() return self.x end
local acc=V.new(0) for i=1,500 do acc=acc+V.new(i) end print(acc:get())`
  },
  {
    name: 'string ops + table.concat in loop',
    src: `local parts={} for i=1,200 do parts[i]=string.rep("ab",i%4+1)..tostring(i) end
local joined=table.concat(parts,";") print(#joined, joined:sub(1,10), joined:sub(-10))`
  },
  {
    name: 'generic for over pairs/ipairs',
    src: `local t={} for i=1,100 do t["k"..i]=i*i end local si=0 for _,v in ipairs({5,10,15,20}) do si=si+v end
local sp=0 local cnt=0 for k,v in pairs(t) do sp=sp+v cnt=cnt+1 end print(si,sp,cnt)`
  },
  {
    name: 'while + repeat loops',
    src: `local i=0 local s=0 while i<400 do i=i+1 s=s+i end local j=0 repeat j=j+1 s=s-1 until j>=100 print(s)`
  },
  {
    name: 'varargs threaded through multiple functions',
    src: `local function passthru(...) return ... end local function wrap(...) return passthru(...) end
local function count(...) return select('#', wrap(...)) end print(count(1,2,3,4,5), (passthru(7,8,9)))`
  },
  {
    name: 'parenthesized call/vararg truncation to one value',
    src: `local function m() return 7,8,9 end
print((m()))
local a,b = (m()) print(a, tostring(b))
local t = {(m()), (m())} print(#t)
local function id(...) return (...) end
print(id(4,5,6))
print((m()), 99)
local u = {1, (m()), 2} print(#u, u[2])`
  },
  {
    name: 'mixed: functions, tables, closures, control flow, big loop',
    src: `local function make(mul) return function(x) if x%2==0 then return x*mul else return x*mul+1 end end end
local f=make(3) local g=make(5) local store={} for i=1,650 do store[#store+1]=f(i)+g(i) end
local total=0 for _,v in ipairs(store) do total=(total+v)%1000003 end print(total,#store)`
  }
];

const CONFIGS: { name: string; make: () => LuarisOptions }[] = [
  { name: 'minify', make: () => luarisOptionsFromLegacyPreset('Minify') }, // no VM — exercises the unparser path
  { name: 'vm-only', make: vmOnly },
  { name: 'vm+proxify', make: vmProxify },
  { name: 'extreme', make: () => starterLuarisOptions('extreme') }
];

describe('call-path differential (obfuscated output matches plain)', () => {
  it('preserves full-width Lua integers without rounding or float promotion on repeated reads', async () => {
    const src = `local function values() return 9007199254740993,9223372036854775807,0xffffffffffffffff,0x8000000000000000 end
for i=1,3 do local a,b,c,d=values() print(tostring(a),tostring(b),tostring(c),tostring(d),math.type(a),math.type(b),math.type(c),math.type(d)) end`;
    const ref = await runLua(src);
    for (const seed of [1n, 7n, 1337n]) {
      const r = await obfuscate({ source: src, target: 'LuaU', options: vmOnly(), keyId: 'k', buildId: `wide${seed}`, seed, enableChecksum: false });
      expect(await runLua(r.output), `seed=${seed}`).toBe(ref);
    }
  }, 30000);
  it('retains integer and float literal types across repeated sealed reads', async () => {
    const src = `local function values() return 10,10.0,0x2a,1e2 end
for round=1,3 do local a,b,c,d=values() print(math.type(a),math.type(b),math.type(c),math.type(d),table.concat({a,b,c,d},",")) end`;
    const ref = await runLua(src);
    for (const seed of [1n, 7n, 1337n]) {
      const r = await obfuscate({ source: src, target: 'LuaU', options: vmOnly(), keyId: 'k', buildId: `types${seed}`, seed, enableChecksum: false });
      expect(await runLua(r.output), `seed=${seed}`).toBe(ref);
    }
  }, 30000);
  it('preserves numeric values and subtypes when reconstructions enter a VM', async () => {
    const src = `local function values() return 123456,123456.0,0.125,1e2,0x2a,9007199254740993,-0.0 end
for round=1,3 do local a,b,c,d,e,f,g=values() assert(1/g<0) print(a,b,c,d,e,f,math.type(a),math.type(b),math.type(c),math.type(d),math.type(e),math.type(f),math.type(g)) end`;
    const ref=await runLua(src);
    for (const implementation of ['opal','onyx','mixed'] as const) {
      for (const seed of [1n,7n]) {
        const options=vmOnly();options.vm.implementation=implementation;
        options.numbersToExpressions={enabled:true,passes:3,threshold:1,internalThreshold:0.18};
        options.mba={enabled:true,threshold:1};
        const r=await obfuscate({source:src,target:'LuaU',options,keyId:'k',buildId:`numeric-${implementation}-${seed}`,seed,enableChecksum:false});
        expect(await runLua(r.output),`${implementation}/${seed}`).toBe(ref);
      }
    }
  },30000);
  it('preserves arithmetic operand subtypes and metamethod arguments in every VM', async () => {
    const src=`local function values(x) return x+7,x+7.0,x+1e2,x+1000000000,x+1000000001,x+0,x+0x7 end
local a,b,c,d,e,f,g=values(2) print(a,b,c,d,e,f,g,math.type(a),math.type(b),math.type(c),math.type(d),math.type(e),math.type(f),math.type(g))
local function kind(v) return type(v)=='number' and math.type(v) or type(v) end
local value=setmetatable({},{__sub=function(a,b) print(kind(a),kind(b)) return 1 end}) print(value-7,7-value,value-7.0)`;
    const ref=await runLua(src);
    for (const implementation of ['opal','onyx','quartz','mica','garnet','spinel','iolite','beryl','mixed'] as const) {
      const options=vmOnly();options.vm.implementation=implementation;
      const result=await obfuscate({source:src,target:'LuaU',options,keyId:'k',buildId:`operand-${implementation}`,seed:73n,enableChecksum:false});
      expect(await runLua(result.output),implementation).toBe(ref);
    }
  },60000);
  for (const { name, src } of CORPUS) {
    it(name, async () => {
      const ref = await runLua(src);
      for (const cfg of CONFIGS) {
        for (const seed of [1n, 7n, 1337n]) {
          const r = await obfuscate({
            source: src, target: 'LuaU', options: cfg.make(),
            keyId: 'k', buildId: `b${seed}`, seed, enableChecksum: false
          });
          const got = await runLua(r.output);
          expect(got, `${name} | ${cfg.name} | seed=${seed}`).toBe(ref);
        }
      }
    }, 120000);
  }
});
