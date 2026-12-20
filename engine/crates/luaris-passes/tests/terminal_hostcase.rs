//! Authenticated one-case kernels keep tuple, yield, tamper and revoke behavior.
use luaris_ast::{parse, print, provenance::mark_generated_kernels, Transform};
use luaris_passes::bytecode_vm::{BytecodeVm, BytecodeVmConfig};
use std::{process::Command, sync::atomic::{AtomicU64, Ordering}};

fn kernel(source: &str, lanes: u8, seed: u64) -> String {
    // These synthetic fixtures stand in for compiler-owned codec helpers.
    let _provenance = luaris_ast::provenance::build_scope(source);
    print(&BytecodeVm::with_config(seed, BytecodeVmConfig {
        dispatch_lanes: lanes,
        instruction_integrity: true,
        revocation_key: "__terminal_revoke".into(),
        ..Default::default()
    }).apply(mark_generated_kernels(parse(source).unwrap())))
}

fn run(source: &str) {
    static ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!("luaris-terminal-{}-{}.luau", std::process::id(), ID.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, source).unwrap();
    let result = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".into()))
        .arg(&path).output().expect("Luau required for terminal kernel regressions");
    let _ = std::fs::remove_file(path);
    assert!(result.status.success(), "{}{}", String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn terminal_kernel_preserves_tuples_yields_errors_without_register_frames() {
    let source = r#"future=function(mode,...)
 if mode=='none' then return end
 if mode=='fallthrough' then local ignored=1
 elseif mode=='yield' then return coroutine.yield(...)
 elseif mode=='error' then error((...),0)
 else return ... end
end
plain=function(value) return value,nil,false end
recursive=function(n) if n==0 then return nil,false,nil end return recursive(n-1) end"#;
    for lanes in [1, 3, 4] {
        for seed in [19, 31337] {
            let protected = kernel(source, lanes, seed);
            run(&format!(r#"
local environment=getfenv(0)
local original=table
local replacement={{}} for key,value in pairs(original) do replacement[key]=value end
local frames=0
replacement.create=function(...) frames+=1 return original.create(...) end
environment.table=replacement
local function boot(...) {protected} end
boot()
assert(future('value',7)==7)
assert(plain(7)==7)
recursive(1)
frames=0
for round=1,20 do
 local values=table.pack(future('value',nil,false,round,nil))
 assert(values.n==4 and values[1]==nil and values[2]==false and values[3]==round and values[4]==nil)
 assert(select('#',future('none'))==0)
 assert(select('#',future('fallthrough'))==0)
 local fixed=table.pack(plain(round))
 assert(fixed.n==3 and fixed[1]==round and fixed[2]==nil and fixed[3]==false)
 local nested=table.pack(recursive(4))
 assert(nested.n==3 and nested[1]==nil and nested[2]==false and nested[3]==nil)
end
assert(frames==0,'terminal kernel allocated '..frames..' register frames')
local sentinel={{}}
local ok,reason=pcall(future,'error',sentinel) assert(not ok and reason==sentinel)
local co=coroutine.create(future)
local values=table.pack(coroutine.resume(co,'yield',nil,false,nil))
assert(values.n==4 and values[1] and values[2]==nil and values[3]==false and values[4]==nil)
values=table.pack(coroutine.resume(co,9,nil,false,nil))
assert(values.n==5 and values[1] and values[2]==9 and values[3]==nil and values[4]==false and values[5]==nil)
assert(coroutine.status(co)=='dead')
environment.table=original
"#));
        }
    }
}

#[test]
fn terminal_kernel_authenticates_each_call_before_customer_callback() {
    for lanes in [1, 3, 4] {
        let protected = kernel("future=function(...) return host(...) end", lanes, 9823);
        run(&format!(r#"
local environment=getfenv(0)
local original=setmetatable
local records={{}}
environment.setmetatable=function(value,meta)
 if meta.__mode=='k' then
  meta.__newindex=function(owner,record,present)
   if type(record)=='table' and #record==8 and type(record[1])=='table' and #record[1]>0 then
    local numeric=true
    for _,column in ipairs(record) do
     if type(column)~='table' or #column~=#record[1] then numeric=false break end
     for _,item in ipairs(column) do if type(item)~='number' then numeric=false break end end
    end
    if numeric then records[#records+1]=record[7] end
   end
   rawset(owner,record,present)
  end
 end
 return original(value,meta)
end
local calls=0
host=function(...) calls+=1 return ... end
local function boot(...) {protected} end
boot()
assert(future(17)==17 and calls==1)
assert(#records>0,'instruction records were not observed')
environment.setmetatable=original
for _,tags in ipairs(records) do for slot in pairs(tags) do tags[slot]+=1 end end
calls=0
local ok,message=pcall(future,23)
assert(not ok and tostring(message):find('LUARIS_VM_INSTRUCTION',1,true))
assert(calls==0,'tampered terminal instruction reached customer callback')
"#));
    }
}

#[test]
fn terminal_kernel_discards_results_after_callback_or_suspended_revocation() {
    for lanes in [1, 3, 4] {
        for suspended in [false, true] {
            let protected = kernel("future=function(...) return host(...) end", lanes, 519);
            run(&format!(r#"
local environment=getfenv(0)
local calls=0
host=function(...)
 calls+=1
 if {suspended} then coroutine.yield('paused') else environment.__terminal_revoke() end
 return ...
end
local function boot(...) {protected} end
boot()
if {suspended} then
 local co=coroutine.create(future)
 local ok,value=coroutine.resume(co,17,nil,19) assert(ok and value=='paused')
 environment.__terminal_revoke()
 local result=table.pack(coroutine.resume(co))
 assert(result.n==1 and result[1] and coroutine.status(co)=='dead','revoked yielded callback returned values')
else
 assert(select('#',future(17,nil,19))==0,'revoked callback returned values')
end
assert(calls==1)
assert(select('#',future(21))==0 and calls==1,'revoked entry called customer code')
"#));
        }
    }
}
