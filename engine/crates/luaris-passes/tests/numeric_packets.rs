//! Numeric reconstruction keeps exact arithmetic and observable evaluation order.
use luaris_ast::{parse, print, Transform};
use luaris_passes::{
    bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation},
    numbers::{NumbersToExpressionsConfig, NumbersToExpressionsConfigured},
};
use std::{process::Command, sync::atomic::{AtomicU64, Ordering}};

fn run(source: &str) -> String {
    static ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!("luaris-numeric-packets-{}-{}.luau", std::process::id(), ID.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, source).unwrap();
    let output = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".into()))
        .arg(&path).output().expect("Luau required for numeric packet regressions");
    let _ = std::fs::remove_file(path);
    assert!(output.status.success(), "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn compare(source: &str, reconstruct: bool) {
    let expected = run(source);
    for implementation in [VmImplementation::Opal, VmImplementation::Onyx] {
        for seed in [19, 31337] {
            let mut ast = parse(source).unwrap();
            if reconstruct {
                ast = NumbersToExpressionsConfigured { seed, config: NumbersToExpressionsConfig {
                    threshold: 1.0, internal_threshold: 0.2, hoist: false,
                }}.apply(ast);
            }
            let protected = BytecodeVm::with_config(seed, BytecodeVmConfig {
                implementation, instruction_integrity: true, ..Default::default()
            }).apply(ast);
            assert_eq!(run(&print(&protected)), expected, "{implementation:?}, seed {seed}, reconstruct {reconstruct}");
        }
    }
}

#[test]
fn reconstruction_preserves_binary64_boundaries_and_repeated_reads() {
    compare(r#"
local function values()
 return {0.01,0.1,0.125,1048575,1048576,9007199254740991,9007199254740992,
  5e-324,2.2250738585072014e-308,1.7976931348623157e308,-0.0,1/0,-1/0}
end
for round=1,8 do
 local result=values()
 for i=1,#result do print(i,string.format('%.17g',result[i]),string.format('%.17g',1/result[i])) end
end
local function grouping()
 return ((9007199254740992-1)*2+(4-3)),((13-9)*128+(23-17))*2^(-4),
  ((8-5)*256+(42-13))*2^3,((0-0)*2+(0-0))*2^(-1074)
end
print(grouping())
"#, true);
}

#[test]
fn numeric_lookalikes_preserve_metamethods_yields_and_call_order() {
    compare(r#"
local events={}
local function event(value) events[#events+1]=value end
local operand=setmetatable({}, {
 __mul=function(_,value) event('multiply:'..value) return 7 end,
})
local function value() event('value') coroutine.yield('value') return operand end
local function left() event('left') return 13 end
local function right() event('right') return 9 end
local function work()
 local a=value()*2+(left()-right())
 local b=operand*2^(-3)
 return a,b
end
local co=coroutine.create(work)
local ok,marker=coroutine.resume(co) assert(ok and marker=='value')
assert(table.concat(events,',')=='value')
local done,a,b=coroutine.resume(co) assert(done and a==11 and b==7)
assert(table.concat(events,',')=='value,multiply:2,left,right,multiply:0.125')
assert(coroutine.status(co)=='dead')
print(a,b,table.concat(events,','))
"#, false);
}

#[test]
fn numeric_packets_keep_captured_type_after_global_replacement() {
    let source = "future=function() return ((13-9)*128+(23-17))*2^(-4) end";
    for implementation in [VmImplementation::Opal, VmImplementation::Onyx] {
        for seed in [19, 31337] {
            let protected = print(&BytecodeVm::with_config(seed, BytecodeVmConfig {
                implementation, instruction_integrity: true, ..Default::default()
            }).apply(parse(source).unwrap()));
            run(&format!(r#"
local function boot(...) {protected} end
boot()
assert(future()==32.375)
local environment=getfenv(0)
local original=environment.type
local calls=0
environment.type=function(...) calls+=1 error('replacement type called',0) end
local ok,reason=pcall(function()
 for round=1,20 do assert(future()==32.375) end
end)
environment.type=original
assert(ok,tostring(reason))
assert(calls==0,'numeric packets read mutable global type')
"#));
        }
    }
}
