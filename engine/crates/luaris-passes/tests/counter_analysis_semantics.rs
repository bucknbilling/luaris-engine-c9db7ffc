use luaris_ast::{parse, print, Transform};
use luaris_passes::{counter_analysis::CounterAnalysis, minify::Minify, rename::Rename};
use std::{
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

fn run(source: &str, runtime: &str) -> Output {
    static ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "luaris-counter-{}-{}.lua",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, source).unwrap();
    let output = Command::new(runtime)
        .arg(&path)
        .output()
        .expect("Lua and Luau are required for counter-analysis parity");
    std::fs::remove_file(path).unwrap();
    output
}

#[test]
fn preserves_closures_varargs_recursion_and_yielding_in_both_runtimes() {
    let source = r#"local function tuple(...)return select('#',...),... end
local function factory(n) return function(x,...) n=n+x return n,tuple(...) end end
local next=factory(10)
local n,count,a,b,c=next(2,1,nil,3)
assert(n==12 and count==3 and a==1 and b==nil and c==3)
local function fib(n)if n<2 then return n end return fib(n-1)+fib(n-2)end
local object={value=7};function object:add(x) self.value=self.value+x return self.value end
local co=coroutine.create(function()coroutine.yield(next(1))return object:add(fib(8))end)
local ok,v=coroutine.resume(co);assert(ok and v==13)
ok,v=coroutine.resume(co);assert(ok and v==28)
local ok,e=pcall(function()error('customer error',0)end);assert(not ok and e=='customer error')
print(n,count,a,tostring(b),c,v)
"#;
    let lua51 = std::env::var("LUARIS_LUA51").expect("real Lua 5.1 is required");
    let version = run("print(_VERSION)", &lua51);
    assert!(version.status.success());
    assert_eq!(String::from_utf8(version.stdout).unwrap().trim(), "Lua 5.1");
    for runtime in [
        lua51,
        std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".into()),
    ] {
        let original = run(source, &runtime);
        assert!(original.status.success());
        let transformed = CounterAnalysis { seed: 42 }.apply(parse(source).unwrap());
        let output = print(&Minify.apply(Rename { seed: 43 }.apply(transformed)));
        let protected = run(&output, &runtime);
        assert!(
            protected.status.success(),
            "{}",
            String::from_utf8_lossy(&protected.stderr)
        );
        assert_eq!(protected.stdout, original.stdout, "{runtime}");
    }
}

#[test]
fn damaged_canaries_and_stripped_routes_fail_before_customer_code() {
    let output =
        print(&CounterAnalysis { seed: 17 }.apply(parse("print('customer-executed')").unwrap()));
    let runtime = std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".into());
    for damaged in [
        output.replace("CANARY_MANIFEST:", "CANARY_MODIFIED:"),
        output.replace("return(x+", "return(x+1+"),
    ] {
        let result = run(&damaged, &runtime);
        assert!(!result.status.success());
        assert!(!String::from_utf8_lossy(&result.stdout).contains("customer-executed"));
        assert!(String::from_utf8_lossy(&result.stderr).contains("Luaris integrity check failed"));
    }
}

#[test]
fn bypassing_failure_reporting_does_not_restore_tampered_constant_keys() {
    let source="local function value() return 73 end print(value())";
    let protected=print(&CounterAnalysis {seed:17}.apply(parse(source).unwrap()));
    let damaged=protected.replace("CANARY_MANIFEST:","CANARY_MODIFIED:")
        .replace("fail(\"Luaris integrity check failed\",0)","(function()end)()");
    let runtime=std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_|"luau".into());
    let baseline=run(&protected,&runtime);assert!(baseline.status.success());assert_eq!(String::from_utf8_lossy(&baseline.stdout).trim(),"73");
    let changed=run(&damaged,&runtime);
    assert!(!changed.status.success()||String::from_utf8_lossy(&changed.stdout).trim()!="73");
}
