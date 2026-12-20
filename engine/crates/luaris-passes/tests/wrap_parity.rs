//! Execute the wrapper alone and in offset-sensitive pass combinations. These
//! tests require Luau on PATH (or LUARIS_LUAU_BIN); never count a missing runtime
//! as a passing behavioral check.
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use luaris_ast::{parse, print, Transform};
use luaris_passes::{
    minify::Minify,
    rename::Rename,
    wrap::{WrapInCallableTable, WrapInFunction, WrapInTable},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn run(source: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "luaris-wrap-{}-{}.luau",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, source).expect("write wrapper fixture");
    let output =
        Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".to_owned()))
            .arg(&path)
            .output();
    let _ = std::fs::remove_file(&path);
    let output = output.expect("wrapper parity requires luau or LUARIS_LUAU_BIN");
    assert!(
        output.status.success(),
        "Luau failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn quote(source: &str) -> String {
    let mut equals = String::new();
    // Also reject delimiters that would begin in the final bytes of source
    // and finish inside our closing delimiter (e.g. a source ending in `]`).
    while format!("{source}]{equals}]").find(&format!("]{equals}]")) != Some(source.len()) {
        equals.push('=');
    }
    // The first newline is consumed by Lua's long-string literal syntax.
    format!("[{equals}[\n{source}]{equals}]")
}

fn harness(source: &str, action: &str) -> String {
    format!(
        "local source={}\nlocal fn,err=loadstring(source)\nassert(fn,err)\n{action}\n",
        quote(source)
    )
}

fn assert_parity(source: &str, action: &str) {
    let baseline = run(&harness(source, action));
    let wrapped = WrapInFunction.apply(parse(source).expect("fixture parses"));
    let variants = [
        print(&wrapped),
        print(&Minify.apply(wrapped.clone())),
        print(&Minify.apply(Rename { seed: 17 }.apply(wrapped.clone()))),
        print(&WrapInFunction.apply(wrapped)),
        print(&WrapInTable { seed: 11 }.apply(parse(source).unwrap())),
        print(&Minify.apply(WrapInTable { seed: 19 }.apply(parse(source).unwrap()))),
        print(&WrapInCallableTable { seed: 23, lock_metatable: false }.apply(parse(source).unwrap())),
        print(&Minify.apply(Rename { seed: 29 }.apply(WrapInCallableTable { seed: 31, lock_metatable: true }.apply(parse(source).unwrap())))),
    ];
    for (variant, output) in variants.iter().enumerate() {
        assert!(parse(output).is_ok(), "variant {variant} must parse");
        assert_eq!(
            run(&harness(output, action)),
            baseline,
            "variant {variant}, source {source:?}"
        );
    }
}

#[test]
fn table_shell_is_seeded_and_does_not_capture_customer_self() {
    let source = "return self,...";
    let first = print(&WrapInTable { seed: 11 }.apply(parse(source).unwrap()));
    let repeat = print(&WrapInTable { seed: 11 }.apply(parse(source).unwrap()));
    let second = print(&WrapInTable { seed: 12 }.apply(parse(source).unwrap()));
    assert!(first.starts_with("return ({") && first.contains("}):"));
    assert_eq!(first, repeat);
    assert_ne!(first, second);
    assert_parity(source, "local environment=setmetatable({self=73},{__index=getfenv()}) setfenv(fn,environment) print(fn(11,nil,33))");
}

#[test]
fn exact_varargs_and_multiple_results_including_nil_holes() {
    let action = r#"
local function show(...) print(select('#',...),...) end
show(fn())
show(fn(nil))
show(fn(false,nil,false,nil))
show(fn(11,nil,33,nil))
"#;
    for source in [
        "",
        "return",
        "return ...",
        "return nil,...",
        "return 1,nil,3,nil",
        "return (...)",
    ] {
        assert_parity(source, action);
    }
    assert_parity("return select('#',...),...", action);
}

#[test]
fn closures_shadowing_side_effects_and_luau_syntax_survive() {
    assert_parity(
        r#"
type Box<T> = { value: T }
local total = 0
local function add<T>(value: T): Box<T> return { value = value } end
local function sum(n: number): number
    if n == 0 then return 0 end
    return n + sum(n - 1)
end
for i = 1, 5 do
    if i == 3 then continue end
    total += i
end
local x = 7
do local x = 99; total += x end
local item = add(if total > 0 then total else -1)
return function(delta: number)
    x += delta
    return `value={item.value}`, x, sum(5)
end
"#,
        "local closure=fn()\nprint(closure(2))\nprint(closure(-4))",
    );
    assert_parity(
        "export type Result = { value: number }\nreturn {value=42}",
        "print(fn().value)",
    );
}

#[test]
fn yield_resume_and_error_objects_are_not_intercepted() {
    assert_parity(
        "local a,b=coroutine.yield(...)\nreturn a,b,nil",
        r#"
local co=coroutine.create(fn)
print(coroutine.resume(co,7,nil,9))
print(coroutine.resume(co,"resumed",nil))
print(coroutine.status(co))
"#,
    );
    assert_parity(
        "local sentinel=...\nerror(sentinel,0)",
        r#"
local sentinel={}
local ok,value=pcall(fn,sentinel)
print(ok,value==sentinel)
"#,
    );
}

#[test]
fn function_environment_and_numeric_edge_values_survive() {
    assert_parity(
        "counter+=1\nreturn counter,math.huge,-math.huge,0/0,-0.0",
        r#"
local env=setmetatable({counter=40},{__index=getfenv()})
setfenv(fn,env)
local a,b,c,nan,z=fn()
print(a,b,c,nan~=nan,1/z,env.counter)
"#,
    );
}

#[test]
fn does_not_consume_customer_local_variable_slots() {
    let mut source = String::new();
    for i in 0..200 {
        source.push_str(&format!("local x{i}={i}\n"));
    }
    source.push_str("return x0,x199");
    // Rename intentionally changes local identifiers but cannot add a local.
    assert_parity(&source, "print(fn())");
}

#[test]
fn large_flat_tables_and_nested_closures_remain_valid() {
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            let values = (0..8192)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(",");
            assert_parity(
                &format!("local t={{{values}}}\nreturn #t,t[1],t[#t]"),
                "print(fn())",
            );
            let mut source = "local x=23\nreturn ".to_owned();
            for _ in 0..32 {
                source.push_str("function() return ");
            }
            source.push('x');
            for _ in 0..32 {
                source.push_str(" end");
            }
            assert_parity(&source, "local v=fn()\nfor i=1,32 do v=v() end\nprint(v)");
        })
        .expect("test thread")
        .join()
        .expect("large wrapper parity");
}

#[test]
fn callable_metatable_lock_only_controls_ordinary_inspection() {
    for locked in [false, true] {
        let output = print(&WrapInCallableTable { seed: 7, lock_metatable: locked }
            .apply(parse("return ...").unwrap()));
        let action = format!(r#"
local real=setmetatable
local observed,raw
setfenv(fn,setmetatable({{setmetatable=function(t,mt)
    observed,raw=t,mt
    return real(t,mt)
end}},{{__index=getfenv()}}))
local r=table.pack(fn(nil,false,9,nil))
assert(r.n==4 and r[1]==nil and r[2]==false and r[3]==9 and r[4]==nil)
assert(type(raw.__call)=='function') -- a host hook still sees the real table
assert(getmetatable(observed)=={})
local ok=pcall(real,observed,{{}})
assert(ok=={})
print('lock-ok')
"#, if locked { "false" } else { "raw" }, !locked);
        assert_eq!(run(&harness(&output,&action)).trim(),"lock-ok");
    }
}

#[test]
fn callable_entry_has_observable_frames_and_host_dependency() {
    let source="local frames=0 while debug.info(frames+1,'f') do frames+=1 end return frames,debug.info(1,'a')";
    let baseline=run(&harness(source,"print(fn())"));
    let wrapped=print(&WrapInCallableTable { seed: 7, lock_metatable: true }.apply(parse(source).unwrap()));
    let changed=run(&harness(&wrapped,"print(fn())"));
    let count=|s: &str| s.split_whitespace().next().unwrap().parse::<usize>().unwrap();
    assert!(count(&changed)>count(&baseline),"Luau wrapper adds debug-visible frames");
    let action="setfenv(fn,{}) local ok=pcall(fn) assert(not ok) print('dependency-ok')";
    assert_eq!(run(&harness(&wrapped,action)).trim(),"dependency-ok");
}

#[test]
fn shared_cells_survive_scope_exit_and_separate_chunk_invocations() {
    assert_parity(r#"
local outer=... local getter,setter
do
 local value=outer
 getter=function() return value end
 setter=function(v) value=v return getter end
end
local captures={}
for i=1,3 do local value=i captures[i]=function() value+=1 return value end end
return getter,setter,captures
"#,r#"
local a,b,c=fn(false) local d,e,f=fn(nil)
assert(a~=d and a()==false and d()==nil)
assert(b(7)==a and a()==7 and d()==nil)
assert(e(false)==d and d()==false and a()==7)
print(c[1](),c[1](),c[2](),c[3](),f[1]())
"#);
}
