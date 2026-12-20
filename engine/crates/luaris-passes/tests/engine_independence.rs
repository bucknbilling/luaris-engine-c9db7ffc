//! Behavioral and extraction-invariant checks for the engine reconstruction.
//! These require the real interpreters; absence is a failed test, not a skip.
use luaris_ast::{parse, print, Transform};
use luaris_passes::{
    constant_array::{ConstantArray, ConstantArrayConfig, ConstantArrayEncoding},
    numbers::{NumbersToExpressionsConfig, NumbersToExpressionsConfigured},
    proxify_locals::{ProxifyLiteralType, ProxifyLocals, ProxifyLocalsConfig},
    split_strings::{
        SplitConcatenationType, SplitCustomFunctionType, SplitStrings, SplitStringsConfig,
    },
    string_encrypt::{SharedStringPool, SharedStringPoolConfig},
};
use std::{
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

static ID: AtomicUsize = AtomicUsize::new(0);

#[test]
fn owned_literal_kernels_deny_results_when_a_host_primitive_revokes_execution() {
    for seed in [1, 73, 334462] {
        let output = worker(move || {
            luaris_ast::run(
                "future=function() return 'protected kernel return value' end",
                &[
                    &SharedStringPool::new(seed),
                    &luaris_passes::bytecode_vm::BytecodeVm::with_config(
                        seed,
                        luaris_passes::bytecode_vm::BytecodeVmConfig {
                            dispatch_lanes: 4,
                            instruction_integrity: true,
                            revocation_key: "__kernel_revoke".into(),
                            ..Default::default()
                        },
                    ),
                ],
            )
            .unwrap()
        });
        let harness = format!(
            r#"
local environment=getfenv(0)
local original=string
local replacement={{}}
for key,value in pairs(original) do replacement[key]=value end
local trigger=false
replacement.char=function(...)
 if trigger then trigger=false environment.__kernel_revoke() end
 return original.char(...)
end
environment.string=replacement
local function boot(...) {output} end
boot()
environment.string=original
trigger=true
local ok,value=pcall(future)
assert(not trigger,'decoder primitive was not exercised')
assert(not ok or value==nil,'kernel returned a value after revocation')
assert(future()==nil,'revoked callback restarted')
print('KERNEL_REVOKED')
"#
        );
        assert_eq!(
            String::from_utf8(run("luau.exe", &harness)).unwrap().trim(),
            "KERNEL_REVOKED"
        );
    }
}
fn run(runtime: &str, source: &str) -> Vec<u8> {
    let path = std::env::temp_dir().join(format!(
        "luaris-independent-{}-{}.lua",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, source).unwrap();
    let output = Command::new(runtime)
        .arg(&path)
        .output()
        .expect("required runtime unavailable");
    let _ = std::fs::remove_file(path);
    assert!(
        output.status.success(),
        "{runtime}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
fn worker<T: Send + 'static>(task: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(128 * 1024 * 1024)
        .spawn(task)
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn tuple_parameter_rebinding_preserves_calls_receivers_and_live_captures() {
    let source = r#"
local effects=0
local function value(x) effects=effects+1 return x end
local function fixed(a,b,c)
 local function change(x) a=x return a,b,c end
 return a,b,c,change
end
local a,b,c,change=fixed(value(3),nil,value(false),value(99))
print(a,b,c,effects)
print(change(7))
print(fixed())
local function variadic(a,...) return a,select('#',...),... end
print(variadic(1,nil,3,nil))
local object={value=19}
function object:method(a,b) return self.value,a,b end
print(object:method(false,nil,99))
print(object.method({value=23},4,5))
local function factory() return function(a,b) return a,b end end
print(factory()(nil,false,17))
local function branches(a,b)
 do
  local function inner(c)
   if c then
    local function leaf(d) return a,b,c,d end
    return leaf(false,nil,99)
   end
  end
  return inner(17)
 end
end
print(branches(nil,11,22))
local function variadic_outer(...)
 local function fixed_inner(a,b) return a,b end
 return fixed_inner(...)
end
print(variadic_outer(nil,false,99))
local function fixed_after_variadic(a) return a end
print(fixed_after_variadic(23,99))
"#;
    // A function identity has no stable printed address; discard that return
    // while still checking all missing fixed parameters.
    let source = source.replace("print(fixed())", "local x,y,z=fixed() print(x,y,z)");
    for runtime in ["luau.exe", "lua.exe"] {
        let expected = run(runtime, &source);
        let input = source.clone();
        let output = worker(move || {
            print(&luaris_passes::addvararg::AddVararg::default().apply(parse(&input).unwrap()))
        });
        assert_eq!(run(runtime, &output), expected);
    }
    let typed = "local function typed(a: number,b: string): (number,string) return a,b end print(typed(7,'typed'))";
    let output = print(&luaris_passes::addvararg::AddVararg::default().apply(parse(typed).unwrap()));
    assert_eq!(run("luau.exe", &output), run("luau.exe", typed));
}

#[test]
fn radix_numbers_preserve_binary64_boundaries_and_lua_integer_subtypes() {
    let source = r#"
local values={1,42,1.0,1e2,0.125,0.1,65535,65536,1048576,9007199254740991,9007199254740992,9223372036854775807,0xFFFFFFFFFFFFFFFF,5e-324,2.2250738585072014e-308,1.7976931348623157e308,-0.0,1/0,-1/0}
for i=1,#values do local x=values[i] print(i,string.format('%.17g',x),math.type and math.type(x) or type(x)) end
"#;
    for runtime in ["luau.exe", "lua.exe"] {
        let expected = run(runtime, source);
        for seed in [1, 7, 31, 99, 334462, u64::MAX] {
            for probability in [0.0, 0.2, 0.8] {
                let output = print(
                    &NumbersToExpressionsConfigured {
                        seed,
                        config: NumbersToExpressionsConfig {
                            internal_threshold: probability,
                            ..Default::default()
                        },
                    }
                    .apply(parse(source).unwrap()),
                );
                assert_eq!(
                    run(runtime, &output),
                    expected,
                    "runtime={runtime} seed={seed} probability={probability}"
                );
            }
        }
    }
}

#[test]
fn proxy_cells_never_store_customer_values_in_enumerable_fields() {
    const SOURCE: &str = r#"
local a,b=nil,false
local function make()
 local value='private cell value'
 return function(next_value) local before=value value=next_value return before end
end
local change=make()
a,b=b,a
print(a,b,change(false),change(nil),change('again'))
"#;
    let expected = run("luau.exe", SOURCE);
    for literal_type in [
        ProxifyLiteralType::Dictionary,
        ProxifyLiteralType::Number,
        ProxifyLiteralType::String,
        ProxifyLiteralType::Any,
    ] {
        for seed in [1, 71, 98765] {
            let output = print(
                &ProxifyLocals::with_config(seed, ProxifyLocalsConfig { literal_type })
                    .unwrap()
                    .apply(parse(SOURCE).unwrap()),
            );
            let harness = format!(
                r#"
local real=setmetatable local cells={{}}
setmetatable=function(value,meta)
 if type(meta.__index)=='function' and type(meta.__newindex)=='function' then cells[#cells+1]=value end
 return real(value,meta)
end
{output}
assert(#cells>=4)
for _,cell in ipairs(cells) do assert(next(cell)==nil,'customer value stored on proxy') end
"#
            );
            assert_eq!(run("luau.exe", &harness), expected);
        }
    }
}

#[test]
fn custom_fragment_chains_reject_ciphertext_edits_before_customer_output() {
    const SOURCE: &str = "print('fragment chain customer value with binary \\000\\255')";
    let expected = run("luau.exe", SOURCE);
    for seed in [3, 19, 137, 999] {
        for custom_function_type in [
            SplitCustomFunctionType::Global,
            SplitCustomFunctionType::Local,
            SplitCustomFunctionType::Inline,
        ] {
            let output = print(
                &SplitStrings::with_config(
                    seed,
                    SplitStringsConfig {
                        min_length: 1,
                        max_length: 7,
                        concatenation_type: SplitConcatenationType::Custom,
                        custom_function_type,
                        custom_local_functions_count: 3,
                        ..Default::default()
                    },
                )
                .unwrap()
                .apply(parse(SOURCE).unwrap()),
            );
            assert_eq!(run("luau.exe", &output), expected);
            let offset = output.find('\\').expect("sealed fragment byte") + 1;
            let byte: u16 = output[offset..offset + 3].parse().unwrap();
            let mut corrupt = output.clone();
            corrupt.replace_range(offset..offset + 3, &format!("{:03}", (byte + 1) % 256));
            let harness = format!("local ok,message=pcall(function()\n{corrupt}\nend) assert(not ok and tostring(message):find('LUARIS_FRAGMENT_CHAIN',1,true))");
            assert!(
                run("luau.exe", &harness).is_empty(),
                "customer code must not run"
            );
        }
    }
}

#[test]
fn sealed_constants_preserve_binary_values_and_every_wrapper_argument_width() {
    worker(|| {
        let source = "for i=1,4 do print('repeat binary \\000\\255 long enough to pool','repeat binary \\000\\255 long enough to pool',123456,123456,true,true,true,true,true,true) end";
        let expected = run("luau.exe", source);
        for encoding in [ConstantArrayEncoding::None, ConstantArrayEncoding::Base64] {
            for count in [1, 2, 10, 64] {
                for seed in [3, 71, 321] {
                    let output = print(
                        &ConstantArray::with_config(
                            seed,
                            ConstantArrayConfig {
                                encoding,
                                local_wrapper_count: 3,
                                local_wrapper_arg_count: count,
                                ..Default::default()
                            },
                        )
                        .unwrap()
                        .apply(parse(source).unwrap()),
                    );
                    assert_eq!(
                        run("luau.exe", &output),
                        expected,
                        "count={count} seed={seed}"
                    );
                    assert!(!output.contains("table.remove"), "no eager pool rotation");
                    assert!(!output.contains("repeat binary"));
                }
            }
        }
    });
}

#[test]
fn independent_string_domains_preserve_all_bytes_and_coroutine_interleaving() {
    worker(|| {
        let bytes = (0..=255)
            .map(|byte| format!("\\{byte:03}"))
            .collect::<String>();
        let source = format!(
            r#"
local function make(n)
 return coroutine.create(function()
  for i=1,3 do local value="{bytes}" coroutine.yield(n,i,#value,string.byte(value,n+1),value) end
 end)
end
local a,b=make(7),make(255)
for i=1,3 do print(coroutine.resume(a)) print(coroutine.resume(b)) end
"#
        );
        let expected = run("luau.exe", &source);
        for seed in [1, 7, 99, 334462] {
            let output = print(
                &SharedStringPool::with_config(
                    seed,
                    SharedStringPoolConfig {
                        inline_threshold: 0,
                    },
                )
                .unwrap()
                .apply(parse(&source).unwrap()),
            );
            assert_eq!(run("luau.exe", &output), expected, "seed={seed}");
        }
    });
}
