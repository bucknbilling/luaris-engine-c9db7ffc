// Compile the passes directly as well as through the production preset so the
// pass-level behavior and the composed ordering stay independently testable.
use luaris_passes::{omit_regions, scope};
#[path = "../src/peephole_optimize.rs"]
mod peephole_optimize;
#[path = "../src/util.rs"]
#[allow(dead_code)]
mod util;

use luaris_ast::{parse, print, Transform};
use omit_regions::OmitRegions;
use peephole_optimize::PeepholeOptimize;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static LUAU_CASE: AtomicUsize = AtomicUsize::new(0);

fn peephole(source: &str, pass: PeepholeOptimize) -> String {
    print(&pass.apply(parse(source).expect("test source parses")))
}

#[test]
fn empty_block_removal_preserves_parenthesized_statement_boundaries() {
    let source = "local log='' local function append(n) log=log..n end append(1)\ndo end\n(append)(2)\nprint(log)";
    let optimized = peephole(source, PeepholeOptimize::PRE);
    assert!(optimized.contains("do end"));
    assert_luau_equivalent(source, &optimized);
}

fn omit(source: &str, seed: u64) -> String {
    let source = source.to_owned();
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let (begin, finish) = OmitRegions::pair(seed);
            let ast = begin.apply(parse(&source).expect("test source parses"));
            print(&finish.apply(ast))
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn no_vm_unsupported_reference_is_virtualized_with_a_warning_not_a_panic() {
    // An unliftable exclusion (here a function reference, not a fresh anonymous
    // function) used to panic and crash the whole build. It now unwraps the
    // marker so the region stays in the main tree (virtualized) and records a
    // warning, instead of failing closed with an opaque engine error.
    let (begin, _) = OmitRegions::pair(81);
    let warnings = begin.warnings();
    let output = print(&begin.apply(
        parse("local function callback() return 7 end\nreturn NO_VM(callback)").unwrap(),
    ));
    assert!(!output.contains("NO_VM("), "marker must be unwrapped: {output}");
    assert!(output.contains("(callback)"), "inner value preserved: {output}");
    let warnings = warnings.lock().unwrap();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.contains("NO_VM") && warning.contains("protected with the VM")),
        "a build warning must be recorded: {warnings:?}"
    );
}

#[test]
fn omit_boxes_preserve_aliasing_return_holes_and_coroutine_interleaving_through_shared_vm() {
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(|| {
            let source = r#"
local value,other=nil,false
local update=LUARIS_OMIT(function(next)
 local previous=value
 value,other=next,value
 return previous,nil,other
end)
local observe=function() return value,other end
local function worker(next)
 local a,b,c=update(next)
 coroutine.yield(a,b,c)
 return observe()
end
local first=coroutine.create(function() return worker(10) end)
local second=coroutine.create(function() return worker(false) end)
print(coroutine.resume(first)); print(coroutine.resume(second))
print(coroutine.resume(first)); print(coroutine.resume(second))
local callbacks={}
for i=1,3 do
 local item=i
 callbacks[i]=LUARIS_OMIT(function(delta) item=item+delta; i=i+1; return item,i end)
end
for i=3,1,-1 do print(callbacks[i](7)); print(callbacks[i](-1)) end
print(observe())
"#;
            let plain = format!("local function LUARIS_OMIT(f) return f end\n{source}");
            for seed in [1, 7, 1337] {
                for lanes in [1, 4] {
                    let (begin, finish) = OmitRegions::pair(seed);
                    let ast = begin.apply(parse(source).unwrap());
                    let ast = luaris_passes::bytecode_vm::BytecodeVm::with_config(
                        seed,
                        luaris_passes::bytecode_vm::BytecodeVmConfig {
                            dispatch_lanes: lanes,
                            instruction_integrity: true,
                            anti_emulation: true,
                            ..Default::default()
                        },
                    )
                    .apply(ast);
                    let transformed = print(&finish.apply(ast));
                    assert_luau_equivalent(&plain, &transformed);
                }
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn no_vm_keeps_native_functions_but_encrypts_strings_and_renames_locals() {
    let source = r#"
local count = 0
local hot = NO_VM(function(...)
    count = count + 1
    local descriptiveLocal = "NATIVE_STRING_MUST_BE_ENCRYPTED"
    return count, descriptiveLocal, ...
end)
local a,b,c,d = hot(nil,7)
print(a,b,c,d,count)
"#;
    let output = omit(source, 78);
    assert!(!output.contains("NATIVE_STRING_MUST_BE_ENCRYPTED"));
    assert!(!output.contains("descriptiveLocal"));
    assert!(!output.contains("LUARIS_VM_INSTRUCTION"));
    assert_luau_equivalent(
        &format!("local function NO_VM(f) return f end\n{source}"),
        &output,
    );
}

#[test]
fn no_obf_preserves_inner_source_while_no_vm_keeps_string_protection() {
    let source = r#"
local plain = NO_OBF(function() return "KEEP_THIS_NATIVE_LITERAL" end)
local native = NO_VM(function() return "ENCRYPT_THIS_NATIVE_LITERAL" end)
print(plain(),native())
"#;
    let output = omit(source, 79);
    assert!(output.contains("KEEP_THIS_NATIVE_LITERAL"));
    assert!(!output.contains("ENCRYPT_THIS_NATIVE_LITERAL"));
    assert_luau_equivalent(
        &format!("local function NO_VM(f) return f end\nlocal NO_OBF=NO_VM\n{source}"),
        &output,
    );
}

#[test]
fn new_macros_compose_with_maximum_and_preserve_shared_captures() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let source = r#"
local value=5
local native=NO_VM(function(step) value=value+step return "PROTECTED_HOT_PATH",value end)
local plain=NO_OBF(function() value=value+1 return value end)
print(native(3))
print(plain(),value)
"#;
            let expanded =
                luaris_passes::macros::apply_macros(source, &Default::default()).unwrap();
            let pipeline = luaris_passes::maximum_pipeline(80, false);
            let mut ast = parse(&expanded).unwrap();
            for pass in pipeline {
                ast = pass.apply(ast);
            }
            let output = print(&ast);
            assert!(!output.contains("PROTECTED_HOT_PATH"));
            assert_luau_equivalent(
                &format!("local function NO_VM(f) return f end\nlocal NO_OBF=NO_VM\n{source}"),
                &output,
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

fn run_luau(source: &str) -> Option<(bool, String, String)> {
    let directory = std::env::temp_dir().join("luaris-omit-peephole-tests");
    std::fs::create_dir_all(&directory).ok()?;
    let sequence = LUAU_CASE.fetch_add(1, Ordering::Relaxed);
    let path = directory.join(format!("{}_{}.luau", std::process::id(), sequence));
    std::fs::write(&path, source).ok()?;
    let result =
        Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".to_owned()))
            .arg(&path)
            .output();
    let _ = std::fs::remove_file(path);
    let output = result.ok()?;
    Some((
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn assert_luau_equivalent(source: &str, transformed: &str) {
    let Some((source_ok, source_stdout, source_stderr)) = run_luau(source) else {
        // The regular Rust tests still provide structural coverage on hosts
        // without Luau; Luaris's differential harness supplies the runtime gate.
        return;
    };
    assert!(source_ok, "reference failed under Luau: {source_stderr}");
    let Some((output_ok, output_stdout, output_stderr)) = run_luau(transformed) else {
        panic!("Luau disappeared between differential runs");
    };
    assert!(
        output_ok,
        "transformed code failed under Luau: {output_stderr}\n{transformed}"
    );
    assert_eq!(output_stdout, source_stdout, "observable output changed");
}

#[test]
fn peephole_folds_literals_trims_nils_and_prunes_dead_control_flow() {
    let source = concat!(
        "local a, b, c = 1, nil, nil\n",
        "if true then a = a + (2 * 3) else a = 999 end\n",
        "while false do a = 888 end\n",
        "repeat a = a + 1 until true\n",
        "do end\n",
        "return a, b, c\n",
    );
    let output = peephole(source, PeepholeOptimize::PRE);
    assert!(
        parse(&output).is_ok(),
        "optimized output reparses: {output}"
    );
    assert!(
        !output.contains("999"),
        "constant-true else must be gone: {output}"
    );
    assert!(
        !output.contains("888"),
        "while false must be gone: {output}"
    );
    assert!(
        !output.contains("2 * 3"),
        "literal product must fold: {output}"
    );
    assert!(
        !output.contains("do end"),
        "empty do must be squeezed: {output}"
    );
    let declaration = output
        .lines()
        .find(|line| line.contains("local a"))
        .unwrap();
    assert_eq!(
        declaration.matches("nil").count(),
        0,
        "trailing nils should trim: {output}"
    );
}

#[test]
fn peephole_keeps_one_nil_after_a_multi_return_expression() {
    let output = peephole(
        "local function f() return 1, 2 end\nlocal a, b, c = f(), nil, nil\nreturn a+b\n",
        PeepholeOptimize::PRE,
    );
    let declaration = output
        .lines()
        .find(|line| line.contains("local a"))
        .unwrap();
    assert_eq!(
        declaration.matches("nil").count(),
        1,
        "multi-return barrier must remain: {output}"
    );
}

#[test]
fn peephole_leaves_power_rounding_to_the_target_compiler() {
    let mut source = String::new();
    for base in ["0.1", "0.7", "1.0000000000000002", "1.1", "3.141592653589793", "12345.67"] {
        for exponent in [2, 3, 5, 7, 16, 31, 64] {
            source.push_str(&format!(
                "print(string.format('%.17g', {base} ^ {exponent}))\n"
            ));
        }
    }
    source.push_str("print(1 / -0.0, 9007199254740992 % 3, -4 % 3, 4 % -3)\n");
    let output = peephole(&source, PeepholeOptimize::PRE);
    assert_eq!(output.matches('^').count(), 42, "host power folding must not return");
    assert_luau_equivalent(&source, &output);
}

#[test]
fn peephole_skips_unsafe_folds_and_repeat_loop_control() {
    let source = concat!(
        "local x = 1 / 0\n",
        "local y = true < false\n",
        "repeat if x then break end until true\n",
        "return x, y\n",
    );
    let output = peephole(source, PeepholeOptimize::PRE);
    assert!(
        output.contains("1 / 0"),
        "division by zero is not folded: {output}"
    );
    assert!(
        output.contains("true < false"),
        "invalid comparison is not folded: {output}"
    );
    assert!(
        output.contains("repeat"),
        "repeat containing break must retain loop context: {output}"
    );
    assert!(parse(&output).is_ok());
}

#[test]
fn peephole_post_mode_preserves_number_obfuscation_shape() {
    let source = "return (10 + 20)\n";
    let pre = peephole(source, PeepholeOptimize::PRE);
    let post = peephole(source, PeepholeOptimize::POST);
    assert!(
        !pre.contains("10 + 20"),
        "pre pass should fold plain constants: {pre}"
    );
    assert!(
        post.contains("10 + 20"),
        "post pass must preserve N2E-shaped tree: {post}"
    );
}

#[test]
fn peephole_is_behaviorally_identical_under_luau() {
    let source = concat!(
        "local function values() return 5, 6 end\n",
        "local a, b, c = values(), nil, nil\n",
        "if true then a = a + 2 * 3 else a = -100 end\n",
        "while false do a = 999 end\n",
        "repeat a = a + 1 until true\n",
        "print(a, b, c == nil)\n",
    );
    let output = peephole(source, PeepholeOptimize::PRE);
    assert_luau_equivalent(source, &output);
}

#[test]
fn omit_restores_pristine_no_capture_function_after_middle_pass_damage() {
    let source = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local f = LUARIS_OMIT(function(a) local s = \"OMIT_MARKER\" return a + #s end)\n",
        "return f(5)\n",
    );
    let (begin, finish) = OmitRegions::pair(7);
    let begun = print(&begin.apply(parse(source).unwrap()));
    assert!(
        begun.contains("OMIT_MARKER"),
        "begin fallback stays runnable: {begun}"
    );
    let damaged = parse(&begun.replace("OMIT_MARKER", "MIDDLE_PASS_TOUCHED")).unwrap();
    let output = print(&finish.apply(damaged));
    assert!(
        output.contains("OMIT_MARKER"),
        "finalizer restores pristine native body: {output}"
    );
    assert!(
        output.contains("MIDDLE_PASS_TOUCHED"),
        "transformed fallback remains dead and intact: {output}"
    );
    assert!(parse(&output).is_ok());
}

#[test]
fn omit_exposes_registry_for_teardown_and_source_collision_fails_closed() {
    let (begin, finish) = OmitRegions::pair(31);
    let registry = begin.registry_name().to_owned();
    let source = format!(
        "local {registry} = 9\nlocal function LUARIS_OMIT(f) return f end\nlocal f=LUARIS_OMIT(function() return 4 end)\nreturn f()\n"
    );
    let begun = begin.apply(parse(&source).unwrap());
    let output = print(&finish.apply(begun));
    assert_eq!(
        output, source,
        "known registry collision must disable lifting, not rename behind AntiExecutor's back"
    );
}

#[test]
fn omit_boxes_captured_local_and_routes_reads_and_writes_through_the_cell() {
    let source = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local total = 0\n",
        "local add = LUARIS_OMIT(function(x) total += x return total end)\n",
        "add(3)\n",
        "total += 4\n",
        "return add(0) + total\n",
    );
    let output = omit(source, 11);
    assert!(
        parse(&output).is_ok(),
        "closure-converted output reparses: {output}"
    );
    assert!(
        output.contains("={total}"),
        "binding point must seed a shared cell: {output}"
    );
    assert!(
        output.contains("[1] += x"),
        "native write must target its factory cell: {output}"
    );
    assert!(
        output.matches("[1]").count() >= 5,
        "all captured reads/writes should use cells: {output}"
    );
}

#[test]
fn omit_boxes_parameters_at_call_entry() {
    let source = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local function outer(p)\n",
        "  local f = LUARIS_OMIT(function() return p * 2 end)\n",
        "  p += 1\n",
        "  return f()\n",
        "end\n",
        "return outer(20)\n",
    );
    let output = omit(source, 13);
    assert!(
        output.contains("={p}"),
        "parameter cell must be inserted at body head: {output}"
    );
    assert!(
        output.contains("[1] += 1"),
        "outer writes share the cell: {output}"
    );
    assert!(parse(&output).is_ok());
}

#[test]
fn omit_boxes_numeric_and_generic_loop_controls_per_iteration() {
    let source = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local out = {}\n",
        "for i = 1, 2 do out[i] = LUARIS_OMIT(function() return i end) end\n",
        "for k, v in pairs({3, 4}) do out[k + 2] = LUARIS_OMIT(function() return v end) end\n",
        "return out[1]() + out[2]() + out[3]() + out[4]()\n",
    );
    let output = omit(source, 17);
    assert!(
        output.contains("={i}"),
        "numeric control gets a fresh body cell: {output}"
    );
    assert!(
        output.contains("={v}"),
        "generic control gets a fresh body cell: {output}"
    );
    assert!(parse(&output).is_ok());
}

#[test]
fn omit_capture_matrix_is_behaviorally_identical_under_luau() {
    let source = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local total = 0\n",
        "local add = LUARIS_OMIT(function(x) total += x return total end)\n",
        "add(3); add(4)\n",
        "local function outer(p)\n",
        "  local f = LUARIS_OMIT(function() p += 1 return p end)\n",
        "  return f() + p\n",
        "end\n",
        "local fs = {}\n",
        "for i = 1, 3 do fs[i] = LUARIS_OMIT(function() return i end) end\n",
        "local gs = {}\n",
        "for k, v in ipairs({10, 20}) do gs[k] = LUARIS_OMIT(function() return v end) end\n",
        "print(total, outer(20), fs[1]()+fs[2]()+fs[3](), gs[1]()+gs[2]())\n",
    );
    let output = omit(source, 29);
    assert_luau_equivalent(source, &output);
}

#[test]
fn omit_and_peephole_compose_with_the_complete_max_pipeline() {
    let source: &'static str = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local a, b = 3, 7\n",
        "local mutate = LUARIS_OMIT(function(n) a += n b += a return a * 100 + b end)\n",
        "local outer = 2\n",
        "do\n",
        "  local outer = 10\n",
        "  local read = LUARIS_OMIT(function() return outer end)\n",
        "  print(read())\n",
        "end\n",
        "print(mutate(4), mutate(1), outer)\n",
    );
    // The workspace already documents full_moon's deep debug-build recursion;
    // use the same enlarged-stack policy as luaris-cli/harness.
    let (output, reparses) = std::thread::Builder::new()
        .name("omit-max-composition".to_owned())
        .stack_size(256 * 1024 * 1024)
        .spawn(move || {
            let mut ast = parse(source).unwrap();
            for pass in luaris_passes::maximum_pipeline(0x5151, false) {
                ast = pass.apply(ast);
            }
            let output = print(&ast);
            let reparses = parse(&output).is_ok();
            (output, reparses)
        })
        .unwrap()
        .join()
        .expect("max composition thread completes");
    assert!(reparses, "full composed output reparses");
    assert_luau_equivalent(source, &output);
}

#[test]
fn omit_nested_outer_and_unboxable_local_function_fall_back_safely() {
    let nested = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local f = LUARIS_OMIT(function(x)\n",
        "  local g = LUARIS_OMIT(function(y) return y * 2 end)\n",
        "  return g(x)\n",
        "end)\n",
        "return f(5)\n",
    );
    let nested_output = omit(nested, 19);
    assert!(
        nested_output.contains("LUARIS_OMIT(function(x)"),
        "outer nested omit must pass through: {nested_output}"
    );
    assert!(
        nested_output.contains("[1]"),
        "inner omit should still lift: {nested_output}"
    );
    assert!(parse(&nested_output).is_ok());

    let unsupported = concat!(
        "local function LUARIS_OMIT(f) return f end\n",
        "local function cb() return 9 end\n",
        "local f = LUARIS_OMIT(function() return cb() end)\n",
        "return f()\n",
    );
    let unsupported_output = omit(unsupported, 23);
    assert_eq!(
        unsupported_output, unsupported,
        "unsupported capture must be exact pass-through"
    );
}
