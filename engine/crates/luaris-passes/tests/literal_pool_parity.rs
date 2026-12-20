use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use luaris_ast::{parse, print, Transform};
use luaris_passes::anti_tamper::AntiTamper;
use luaris_passes::constant_array::{ConstantArray, ConstantArrayConfig, ConstantArrayEncoding};
use luaris_passes::minify::Minify;
use luaris_passes::proxify_locals::{
    skip_proxify_markers, ProxifyLiteralType, ProxifyLocals, ProxifyLocalsConfig,
};
use luaris_passes::split_strings::{
    SplitConcatenationType, SplitCustomFunctionType, SplitStrings, SplitStringsConfig,
};
use luaris_passes::string_encrypt::{SharedStringPool, SharedStringPoolConfig};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn large_stack<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(32 * 1024 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap()
}

fn run_luau(source: &str) -> Option<(bool, String, String)> {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "luaris-literal-pool-{}-{sequence}.luau",
        std::process::id()
    ));
    std::fs::write(&path, source).expect("write Luau fixture");
    let result =
        Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".to_owned()))
            .arg(&path)
            .output();
    let _ = std::fs::remove_file(path);
    match result {
        Ok(output) => Some((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("could not run Luau: {error}"),
    }
}

fn assert_equivalent(source: &str, transformed: &str) {
    let Some((source_ok, source_stdout, source_stderr)) = run_luau(source) else {
        eprintln!("skipping runtime differential: Luau binary unavailable");
        return;
    };
    assert!(source_ok, "source failed: {source_stderr}");
    let Some((output_ok, output_stdout, output_stderr)) = run_luau(transformed) else {
        unreachable!("Luau disappeared between differential runs")
    };
    assert!(
        output_ok,
        "transformed failed: {output_stderr}\n{transformed}"
    );
    assert_eq!(output_stdout, source_stdout, "runtime output differs");
}

const STRING_FIXTURE: &str = r#"
local a="nul:\000 quote:\" slash:\\ emoji:🙂"
local b=[=[
long
string]=]
local c='hex:\x41 decimal:\065 unicode:\u{1F680}'
print(#a, string.byte(a,5), a)
print(#b, b)
print(#c, c)
"#;

#[test]
fn every_split_mode_is_luau_equivalent_for_escaped_binary_and_utf8_strings() {
    for concatenation_type in [
        SplitConcatenationType::Strcat,
        SplitConcatenationType::Table,
        SplitConcatenationType::Custom,
    ] {
        for custom_function_type in [
            SplitCustomFunctionType::Global,
            SplitCustomFunctionType::Local,
            SplitCustomFunctionType::Inline,
        ] {
            let config = SplitStringsConfig {
                threshold: 1.0,
                min_length: 1,
                max_length: 4,
                concatenation_type,
                custom_function_type,
                custom_local_functions_count: 3,
            };
            let output = print(
                &SplitStrings::with_config(0x1234, config)
                    .unwrap()
                    .apply(parse(STRING_FIXTURE).unwrap()),
            );
            assert_equivalent(STRING_FIXTURE, &output);
        }
    }
}

#[test]
fn encrypted_shared_pool_is_luau_equivalent_and_deduplicates() {
    let source = format!("{STRING_FIXTURE}\nprint(a,a,a,c,c)");
    let transform_source = source.clone();
    let output = large_stack(move || {
        print(
            &SharedStringPool::with_config(
                0x9876,
                SharedStringPoolConfig {
                    inline_threshold: 0,
                },
            )
            .unwrap()
            .apply(parse(&transform_source).unwrap()),
        )
    });
    assert!(!output.contains("emoji"));
    assert!(!output.contains("unicode"));
    assert_equivalent(&source, &output);
}

#[test]
fn loop_strings_materialize_once_per_invocation_without_a_shared_plaintext_cache() {
    let source = "local function work(n) local total=0 for i=1,n do total=total+#'frame-owned-secret' end return total end print(work(5),work(8))";
    let output =
        large_stack(move || print(&SharedStringPool::new(93).apply(parse(source).unwrap())));
    assert_equivalent(source, &output);
    let instrumented = output.replace(
        "string.sub",
        "(function(...) decode_count=decode_count+1 return string.sub(...) end)",
    );
    let Some((ok, stdout, stderr)) = run_luau(&format!(
        "decode_count=0\n{instrumented}\nprint(decode_count)"
    )) else {
        return;
    };
    assert!(ok, "{stderr}");
    // One hoisted read per invocation; loop iterations reuse only a local.
    assert_eq!(stdout.lines().last(), Some("2"));
}

#[test]
fn encrypted_pool_uses_independent_function_domains() {
    let source = r#"
local function left()
 local value="domain-one-secret"
 return value,"shared-value","shared-value"
end
local function right()
 return "domain-two-secret","shared-value"
end
print(left(),left())
print(right(),right())
"#;
    let output = large_stack(move || {
        print(
            &SharedStringPool::with_config(
                0x51_71_91,
                SharedStringPoolConfig {
                    inline_threshold: 0,
                },
            )
            .unwrap()
            .apply(parse(source).unwrap()),
        )
    });
    assert!(!output.contains("domain-one-secret"));
    assert!(!output.contains("domain-two-secret"));
    assert!(!output.contains("shared-value"));
    assert_equivalent(source, &output);
    let instrumented = output.replace(
        "string.sub",
        "(function(...) decode_count=decode_count+1 return string.sub(...) end)",
    );
    assert_ne!(instrumented, output, "decoder alias must be instrumentable");
    let harness =
        format!("local decode_count=0\n{instrumented}\nprint('DECODE_COUNT',decode_count)\n");
    let Some((ok, stdout, stderr)) = run_luau(&harness) else {
        eprintln!("skipping lazy-cache runtime check: Luau binary unavailable");
        return;
    };
    assert!(ok, "lazy-cache harness failed: {stderr}\n{harness}");
    let normalized = stdout.replace("\r\n", "\n");
    let materializations: usize = normalized
        .lines()
        .find_map(|line| line.strip_prefix("DECODE_COUNT\t"))
        .unwrap()
        .parse()
        .unwrap();
    // Six reads from left and four from right, with no persistent plaintext
    // memoization even for duplicate literals inside one invocation.
    assert_eq!(
        materializations, 10,
        "every actual access must authenticate: {stdout}"
    );
}

#[test]
fn large_cold_domains_preserve_first_use_repeats_and_coroutine_interleaving() {
    let mut source = String::from("local functions={}\n");
    for i in 1..=300 {
        source.push_str(&format!("functions[{i}]=function() return 'cold literal number {i}: 🙂' end\n"));
    }
    source.push_str(r#"
local thread=coroutine.create(function()
 local first=functions[1]() coroutine.yield(functions[300]())
 return first,functions[1](),functions[300]()
end)
print(coroutine.resume(thread))
print(functions[150]())
print(coroutine.resume(thread))
local total=0
for pass=1,2 do for i=1,#functions do total=total+#functions[i]() end end
print(total)
"#);
    let input=source.clone();
    let output=large_stack(move || print(&SharedStringPool::new(77491).apply(parse(&input).unwrap())));
    assert!(!output.contains("cold literal number"));
    assert_equivalent(&source,&output);
}

#[test]
fn constant_array_rotation_encoding_wrappers_and_scalars_are_luau_equivalent() {
    let source = r#"
local function f()
 local text="constant-array-repeated-value"
 return text,"constant-array-repeated-value",123456,123456,true,true,true,true,true,true
end
print(f())
"#;
    for encoding in [ConstantArrayEncoding::None, ConstantArrayEncoding::Base64] {
        let config = ConstantArrayConfig {
            threshold: 1.0,
            strings_only: false,
            shuffle: true,
            rotate: true,
            local_wrapper_threshold: 1.0,
            local_wrapper_count: 3,
            local_wrapper_arg_count: 5,
            max_wrapper_offset: 257,
            encoding,
        };
        let output = large_stack(move || {
            print(
                &ConstantArray::with_config(0x5555, config)
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        });
        assert_equivalent(source, &output);
    }
}

#[test]
fn proxify_handles_closures_recursion_mutation_loops_tables_and_methods() {
    let source = r#"
local left,right=2,3
local function pair() return 10,11 end
local first,second=pair()
local captured=left
local function recursive(n)
 if n==0 then return captured end
 return recursive(n-1)+1
end
local total=0
for i=1,4 do local per=i*2 total=total+per end
for k,v in ipairs({4,5}) do local nested=v+k total=total+nested end
local object={value=7}
function object:get(extra) return self.value+extra end
left,right=right,left
print(left,right,first,second,total,recursive(3),object:get(2))
"#;
    for literal_type in [
        ProxifyLiteralType::Dictionary,
        ProxifyLiteralType::Number,
        ProxifyLiteralType::String,
        ProxifyLiteralType::Any,
    ] {
        let output = print(
            &ProxifyLocals::with_config(0xabcd, ProxifyLocalsConfig { literal_type })
                .unwrap()
                .apply(parse(source).unwrap()),
        );
        assert_equivalent(source, &output);
    }
}

#[test]
fn skip_markers_survive_proxy_composition_then_minify_away() {
    let source = "local customer=7 customer=customer+1 print('customer',customer)";
    let _scope = luaris_ast::provenance::build_scope(source);
    let guarded = AntiTamper::new(0x7777).apply(parse(source).unwrap());
    let (skip_begin, skip_end) = skip_proxify_markers();
    let marked = print(&guarded);
    assert_eq!(marked.matches(&skip_begin).count(), 1);
    assert_eq!(marked.matches(&skip_end).count(), 1);
    let proxied = ProxifyLocals.apply(guarded);
    let output = print(&Minify.apply(proxied));
    assert!(!output.contains(&skip_begin));
    assert!(!output.contains(&skip_end));
    assert_equivalent(source, &output);
}
