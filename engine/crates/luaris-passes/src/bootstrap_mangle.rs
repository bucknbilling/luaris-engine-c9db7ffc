//! Scope-correct local renaming for generated loader/bootstrap source.
//!
//! Hand-written decoder shells otherwise expose a stable set of locals across
//! every build.  This module parses the shell with `full_moon`, delegates
//! lexical resolution to the same coverage-checked resolver as the core rename
//! pass, and rewrites only identifier token offsets.  Globals, table keys,
//! member names, strings, comments, and labels therefore remain untouched.

use crate::scope;

// The loader has an independent payload bound; reject an oversized direct
// caller before allocating a parser tree.
const MAX_BOOTSTRAP_BYTES: usize = 96 * 1024 * 1024;

/// Rename every confidently resolved local in generated Lua/Luau source.
///
/// Invalid generated source fails the build rather than weakening the selected
/// transformation or emitting a partial lexical rewrite.
pub fn mangle_bootstrap_locals(seed: u64, code: &str) -> String {
    assert!(
        code.len() <= MAX_BOOTSTRAP_BYTES,
        "generated bootstrap exceeds parser bound"
    );
    let ast = luaris_ast::parse(code).expect("generated bootstrap must parse before renaming");
    let resolved = scope::resolve(&ast, seed ^ 0x6a09_e667_f3bc_c909);
    if resolved.is_empty() {
        return code.to_owned();
    }

    // The resolver already chooses seeded shortest-available names. Do not
    // expand them into long confusable identifiers in the final loader shell.
    let output = luaris_ast::print(&scope::rewrite_offsets(ast, &resolved));
    luaris_ast::parse(&output).expect("renamed bootstrap must parse");
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loader_locals_use_short_identifiers() {
        let output = mangle_bootstrap_locals(77, "local longLoaderValue=12 return longLoaderValue");
        let ast = luaris_ast::parse(&output).unwrap();
        let names = scope::all_identifier_texts(&ast);
        assert_eq!(names.len(), 1);
        assert!(names.iter().all(|name| name.len() == 1), "{output}");
    }
    use std::{
        fs,
        path::PathBuf,
        process::{Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
    };

    const SAMPLE: &str = r#"
local function dec(s, key)
  local out, on = {}, 0
  local char = string.char
  for i = 1, #s do
    local b = s:byte(i)
    local v = math.floor((b + key) % 256)
    on = on + 1
    out[on] = char(v)
  end
  return table.concat(out)
end
local msg = "hello world local for end"
print("LUARIS_RESULT:" .. dec("abc", 3) .. "|" .. msg)
"#;

    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn execute_with_luau(source: &str) -> Option<String> {
        let probe = Command::new("luau")
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if probe.is_err() {
            return None;
        }
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let mut path: PathBuf = std::env::temp_dir();
        path.push(format!("luaris-bootstrap-{}-{id}.luau", std::process::id()));
        fs::write(&path, source).expect("write temporary Luau program");
        let result = Command::new("luau")
            .arg(&path)
            .output()
            .expect("execute temporary Luau program");
        let _ = fs::remove_file(path);
        assert!(
            result.status.success(),
            "Luau failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Some(String::from_utf8_lossy(&result.stdout).trim().to_owned())
    }

    #[test]
    fn preserves_behavior_and_disguises_declared_locals() {
        let mangled = mangle_bootstrap_locals(1, SAMPLE);
        assert!(!mangled.contains("local function dec"));
        assert!(!mangled.contains("local out, on"));
        assert_eq!(execute_with_luau(&mangled), execute_with_luau(SAMPLE));
    }

    #[test]
    fn leaves_globals_fields_keys_and_strings_untouched() {
        let source = r#"
x = 7
local x = 3
local record = { x = x }
print("LUARIS_RESULT:" .. tostring(_G.x) .. "|" .. tostring(record.x))
"#;
        let mangled = mangle_bootstrap_locals(4, source);
        assert!(mangled.contains("x = 7"));
        assert!(
            mangled.contains("x ="),
            "record key must survive: {mangled}"
        );
        assert!(mangled.contains("record.x") || mangled.contains(".x"));
        assert_eq!(execute_with_luau(&mangled), execute_with_luau(source));
    }

    #[test]
    fn preserves_member_names_and_string_contents() {
        let mangled = mangle_bootstrap_locals(3, SAMPLE);
        assert!(mangled.contains("string.char"));
        assert!(mangled.contains(":byte("));
        assert!(mangled.contains("math.floor"));
        assert!(mangled.contains("table.concat"));
        assert!(mangled.contains("\"hello world local for end\""));
    }

    #[test]
    fn local_free_source_is_unchanged() {
        assert_eq!(mangle_bootstrap_locals(4, "print('ok')"), "print('ok')");
    }

    #[test]
    #[should_panic(expected = "generated bootstrap must parse")]
    fn invalid_generated_source_fails_closed() {
        mangle_bootstrap_locals(4, "local value =");
    }

    #[test]
    fn seed_is_deterministic_and_polymorphic() {
        let first = mangle_bootstrap_locals(5, SAMPLE);
        assert_eq!(first, mangle_bootstrap_locals(5, SAMPLE));
        assert_ne!(first, mangle_bootstrap_locals(6, SAMPLE));
    }

    #[test]
    fn reparses_and_executes_across_many_seeds() {
        let expected = execute_with_luau(SAMPLE);
        for seed in 1..=64 {
            let mangled = mangle_bootstrap_locals(seed, SAMPLE);
            assert!(luaris_ast::parse(&mangled).is_ok(), "seed {seed}");
            assert_eq!(execute_with_luau(&mangled), expected, "seed {seed}");
        }
    }
}
