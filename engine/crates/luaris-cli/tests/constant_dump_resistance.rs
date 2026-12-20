//! Regression guard for constant-dump resistance.
//!
//! Audit (2026-09-12): at every real protection tier the engine seals string
//! constants (no plaintext, no base64) and numeric constants (medium and up),
//! reconstructing them only at runtime through the keyed VM/string codec. This
//! locks that in so a future pass change cannot silently reintroduce a
//! statically-dumpable constant table. It does NOT cover the universal
//! runtime-hook vector (a host that runs the code can observe decoded values);
//! that is raised further by anti-tamper + runtime-derived keys, tracked
//! separately in the Luraph ledger.

use std::io::Write;
use std::process::{Command, Stdio};

const SECRET: &str = "PEALZ_SECRET_CONSTANT_12345";
// base64(SECRET) — the constant-array encoding form must not leak either.
const SECRET_B64: &str = "UEVBTFpfU0VDUkVUX0NPTlNUQU5UXzEyMzQ1";
const MAGIC: &str = "133713371337";

#[test]
fn braced_keys_and_luaris_number_alias_do_not_fall_back_to_plaintext() {
    let key = "0123456789abcdef".repeat(4);
    let request = serde_json::json!({
        "protocolVersion": 2,
        "source": format!("return LUARIS_ENCSTR(\"{SECRET}\",\"{{{key}}}\",getKey()), LUARIS_ENCBUF(\"{SECRET}\",\"{{{key}}}\",getKey()), LUARIS_ENCNUM({MAGIC},\"{{{key}}}\",getKey())"),
        "config": {"target":"LuaU", "seed":"42", "steps":[]},
        "build": {
            "outputMode":"core", "sourceOptimization":"off", "autoJitMacros":false,
            "autoInlineSmallHelpers":false, "keyId":"test", "buildId":"test",
            "enableChecksum":true, "hardcodeGlobals":false, "fragmentLongStrings":false,
            "swizzleLookups":false, "silentLaunch":true, "branding":false,
            "externalCompatibility":true, "guardEnvironment":false,
            "antiExecutorStrength":"medium", "cleanupKey":null, "needsBit32":false,
            "bloat":false, "bloatDensity":"high", "bloatProfile":"mixed",
            "decoyFacade":false, "loaderLayers":0, "allowLuauUnderscores":false
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_luaris"))
        .arg("--json-stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serde_json::to_writer(child.stdin.take().unwrap(), &request).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["ok"], true, "{response}");
    let source = response["output"].as_str().unwrap();
    for secret in [SECRET, MAGIC, key.as_str()] {
        assert!(!source.contains(secret), "keyed macro leaked {secret}");
    }
}

fn obfuscate(source: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_luaris"))
        .args(["--seed", "42"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn luaris");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(source.as_bytes())
        .expect("write source");
    let out = child.wait_with_output().expect("wait luaris");
    assert!(
        out.status.success(),
        "luaris failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8 output")
}

#[test]
fn expanded_loop_indices_and_body_constants_remain_protected() {
    let source = format!("for i=13371337,13371339 do LUARIS_ATTRIBUTES(UNROLL()) print(i,\"{SECRET}\",{MAGIC}) end\n");
    let expanded = luaris_passes::macros::apply_macros(
        &source,
        &luaris_passes::macros::MacroOptions {
            cleanup_key: None,
            version: None,
            lua51: false,
        },
    )
    .unwrap();
    assert!(!expanded.contains("for i="));
    let output = obfuscate(&expanded);
    for literal in [SECRET, MAGIC, "13371337", "13371338", "13371339"] {
        assert!(!output.contains(literal), "unrolled loop leaked {literal}");
    }
}

#[test]
fn native_vm_exclusions_keep_string_and_large_number_protection() {
    let source = format!("local hot=NO_VM(function() local secret=\"{SECRET}\" local value={MAGIC} return secret,value end)\nreturn hot()\n");
    let output = obfuscate(&source);
    assert!(!output.contains(SECRET), "NO_VM leaked a native string");
    assert!(
        !output.contains(MAGIC),
        "NO_VM leaked a native large integer"
    );
}

#[test]
fn strings_are_not_statically_dumpable() {
    let source = format!("local s = \"{SECRET}\"\nlocal n = {MAGIC}\nreturn s, n\n");
    let out = obfuscate(&source);
    assert!(!out.contains(SECRET), "plaintext string constant leaked into output");
    assert!(!out.contains(SECRET_B64), "base64-encoded string constant leaked into output");
}

#[test]
fn numbers_are_not_statically_dumpable() {
    // Instruction operands and literals must be sealed so they are not liftable.
    let source = format!("local n = {MAGIC}\nreturn n\n");
    let out = obfuscate(&source);
    assert!(!out.contains(MAGIC), "raw numeric constant leaked into output");
}

#[test]
fn large_integers_of_every_shape_are_not_statically_dumpable() {
    // Regression for the additive/multiplicative decomposition bottoming out on
    // a large plaintext remainder. Covers positive, negative, hex, and the
    // 2^51 boundary, declared together (the multi-value shape that previously
    // leaked the later constants when the recursive split hit its depth limit).
    let leaks = [
        "133713371337",     // large positive
        "98765432109",      // magnitude of the negative literal below
        "244837814094590",  // 0xDEADBEEFCAFE decoded
        "2251799813685248", // 2^51 boundary
    ];
    let source = "local a = 133713371337\n\
                  local b = -98765432109\n\
                  local c = 0xDEADBEEFCAFE\n\
                  local d = 2251799813685248\n\
                  return a + (-b) - c + d\n";
    let out = obfuscate(source);
    for lit in leaks {
        assert!(
            !out.contains(lit),
            "large integer {lit} leaked as a plaintext literal"
        );
    }
}
