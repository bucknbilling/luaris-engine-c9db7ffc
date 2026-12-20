//! Runtime compiler and decoded-payload attestations used by every Rust-owned
//! payload/loader shell.
//!
//! These guards intentionally run before decoded customer source reaches
//! `loadstring`: a Lua-level dumper must not get the plaintext as an argument.

/// An independently protected precheck program whose result participates in
/// the main VM's wire-decoding key. Owned by the native build orchestration;
/// this is not a public request field or a caller-supplied expected-key bypass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoaderKey {
    pub protected_source: String,
    pub expected: u64,
}

#[derive(Clone, Debug)]
pub struct LoaderGuardConfig<'a> {
    pub load_var: &'a str,
    pub guard_var: &'a str,
    pub fail_var: &'a str,
    pub nonce: u32,
    pub fail_code: Option<i64>,
    pub compatibility_mode: bool,
}

#[derive(Clone, Debug)]
pub struct PayloadIntegrityConfig<'a> {
    pub source_var: &'a str,
    pub fail_var: &'a str,
    pub payload: &'a str,
    pub nonce: u32,
    pub allow_trailing_spaces: bool,
}

fn lua_identifier<'a>(value: &'a str, field: &str) -> Result<&'a str, String> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(format!("invalid Lua identifier for {field}"));
    };
    if !(first == '_' || first.is_ascii_alphabetic())
        || !chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
    {
        return Err(format!("invalid Lua identifier for {field}"));
    }
    Ok(value)
}

fn mix32(value: u32) -> u32 {
    let mut x = value.wrapping_add(0x9e37_79b9);
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^ (x >> 16)
}

fn shifted_byte_string(value: &str, key: u32) -> String {
    value
        .as_bytes()
        .iter()
        .map(|byte| format!("\\{}", (u32::from(*byte) + key) % 256))
        .collect()
}

/// Bind decoded bytes to this build before they reach the runtime compiler.
pub fn emit_payload_integrity(config: &PayloadIntegrityConfig<'_>) -> Result<Vec<String>, String> {
    let source = lua_identifier(config.source_var, "source_var")?;
    let fail = lua_identifier(config.fail_var, "fail_var")?;
    let initial = 1 + (mix32(config.nonce ^ 0x6a09_e667) % 1_000_003);
    let multiplier = 131 + (mix32(config.nonce ^ 0xbb67_ae85) % 97);
    let stride = 7 + (mix32(config.nonce ^ 0x3c6e_f372) % 89);
    let modulus = 2_147_483_629_u64;
    let bytes = config.payload.as_bytes();
    let mut expected = u64::from(initial);
    for (index, byte) in bytes.iter().enumerate() {
        expected = (expected * u64::from(multiplier)
            + u64::from(*byte)
            + ((index as u64 + 1) % u64::from(stride)))
            % modulus;
    }
    let length_check = if config.allow_trailing_spaces {
        format!("#{source}<{}", bytes.len())
    } else {
        format!("#{source}~={}", bytes.len())
    };
    let tail_check = if config.allow_trailing_spaces {
        format!(
            ";for i={},#{source} do if {source}:byte(i)~=32 then {fail}()end end",
            bytes.len() + 1
        )
    } else {
        String::new()
    };
    // Combine two iterations of the same polynomial, with no sampled bytes or
    // different digest. The largest intermediate is below 2^47 (m <= 227),
    // hence exact in Lua's doubles as well as integer-capable runtimes. Cyclic
    // position salts replace two modulo operations per pair with one lookup.
    let multiplier_squared = multiplier * multiplier;
    let pairs_end = bytes.len() - bytes.len() % 2;
    let last_byte = if bytes.len() % 2 == 1 {
        format!("h=(h*{multiplier}+byte({source},{})+p)%{modulus};", bytes.len())
    } else {
        String::new()
    };
    Ok(vec![format!(
        "do if {length_check} then {fail}()end;local h={initial};local byte=string.byte;local salts={{}};for p=0,{stride}-1 do salts[p]=p*{multiplier}+(p+1)%{stride} end;local p=1;for i=1,{pairs_end},2 do local a,b=byte({source},i,i+1);h=(h*{multiplier_squared}+a*{multiplier}+b+salts[p])%{modulus};p=p+2;if p>={stride} then p=p-{stride} end end;{last_byte}if h~={expected} then {fail}()end{tail_check} end;"
    )])
}

pub fn payload_loader(lexical: bool) -> &'static str {
    if lexical { "load" } else { "loadstring or load" }
}

/// Compile a decrypted loader layer. The chunk name is the running chunk's
/// own (LAYER_CHUNK_NAME_EXPR): without it Luau names the layer after its
/// first source bytes and every runtime error leaks a slice of decrypted code.
pub(crate) fn load_payload(loader: &str, source: &str, lexical: bool) -> String {
    let name = crate::util::LAYER_CHUNK_NAME_EXPR;
    if lexical {
        format!("{loader}({source},{name},'t',_ENV)")
    } else {
        format!("{loader}({source},{name})")
    }
}

pub(crate) fn inherit_lua51_environment(loaded: &str) -> String {
    format!("if type(getfenv)=='function' and type(setfenv)=='function' then setfenv({loaded},getfenv(1)) end;")
}

/// Emit nonce-derived compiler challenges and the configured closure checks.
pub fn emit_loader_guard(config: &LoaderGuardConfig<'_>) -> Result<Vec<String>, String> {
    let load = lua_identifier(config.load_var, "load_var")?;
    let guard = lua_identifier(config.guard_var, "guard_var")?;
    let fail = lua_identifier(config.fail_var, "fail_var")?;
    let nonce = config.nonce;
    let a = 1009 + (mix32(nonce ^ 0x1357_9bdf) % 8000);
    let b = 257 + (mix32(nonce ^ 0x2468_ace0) % 7000);
    let c = 31 + (mix32(nonce ^ 0xa5a5_a5a5) % 900);
    let arg = 17 + (mix32(nonce ^ 0x5a5a_5a5a) % 900);
    let modulus = 100_003 + (mix32(nonce ^ 0x3141_5926) % 800_000);
    let closure_expected = (arg * a + b) % modulus;
    let first_expected = a + b + c;
    let second_expected = (a * 3 + c) % 65_521;
    let source_a = format!("local a={a};local b={b};return a+b+{c},(a*3+{c})%65521");
    let source_b =
        format!("local a={a};local b={b};local m={modulus};return function(x)return (x*a+b)%m end");
    let key_a = 1 + (mix32(nonce ^ 0x1020_3040) % 127);
    let key_b = 1 + (mix32(nonce ^ 0x4030_2010) % 127);
    let encoded_a = shifted_byte_string(&source_a, key_a);
    let encoded_b = shifted_byte_string(&source_b, key_b);
    let fail_code = config
        .fail_code
        .unwrap_or_else(|| i64::from(70_000 + (mix32(nonce ^ 0xdead_beef) % 20_000)));
    let capability = format!(
        "local function {guard}(L)if type(L)~=\"function\"then return false end;local p=pcall;local c=string.char;local function d(s,k)local o={{}}for i=1,#s do o[i]=c((s:byte(i)-k)%256)end return table.concat(o)end;local o,f=p(L,d(\"{encoded_a}\",{key_a}));if not o or type(f)~=\"function\"then return false end;local q,x,y=p(f);if not q or x~={first_expected} or y~={second_expected} then return false end;o,f=p(L,d(\"{encoded_b}\",{key_b}));if not o or type(f)~=\"function\"then return false end;q,x=p(f);if not q or type(x)~=\"function\"then return false end;q,x=p(x,{arg});return q and x=={closure_expected} end;"
    );
    let mut lines = vec![
        format!("local function {fail}()error({fail_code},0)end;"),
        capability,
        format!("if not {guard}({load})then {fail}()end;"),
    ];
    if !config.compatibility_mode {
        // Luau has debug.info, not debug.getinfo/string.dump. Requiring two
        // negative observations left a transparent Lua compiler wrapper
        // undetected on that host. A successful, explicit Lua-origin result
        // is sufficient; unavailable or failing optional probes stay neutral.
        // Resolve iscclosure through the execution environment as executors
        // need not place their capabilities in _G.
        lines.push(format!(
            "do local s=false;local p=pcall;local L={load};local d=string and string.dump;if type(d)==\"function\"then local a,b=p(d,L);if a and type(b)==\"string\"then s=true end end;local dbg=debug;if type(dbg)==\"table\"then local gi=dbg.getinfo;if type(gi)==\"function\"then local a,i=p(gi,L,\"S\");if a and type(i)==\"table\"then local w=i.what;local src=i.source;if w==\"Lua\"or w==\"main\"or(w~=\"C\"and type(src)==\"string\"and src~=\"\"and src~=\"[C]\"and src~=\"=[C]\")then s=true end end end;local di=dbg.info;if type(di)==\"function\"then local a,src,line=p(di,L,\"sl\");if a and ((type(line)==\"number\"and line>=0)or(type(line)~=\"number\"and type(src)==\"string\"and src~=\"\"and src~=\"[C]\"and src~=\"=[C]\"))then s=true end end end;local ic=iscclosure;if type(ic)~=\"function\"then local z=_G;if type(z)==\"table\"then ic=z.iscclosure end end;if type(ic)==\"function\"then local a,c=p(ic,L);if a and c==false then s=true end end;if s then {fail}()end end;"
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_generated_identifiers() {
        let error = emit_loader_guard(&LoaderGuardConfig {
            load_var: "not-valid",
            guard_var: "g",
            fail_var: "f",
            nonce: 1,
            fail_code: None,
            compatibility_mode: false,
        })
        .unwrap_err();
        assert!(error.contains("load_var"));
    }

    #[test]
    fn compatibility_keeps_capability_probe_but_skips_origin_battery() {
        let lines = emit_loader_guard(&LoaderGuardConfig {
            load_var: "loader",
            guard_var: "guard",
            fail_var: "fail",
            nonce: 42,
            fail_code: None,
            compatibility_mode: true,
        })
        .unwrap();
        let output = lines.join("");
        assert!(output.contains("local function guard"));
        assert_eq!(output.matches("p(L,d(").count(), 2);
        assert!(!output.contains("return function(x)"));
        assert!(!output.contains("string.dump"));
    }

    #[test]
    fn compiler_origin_rejects_lua_dumpers_before_payload_compilation() {
        use std::process::Command;
        let guard = |compatibility_mode| {
            emit_loader_guard(&LoaderGuardConfig {
                load_var: "loader",
                guard_var: "guard",
                fail_var: "fail",
                nonce: 42,
                fail_code: Some(78901),
                compatibility_mode,
            })
            .unwrap()
            .join("")
        };
        let strict = guard(false);
        let compatible = guard(true);
        let harness = format!(
            r#"
local native=loadstring or load
local nativeDebug=debug
local nativeString=string
local payload='return "CUSTOMER_PAYLOAD"'
local function attempt(loader,debug,iscclosure,string,compatible)
 local _G={{}}
 local function run()
  if compatible then {compatible} else {strict} end
  return assert(loader(payload))()
 end
 return pcall(run)
end
assert(attempt(native,nativeDebug,nil,nativeString,false))
local seen={{}}
local function spy(source)
 seen[#seen+1]=source
 return native(source)
end
local function rejects(dbg,ic,strings)
 seen={{}}
 local ok,err=attempt(spy,dbg,ic,strings,false)
 assert(not ok and err==78901,tostring(err))
 assert(#seen==2,'compiler challenges missing')
 for _,source in ipairs(seen) do assert(source~=payload,'plaintext reached dumper') end
end
rejects(nativeDebug,nil,nativeString)
-- Each individual supported origin API must close the boundary. Luau has
-- info, Lua has getinfo/dump, and executor iscclosure lives outside _G.
if nativeDebug.info then rejects({{info=nativeDebug.info}},nil,{{char=string.char}}) end
if nativeDebug.getinfo then rejects({{getinfo=nativeDebug.getinfo}},nil,{{char=string.char}}) end
if nativeString.dump then rejects({{}},nil,nativeString) end
rejects({{}},function() return false end,{{char=string.char}})
if nativeDebug.info then
 -- A chosen chunk name can impersonate the C source marker; the function's
 -- definition line still identifies this as a Lua wrapper.
 local disguised=assert(native('return function(compiler) return function(source) return compiler(source) end end','=[C]'))()(native)
 local ok,err=attempt(disguised,{{info=nativeDebug.info}},nil,{{char=string.char}},false)
 assert(not ok and err==78901,'C-named Lua wrapper escaped origin guard')
end
assert(attempt(spy,nativeDebug,function() return false end,nativeString,true))
assert(seen[#seen]==payload,'compatibility wrapper did not receive payload')
-- Restricted hosts can omit or throw from optional probes. Neither absence
-- nor malformed results is affirmative evidence of a Lua compiler wrapper.
local function unavailable() error('unavailable') end
assert(attempt(native,{{info=unavailable,getinfo=unavailable}},unavailable,{{char=string.char,dump=unavailable}},false))
assert(attempt(native,{{}},nil,{{char=string.char}},false))
-- An explicit native classification can carry an executor-specific source
-- label; source spelling is only the fallback when classification is absent.
assert(attempt(native,{{info=function() return 'executor-native',-1 end,getinfo=function() return {{what='C',source='executor-native'}} end}},function() return true end,{{char=string.char}},false))
assert(attempt(native,{{info=function() return nil end,getinfo=function() return nil end}},function() return nil end,{{char=string.char,dump=function() return nil end}},false))
print('COMPILER_ORIGIN_OK')
"#
        );
        let path = std::env::temp_dir().join(format!(
            "luaris-compiler-origin-{}.lua",
            std::process::id()
        ));
        std::fs::write(&path, harness).unwrap();
        for runtime in ["luau", "lua"] {
            let result = Command::new(runtime)
                .arg(&path)
                .output()
                .expect("run compiler origin regression");
            assert!(
                result.status.success(),
                "{runtime}: {}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(String::from_utf8_lossy(&result.stdout).contains("COMPILER_ORIGIN_OK"));
        }
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn strict_transport_shells_block_forwarding_dumpers() {
        use crate::multi_loader::{wrap_in_loader_chain, wrap_packed_in_loader_chain, MultiLoaderOptions};
        use crate::payload_pack::{pack_payload, PayloadPackOptions};
        let payload = format!("local total=0;{}return total", "total=total+1;".repeat(8000));
        let options = MultiLoaderOptions { seed: 891, layers: 3, external_compatibility: false, ..Default::default() };
        let basic = wrap_in_loader_chain(&payload, options).unwrap();
        let dense = wrap_packed_in_loader_chain(&payload, options).unwrap();
        let packed = pack_payload(&payload, Some(891), PayloadPackOptions::default()).unwrap();
        assert!(dense.packed && packed.packed, "fixture must exercise both packed transports");
        for (name, code) in [("basic", basic), ("dense", dense.code), ("payload", packed.code)] {
            let harness = format!(r#"
local native=loadstring
local calls=0
local function spy(source) calls=calls+1 return native(source) end
local function execute(loadstring,...)
 {code}
end
assert(execute(native)==8000)
local ok=pcall(execute,spy)
assert(not ok,'forwarding dumper accepted')
assert(calls==2,'customer plaintext reached forwarding dumper')
print('STRICT_TRANSPORT_OK')
"#);
            let path = std::env::temp_dir().join(format!("luaris-strict-{name}-{}.luau",std::process::id()));
            std::fs::write(&path,harness).unwrap();
            let result = std::process::Command::new("luau").arg(&path).output().expect("run strict transport regression");
            let _ = std::fs::remove_file(path);
            assert!(result.status.success(),"{name}: {}{}",String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
            assert!(String::from_utf8_lossy(&result.stdout).contains("STRICT_TRANSPORT_OK"));
        }
    }

    #[test]
    fn payload_integrity_binds_length_and_bytes() {
        let output = emit_payload_integrity(&PayloadIntegrityConfig {
            source_var: "source",
            fail_var: "fail",
            payload: "hello\0world",
            nonce: 7,
            allow_trailing_spaces: false,
        })
        .unwrap()
        .join("");
        assert!(output.contains("#source~=11"));
        assert!(output.contains("byte(source,i,i+1)"));
    }

    #[test]
    fn paired_integrity_matches_original_digest_and_rejects_changes() {
        use std::process::Command;
        let mut harness = String::new();
        for nonce in [0, 1, 7, 42, 255, u32::MAX] {
            for length in [0, 1, 2, 3, 7, 8, 13, 127, 255, 1000] {
                let payload: String = (0..length).map(|i| char::from((i % 127) as u8)).collect();
                for trailing in [false, true] {
                    let code = emit_payload_integrity(&PayloadIntegrityConfig {
                        source_var: "source", fail_var: "fail", payload: &payload,
                        nonce, allow_trailing_spaces: trailing,
                    }).unwrap().join("");
                    let literal = payload.bytes().map(|b| format!("\\{b:03}")).collect::<String>();
                    harness.push_str(&format!(r#"do
local function fail() error('integrity',0) end
local function verify(source) {code} return true end
local original="{literal}"
assert(verify(original))
assert(pcall(verify,original..' ')=={trailing})
assert(not pcall(verify,original..'x'))
if #original>0 then
 assert(not pcall(verify,string.sub(original,1,#original-1)))
 for i=1,#original do
  local changed=string.sub(original,1,i-1)..string.char((string.byte(original,i)+1)%256)..string.sub(original,i+1)
  assert(not pcall(verify,changed))
 end
end
end
"#));
                }
            }
        }
        harness.push_str("print('PAIRED_INTEGRITY_OK')");
        let path = std::env::temp_dir().join(format!("luaris-paired-integrity-{}.luau", std::process::id()));
        std::fs::write(&path, harness).unwrap();
        let result = Command::new("luau").arg(&path).output().expect("run Luau integrity parity");
        let _ = std::fs::remove_file(path);
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert!(String::from_utf8_lossy(&result.stdout).contains("PAIRED_INTEGRITY_OK"));
    }
}
