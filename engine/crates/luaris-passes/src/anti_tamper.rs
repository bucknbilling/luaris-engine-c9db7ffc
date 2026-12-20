//! AntiTamper: deterministic per-build integrity and anti-emulation guards.
//!
//! The emitted Luau performs independent canary, arithmetic, protected-call,
//! and rolling-hash checks before customer code starts. Its optional runtime
//! battery is capability-gated: missing Roblox/executor APIs are a clean skip;
//! only behavior that contradicts genuine Luau/Roblox semantics adds strikes.

use luaris_ast::{parse, print, Transform};
use full_moon::ast::Ast;

use crate::rename::Rename;
use crate::rng::Rng;

pub const SKIP_PROXIFY_BEGIN: &str = "-- LUARIS_SKIP_PROXIFY_BEGIN";
pub const SKIP_PROXIFY_END: &str = "-- LUARIS_SKIP_PROXIFY_END";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AntiTamperConfig {
    /// Emit the capability-gated anti-emulator/dumper battery.
    pub runtime_guard: bool,
    /// Legacy option retained for configuration compatibility. The old engine
    /// also ignored it; exposing debug internals would make protection weaker.
    pub use_debug: bool,
}

impl Default for AntiTamperConfig {
    fn default() -> Self {
        Self {
            runtime_guard: true,
            use_debug: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AntiTamper {
    pub seed: u64,
    pub config: AntiTamperConfig,
}

impl AntiTamper {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: AntiTamperConfig::default(),
        }
    }

    pub fn with_config(seed: u64, config: AntiTamperConfig) -> Self {
        Self { seed, config }
    }

    /// Render the guard independently so configuration and adversarial tests
    /// can exercise it without running the rest of the obfuscation pipeline.
    pub fn render_prelude(&self) -> String {
        let mut rng = Rng::new(self.seed ^ 0xA771_AA55_5EED_19C3);
        let canary_len = 8 + (rng.next() % 9) as usize;
        let canary = random_lowercase(&mut rng, canary_len);

        let mut positions: Vec<usize> = (1..=canary_len).collect();
        rng.shuffle(&mut positions);
        positions.truncate(4.min(canary_len));
        positions.sort_unstable();
        let byte_checks = positions
            .iter()
            .map(|position| {
                let byte = canary.as_bytes()[position - 1];
                format!("byte_fn(canary,{position})~={byte}")
            })
            .collect::<Vec<_>>()
            .join(" or ");

        let check_a = 1_000 + rng.next() % 99_000;
        let check_b = 1_000 + rng.next() % 99_000;
        let opaque_a = 3 + rng.next() % 78;
        let opaque_result = opaque_a * opaque_a + opaque_a;
        let magic = 100 + rng.next() % 999_900;
        let loop_n = 3 + rng.next() % 5;
        let loop_target = loop_n * (loop_n + 1) / 2;
        let hash_seed = 1 + rng.next() % (1 << 20);
        let mut expected_hash = hash_seed;
        for byte in canary.bytes() {
            expected_hash = (expected_hash * 33 + u64::from(byte)) % 65_521;
        }
        let mut hash_chain = String::new();
        let chain_steps = 4 + rng.next() % 5;
        for _ in 0..chain_steps {
            let operand = 1 + rng.next() % 255;
            if rng.next() & 1 == 0 {
                expected_hash = (expected_hash + operand) % 65_536;
                hash_chain.push_str(&format!("hash=(hash+{operand})%65536\n"));
            } else {
                let factor = operand % 64 + 1;
                expected_hash = (expected_hash * factor) % 65_536;
                hash_chain.push_str(&format!("hash=(hash*{factor})%65536\n"));
            }
        }

        let fake_a = format!("__c{:x}", rng.next() & 0xFF_FFFF);
        let fake_b = format!("__c{:x}", rng.next() & 0xFF_FFFF);
        let fake_c = format!("__c{:x}", rng.next() & 0xFF_FFFF);
        let metatable_lock = random_lowercase(&mut rng, 8);

        let runtime_guard = if self.config.runtime_guard {
            RUNTIME_GUARD
                .replace("@FAKE_A@", &lua_string(&fake_a))
                .replace("@FAKE_B@", &lua_string(&fake_b))
                .replace("@FAKE_C@", &lua_string(&fake_c))
        } else {
            String::new()
        };

        let source = TEMPLATE
            .replace("@CANARY@", &lua_string(&canary))
            .replace("@CANARY_LEN@", &canary_len.to_string())
            .replace("@BYTE_CHECKS@", &byte_checks)
            .replace("@CHECK_A@", &check_a.to_string())
            .replace("@CHECK_B@", &check_b.to_string())
            .replace("@CHECK_SUM@", &(check_a + check_b).to_string())
            .replace("@OPAQUE_A@", &opaque_a.to_string())
            .replace("@OPAQUE_RESULT@", &opaque_result.to_string())
            .replace("@MAGIC@", &magic.to_string())
            .replace("@LOOP_N@", &loop_n.to_string())
            .replace("@LOOP_TARGET@", &loop_target.to_string())
            .replace("@HASH_SEED@", &hash_seed.to_string())
            .replace("@HASH_CHAIN@", &hash_chain)
            .replace("@HASH_EXPECTED@", &expected_hash.to_string())
            .replace("@RUNTIME_GUARD@", &runtime_guard)
            .replace("@METATABLE_LOCK@", &lua_string(&metatable_lock));

        // The template uses readable names so policy stays auditable in Rust.
        // A separate seeded rename makes the emitted surface polymorphic.
        let parsed = parse(&source).expect("internal AntiTamper template must parse");
        print(
            &Rename {
                seed: self.seed ^ 0xA771_5EED,
            }
            .apply(parsed),
        )
    }
}

impl Default for AntiTamper {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Transform for AntiTamper {
    fn name(&self) -> &'static str {
        "anti_tamper"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let (skip_begin, skip_end) = crate::proxify_locals::skip_proxify_markers();
        // Splice the guard ahead of the body instead of printing and reparsing
        // the whole (multi-megabyte) tree. The SKIP_PROXIFY_END marker rides the
        // guard's final line (trailing trivia of a real statement, not the eof)
        // so the statement-only splice keeps it. update_positions then renumbers
        // token offsets exactly as a reparse would, so the offset-keyed proxify
        // and omit-restore passes downstream are byte-for-byte unaffected.
        crate::util::prepend_chunk_prelude(
            ast,
            &format!(
                "{skip_begin}\n{}  {skip_end}\n",
                self.render_prelude().trim_end()
            ),
        )
        .update_positions()
    }
}

fn random_lowercase(rng: &mut Rng, len: usize) -> String {
    (0..len)
        .map(|_| (b'a' + (rng.next() % 26) as u8) as char)
        .collect()
}

fn lua_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for byte in value.bytes() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
    out.push('"');
    out
}

const TEMPLATE: &str = r#"
do
 local valid=true
 local type_fn=type
 local pcall_fn=pcall
 local byte_fn=string.byte
 local len_fn=string.len
 local floor_fn=math.floor
 local error_fn=error
 local function fail() return error_fn(nil,0) end
 if type_fn(pcall_fn)~="function" or type_fn(byte_fn)~="function" or type_fn(len_fn)~="function" or type_fn(floor_fn)~="function" then valid=false end
 local canary=@CANARY@
 if len_fn(canary)~=@CANARY_LEN@ or @BYTE_CHECKS@ then valid=false end
 local sum=@CHECK_A@+@CHECK_B@
 local opaque=@OPAQUE_A@
 local opaque_value=opaque*opaque+opaque
 if sum~=@CHECK_SUM@ or opaque_value~=@OPAQUE_RESULT@ then valid=false end
 local call_ok,call_value=pcall_fn(function() return @MAGIC@ end)
 if not call_ok or call_value~=@MAGIC@ then valid=false end
 local tick_ok,tick_value=pcall_fn(function() return tick() end)
 if tick_ok and type_fn(tick_value)~="number" then valid=false end
 local accum=0
 for loop_i=1,@LOOP_N@ do accum=accum+loop_i end
 local hash=@HASH_SEED@
 for hash_i=1,len_fn(canary) do hash=(hash*33+byte_fn(canary,hash_i))%65521 end
 @HASH_CHAIN@
 if accum~=@LOOP_TARGET@ or hash~=@HASH_EXPECTED@ then valid=false end
 @RUNTIME_GUARD@
 if not valid then fail() end
 local sentinel=setmetatable({}, {__tostring=function() if not valid then fail() end return "" end,__metatable=@METATABLE_LOCK@})
end
"#;

const RUNTIME_GUARD: &str = r#"
 local strikes=0
 local rawget_fn=rawget
 local loader=loadstring or load
 local game_ref=nil
 local workspace_ref=nil
 local debug_ref=nil
 pcall_fn(function() game_ref=game end)
 pcall_fn(function() workspace_ref=workspace end)
 pcall_fn(function() debug_ref=debug end)

 -- Lune signature: only the Lune standalone runtime resolves the @lune/*
 -- aliases. Real Roblox/executor require() errors on a string path, so two
 -- distinct aliases both returning tables is an unambiguous dumper/emulator
 -- (e.g. Aspect env-logger, which runs under Lune). Fail hard, not a strike.
 if type_fn(require)=="function" then
  local lune_a,lune_mod_a=pcall_fn(require,"@lune/process")
  local lune_b,lune_mod_b=pcall_fn(require,"@lune/fs")
  if lune_a and lune_b and type_fn(lune_mod_a)=="table" and type_fn(lune_mod_b)=="table" then valid=false end
 end

 if type_fn(debug_ref)=="table" then
  local gethook_fn=rawget_fn(debug_ref,"gethook")
  if type_fn(gethook_fn)=="function" then
   local hook_ok,hook_value=pcall_fn(gethook_fn)
   if hook_ok and hook_value~=nil then strikes=strikes+2 end
  end
 end

 if game_ref~=nil then
  local fake_game_ok=pcall_fn(function() return game_ref[@FAKE_A@](game_ref) end)
  if fake_game_ok then strikes=strikes+1 end
  if workspace_ref~=nil then
   local fake_workspace_ok=pcall_fn(function() return workspace_ref[@FAKE_B@](workspace_ref) end)
   if fake_workspace_ok then strikes=strikes+1 end
   local child_ok,child=pcall_fn(function() return workspace_ref:FindFirstChild(@FAKE_C@) end)
   if child_ok and child~=nil then strikes=strikes+1 end
  end
  local service_ok,http_service=pcall_fn(function() return game_ref:GetService("HttpService") end)
  if service_ok and http_service then
   local json_ok,decoded=pcall_fn(function() return http_service:JSONDecode("[7,\"a\",true]") end)
   if json_ok and type_fn(decoded)=="table" and (decoded[1]~=7 or decoded[2]~="a" or decoded[3]~=true) then strikes=strikes+1 end
  end
 end

 local buffer_ref=nil
 pcall_fn(function() buffer_ref=buffer end)
 if type_fn(buffer_ref)=="table" and type_fn(buffer_ref.fromstring)=="function" then
  local buffer_ok=pcall_fn(function()
   local value=buffer_ref.fromstring("Az9")
   if buffer_ref.len(value)~=3 then error_fn(nil,0) end
   if buffer_ref.tostring(value)~="Az9" then error_fn(nil,0) end
   if buffer_ref.readu8(value,0)~=65 or buffer_ref.readu8(value,2)~=57 then error_fn(nil,0) end
  end)
  if not buffer_ok then strikes=strikes+1 end
  local bounds_ok=pcall_fn(function() return buffer_ref.readu8(buffer_ref.create(1),40) end)
  if bounds_ok then strikes=strikes+1 end
 end

 local bit_ref=nil
 pcall_fn(function() bit_ref=bit32 end)
 if type_fn(bit_ref)=="table" and type_fn(bit_ref.bxor)=="function" then
  local bit_ok,bit_value=pcall_fn(function() return bit_ref.bxor(85,15) end)
  if bit_ok and bit_value~=90 then strikes=strikes+1 end
 end

 local metatable_ok=pcall_fn(function()
  local seen=nil
  local value=setmetatable({}, {__index=function(_,key) return "i"..key end,__newindex=function(_,_,v) seen=v end})
  if value.zz~="izz" then error_fn(nil,0) end
  value.qq=7
  if seen~=7 then error_fn(nil,0) end
  if rawget_fn(value,"zz")~=nil then error_fn(nil,0) end
  rawset(value,"rr",9)
  if rawget_fn(value,"rr")~=9 then error_fn(nil,0) end
 end)
 if not metatable_ok then strikes=strikes+1 end

 if type_fn(loader)=="function" then
  local function line_of(source)
   local compile_ok,fn=pcall_fn(loader,source)
   if not compile_ok or type_fn(fn)~="function" then return nil end
   local ran_ok,inner_ok,inner_error=pcall_fn(fn)
   if not ran_ok or inner_ok~=false then return nil end
   return tonumber(string.match(tostring(inner_error),":(%d+):"))
  end
  local line_a=line_of("return pcall(function()\nreturn 1/(\"x\") end)")
  local line_b=line_of("\nreturn pcall(function()\nreturn 1/(\"x\") end)")
  if line_a~=nil and line_b~=nil and line_b~=line_a+1 then strikes=strikes+1 end
 end
 if strikes>=2 then valid=false end
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn run_luau(source: &str, label: &str) -> Option<std::process::Output> {
        let path = std::env::temp_dir().join(format!(
            "luaris-anti-tamper-{label}-{}.luau",
            std::process::id()
        ));
        std::fs::write(&path, source).expect("write AntiTamper runtime fixture");
        let result = Command::new("luau.exe").arg(&path).output();
        let _ = std::fs::remove_file(path);
        match result {
            Ok(output) => Some(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("could not execute Luau runtime: {error}"),
        }
    }

    #[test]
    fn emits_full_integrity_and_runtime_battery() {
        let guard = AntiTamper::new(9).render_prelude();
        assert!(
            guard.contains("gethook"),
            "active-hook probe must be present"
        );
        assert!(
            guard.contains("JSONDecode"),
            "DataModel probe must be present"
        );
        assert!(guard.contains("fromstring"), "buffer probe must be present");
        assert!(guard.contains("setmetatable"), "sentinel must be present");
        assert!(
            guard.contains("@lune/process") && guard.contains("@lune/fs"),
            "Lune emulator probe must be present"
        );
        assert!(parse(&guard).is_ok(), "guard must parse: {guard}");
    }

    #[test]
    fn lune_runtime_fails_closed_before_customer_code() {
        let guarded =
            print(&AntiTamper::new(23).apply(parse("print(\"CUSTOMER_RAN\")\n").unwrap()));
        // Simulate Lune: require("@lune/*") returns tables. Two distinct aliases
        // resolving is the definitive signal and must hard-fail, not accumulate.
        let source = format!(
            "local _r=require\nrequire=function(name) if _r and string.sub(name,1,6)==\"@lune/\" then return {{}} end return {{}} end\n{guarded}"
        );
        let Some(output) = run_luau(&source, "lune") else {
            return;
        };
        assert!(!output.status.success(), "Lune runtime must fail closed");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("CUSTOMER_RAN"),
            "customer code ran under a Lune emulator signal"
        );
    }

    #[test]
    fn runtime_guard_can_be_disabled_without_disabling_integrity() {
        let guard = AntiTamper::with_config(
            9,
            AntiTamperConfig {
                runtime_guard: false,
                use_debug: false,
            },
        )
        .render_prelude();
        assert!(!guard.contains("gethook"));
        assert!(guard.contains("string.byte"));
        assert!(parse(&guard).is_ok());
    }

    #[test]
    fn fixed_seed_is_deterministic_and_other_seed_is_polymorphic() {
        let a = AntiTamper::new(1).render_prelude();
        let b = AntiTamper::new(1).render_prelude();
        let c = AntiTamper::new(2).render_prelude();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn keeps_customer_body_and_reparses() {
        let out = print(&AntiTamper::new(9).apply(parse("print(1)\n").unwrap()));
        assert!(out.contains("print(1)"));
        assert!(parse(&out).is_ok());
    }

    #[test]
    fn benign_luau_runtime_reaches_customer_code() {
        let source =
            print(&AntiTamper::new(21).apply(parse("print(\"ANTI_TAMPER_OK\")\n").unwrap()));
        let Some(output) = run_luau(&source, "benign") else {
            return;
        };
        assert!(
            output.status.success(),
            "benign guard failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "ANTI_TAMPER_OK"
        );
    }

    #[test]
    fn active_debug_hook_signal_fails_before_customer_code() {
        let guarded =
            print(&AntiTamper::new(22).apply(parse("print(\"CUSTOMER_RAN\")\n").unwrap()));
        let source = format!("debug={{gethook=function() return function() end end}}\n{guarded}");
        let Some(output) = run_luau(&source, "hook") else {
            return;
        };
        assert!(!output.status.success(), "active hook must fail closed");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("CUSTOMER_RAN"),
            "customer code ran after a positive emulator signal"
        );
    }
}
