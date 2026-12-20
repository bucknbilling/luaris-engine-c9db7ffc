//! Rust-owned post-core build metadata, environment admission checks, and
//! encoded runtime branding.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::branding::runtime_brand_messages;
use crate::shell_rng::{base36, ShellRng};

const BIT32_SHIM: &str = r#"if not bit32 then local _ld=load or loadstring local _f=_ld and _ld("local function _a(x,y)return(x&y)&0xFFFFFFFF end local function _o(x,y)return(x|y)&0xFFFFFFFF end local function _x(x,y)return(x~y)&0xFFFFFFFF end local function _n(x)return(~x)&0xFFFFFFFF end local function _l(x,n)return(x<<n)&0xFFFFFFFF end local function _r(x,n)return(x>>n)&0xFFFFFFFF end return _a,_o,_x,_n,_l,_r") if _f then local _a,_o,_x,_n,_l,_r=_f() local function _v(f) return function(...) local t={...} local r=t[1] for i=2,#t do r=f(r,t[i]) end return r end end bit32={band=_v(_a),bor=_v(_o),bxor=_v(_x),bnot=_n,lshift=_l,rshift=_r,arshift=_r} end end"#;

#[derive(Clone, Debug)]
pub struct BuildPrologueOptions<'a> {
    pub key_id: &'a str,
    pub build_id: &'a str,
    pub seed: u64,
    pub enable_checksum: bool,
    pub needs_bit32: bool,
    pub silent_launch: bool,
    pub branding: bool,
    pub guard_environment: bool,
}

impl<'a> BuildPrologueOptions<'a> {
    pub fn new(key_id: &'a str, build_id: &'a str, seed: u64) -> Self {
        Self {
            key_id,
            build_id,
            seed,
            enable_checksum: false,
            needs_bit32: false,
            silent_launch: false,
            branding: true,
            guard_environment: false,
        }
    }
}

pub fn prepend_build_prologue(body: &str, options: &BuildPrologueOptions<'_>) -> String {
    let mut names = IdentifierGenerator::new(options.seed);
    let watermark = sha256_hex(&format!("{}:{}", options.key_id, options.build_id));
    let watermark = &watermark[..32];
    let watermark_name = names.next();
    let char_name = names.next();
    let concat_name = names.next();

    let mut parts = Vec::new();
    if options.needs_bit32 {
        parts.push(BIT32_SHIM.to_owned());
    }
    parts.push(format!("local {char_name}=string.char"));
    parts.push(format!("local {concat_name}=table.concat"));

    // Independent prologue blocks. Each depends only on the pinned char/concat
    // aliases and globals, never on another block, so their emitted order can
    // vary per build. Construction order stays fixed for deterministic names;
    // only the emitted order is shuffled, changing the loader's outer skeleton
    // build to build without changing behavior on a legitimate host.
    let mut blocks: Vec<String> = Vec::new();

    if options.guard_environment {
        let environment = names.next();
        let canary_names = [names.next(), names.next(), names.next()];
        let canaries = [names.canary(), names.canary(), names.canary()];
        let fail_code = 80_000 + names.rng.pick(10_000);
        let mut guard = Vec::new();
        guard.push(format!(
            "local {environment}=(type(getfenv)==\"function\"and getfenv())or _ENV"
        ));
        for (name, canary) in canary_names.iter().zip(canaries.iter()) {
            guard.push(format!(
                "local {name}={}",
                encode_string_expr(&char_name, &concat_name, canary)
            ));
        }
        let probes = canary_names
            .iter()
            .map(|name| format!("{environment}[{name}]~=nil"))
            .collect::<Vec<_>>()
            .join(" or ");
        guard.push(format!(
            "if {environment} and ({probes}) then error({fail_code},0) end"
        ));
        guard.push(format!(
            "if type(getfenv)==\"function\" and ({environment}.getfenv~=getfenv or {environment}.pcall~=pcall or {environment}.type~=type or {environment}.string~=string) then error({},0) end",
            fail_code + 1
        ));
        let roblox_ok = names.next();
        let data_model_kind = names.next();
        let data_model_class = names.next();
        let players_kind = names.next();
        let workspace_kind = names.next();
        let workspace_identity = names.next();
        guard.push(format!(
            "if game~=nil and type(typeof)==\"function\" then local {roblox_ok},{data_model_kind},{data_model_class},{players_kind},{workspace_kind},{workspace_identity}=pcall(function()local p=game:GetService(\"Players\")local w=game:GetService(\"Workspace\")return typeof(game),game.ClassName,typeof(p),typeof(w),w==workspace end);if not {roblox_ok} or {data_model_kind}~=\"Instance\" or {data_model_class}~=\"DataModel\" or {players_kind}~=\"Instance\" or {workspace_kind}~=\"Instance\" or not {workspace_identity} then error({},0)end end",
            fail_code + 2
        ));
        blocks.push(guard.join("\n"));
    }

    blocks.push(format!(
        "local {watermark_name}={}",
        encode_string_expr(&char_name, &concat_name, watermark)
    ));

    if options.branding && !options.silent_launch {
        let brand_table = names.next();
        let brand_index = names.next();
        let entropy = names.next();
        let ok = names.next();
        let value = names.next();
        let tick_ok = names.next();
        let tick_value = names.next();
        let encoded = runtime_brand_messages()
            .map(|message| encode_string_expr(&char_name, &concat_name, &message))
            .collect::<Vec<_>>()
            .join(",");
        let mut brand = Vec::new();
        brand.push(format!("local {brand_table}={{{encoded}}}"));
        brand.push(format!("local {brand_index}=1"));
        brand.push(format!(
            "pcall(function() local {entropy}=0 local {ok},{value}=pcall(math.random,1,2147483646) if {ok} and type({value})==\"number\" then {entropy}={entropy}+{value} end if os and os.clock then {entropy}={entropy}+math.floor(os.clock()*1000000) end if tick then local {tick_ok},{tick_value}=pcall(tick) if {tick_ok} and type({tick_value})==\"number\" then {entropy}={entropy}+math.floor({tick_value}*1000) end end {brand_index}=(math.floor({entropy})%#{brand_table})+1 end)"
        ));
        brand.push(format!("pcall(print,{brand_table}[{brand_index}])"));
        blocks.push(brand.join("\n"));
    }

    if options.enable_checksum {
        let checksum = sha256_hex(body);
        let checksum_name = names.next();
        blocks.push(format!(
            "local {checksum_name}={}",
            encode_string_expr(&char_name, &concat_name, &checksum)
        ));
    }

    names.rng.shuffle(&mut blocks);
    parts.extend(blocks);

    format!("{}\n{body}", parts.join("\n"))
}

fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

fn encode_string_expr(char_name: &str, concat_name: &str, value: &str) -> String {
    let bytes = value
        .as_bytes()
        .iter()
        .map(|byte| format!("{char_name}({byte})"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{concat_name}({{{bytes}}})")
}

struct IdentifierGenerator {
    rng: ShellRng,
    used: HashSet<String>,
}

impl IdentifierGenerator {
    fn new(seed: u64) -> Self {
        Self {
            rng: ShellRng::new(seed),
            used: HashSet::new(),
        }
    }

    fn next(&mut self) -> String {
        const POOL: [&str; 6] = ["_o0", "_O0", "_oO", "_Oo", "_o0O", "_O0o"];
        loop {
            let base = POOL[self.rng.pick(POOL.len())];
            let suffix = base36(self.rng.next_u32());
            let candidate = format!("{base}{suffix}");
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    fn canary(&mut self) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut value = String::from("__");
        for _ in 0..22 {
            value.push(ALPHABET[self.rng.pick(ALPHABET.len())] as char);
        }
        value.push('_');
        value.push_str(&base36(self.rng.next_u32()));
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watermark_expression(output: &str, key: &str, build: &str) -> String {
        let digest = sha256_hex(&format!("{key}:{build}"));
        let char_name = output
            .split("local ")
            .find_map(|line| line.split_once("=string.char").map(|(name, _)| name))
            .expect("char alias");
        let concat_name = output
            .split("local ")
            .find_map(|line| line.split_once("=table.concat").map(|(name, _)| name))
            .expect("concat alias");
        encode_string_expr(char_name, concat_name, &digest[..32])
    }

    #[test]
    fn embeds_an_encoded_forensic_digest_without_raw_customer_ids() {
        let options = BuildPrologueOptions::new("KEY_customer_42", "BUILD_xyz", 1);
        let output = prepend_build_prologue("return 1", &options);
        assert!(!output.contains(options.key_id));
        assert!(!output.contains(options.build_id));
        assert!(!output.to_ascii_lowercase().contains("luaris"));
        assert!(output.contains(&watermark_expression(
            &output,
            options.key_id,
            options.build_id
        )));
        assert!(luaris_ast::parse(&output).is_ok());
    }

    #[test]
    fn branding_and_silent_launch_are_independent_from_the_watermark() {
        let mut options = BuildPrologueOptions::new("k1", "b1", 9);
        let branded = prepend_build_prologue("return 1", &options);
        assert!(branded.contains("pcall(print,"));

        options.silent_launch = true;
        let silent = prepend_build_prologue("return 1", &options);
        assert!(!silent.contains("pcall(print,"));
        assert!(silent.contains(&watermark_expression(&silent, "k1", "b1")));

        options.silent_launch = false;
        options.branding = false;
        let unbranded = prepend_build_prologue("return 1", &options);
        assert!(!unbranded.contains("pcall(print,"));
        for message in runtime_brand_messages() {
            assert!(!unbranded.contains(&message));
        }
        assert!(unbranded.contains(&watermark_expression(&unbranded, "k1", "b1")));
    }

    #[test]
    fn seed_and_checksum_are_reproducible() {
        let mut options = BuildPrologueOptions::new("k", "b", 42);
        options.enable_checksum = true;
        let first = prepend_build_prologue("return 1", &options);
        let second = prepend_build_prologue("return 1", &options);
        assert_eq!(first, second);
        options.seed = 43;
        assert_ne!(first, prepend_build_prologue("return 1", &options));
    }

    #[test]
    fn environment_guard_contains_all_three_admission_layers() {
        let mut options = BuildPrologueOptions::new("k", "b", 77);
        options.guard_environment = true;
        options.silent_launch = true;
        let output = prepend_build_prologue("return 7", &options);
        assert!(output.contains("getfenv~=getfenv"));
        assert!(output.contains("game:GetService(\"Players\")"));
        assert!(output.contains("w==workspace"));
        assert!(luaris_ast::parse(&output).is_ok());
    }

    #[test]
    fn independent_blocks_are_reordered_across_seeds() {
        // Guard, watermark, branding and checksum are shuffleable. Across seeds
        // the emitted order of the guard block relative to the branding print
        // must not be fixed, the char/concat aliases must stay pinned ahead of
        // every dependent block, and every build must still parse.
        let mut saw_guard_first = false;
        let mut saw_brand_first = false;
        for seed in 0..24u64 {
            let mut options = BuildPrologueOptions::new("k", "b", seed);
            options.guard_environment = true;
            options.enable_checksum = true;
            let output = prepend_build_prologue("return 1", &options);
            assert!(luaris_ast::parse(&output).is_ok(), "seed {seed}: {output}");
            let char_at = output.find("=string.char").expect("char alias");
            let guard_at = output.find("getfenv~=getfenv").expect("guard present");
            let brand_at = output.find("pcall(print,").expect("branding present");
            assert!(
                char_at < guard_at && char_at < brand_at,
                "char/concat must precede dependent blocks: {output}"
            );
            if guard_at < brand_at {
                saw_guard_first = true;
            } else {
                saw_brand_first = true;
            }
        }
        assert!(
            saw_guard_first && saw_brand_first,
            "block order never varied across seeds"
        );
    }
}
