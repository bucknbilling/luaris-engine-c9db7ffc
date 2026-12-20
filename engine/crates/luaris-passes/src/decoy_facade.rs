//! Seeded, size-bounded analyst decoy emitted by the native build pipeline.
//!
//! The facade deliberately has no observable behaviour: it is captured in an
//! unreferenced local closure.  Unlike the former TypeScript generator, every
//! cross-block local is declared before blocks are shuffled, so a shuffled
//! function never accidentally binds a name as a global.

use std::collections::{HashMap, HashSet};

use crate::shell_rng::{base36, ShellRng};

#[derive(Clone, Copy, Debug)]
pub struct DecoyFacadeOptions {
    pub seed: u64,
    pub input_bytes: usize,
}

impl DecoyFacadeOptions {
    pub fn new(seed: u64, input_bytes: usize) -> Self {
        Self { seed, input_bytes }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecoyFacadeResult {
    pub code: String,
    pub bytes: usize,
}

pub(crate) fn diagnostic_label(rng: &mut ShellRng, slot: usize) -> String {
    const LABELS: &[&str] = &[
        "frame-offset", "dispatch-window", "decode-stride", "packet-revision",
        "cache-epoch", "symbol-page", "register-bank", "checkpoint-lane",
    ];
    let label = LABELS[rng.pick(LABELS.len())];
    format!("{label}:{slot}:{:08x}", rng.next_u32())
}

pub fn append_decoy_comments(output: &mut String, seed: u64) {
    let mut rng = ShellRng::new(seed ^ 0x7605_A4E2_D938_C17B);
    for slot in 0..3 {
        output.push_str("\n-- ");
        output.push_str(&diagnostic_label(&mut rng, slot));
    }
    output.push('\n');
}

pub fn build_decoy_facade(options: DecoyFacadeOptions) -> Result<DecoyFacadeResult, String> {
    let mut rng = ShellRng::new(options.seed ^ 0xDEC0_7FAC_ADE5_1EED);
    let blob_bytes = options.input_bytes.saturating_mul(5) / 100;
    let blob_bytes = blob_bytes.clamp(800, 12_000);
    let handler_count = (options.input_bytes / 800).clamp(24, 96);
    let constant_count = (options.input_bytes / 1_200).clamp(12, 64);

    let labels = [
        "entry",
        "state",
        "ops",
        "handlers",
        "constants",
        "key_a",
        "key_b",
        "blob",
        "blob_len",
        "digest",
        "nonce",
        "decode",
        "mix",
        "expand",
        "verify",
        "dispatch",
        "fault",
        "pc",
        "sp",
        "top",
        "acc",
        "meta",
        "proxy",
        "a",
        "b",
        "c",
        "raw",
        "plain",
    ];
    let names = unique_names(&mut rng, &labels);
    let n = |label: &str| names.get(label).expect("known facade identifier");

    // Predeclaration is intentional. Blocks below are shuffled, but their
    // closures still capture locals rather than silently reaching globals.
    let mut lines = vec![format!("local function {}()", n("entry"))];
    lines.push(format!(
        "  local {},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        n("state"),
        n("ops"),
        n("handlers"),
        n("constants"),
        n("key_a"),
        n("key_b"),
        n("blob"),
        n("blob_len"),
        n("digest"),
        n("nonce"),
        n("decode"),
        n("mix"),
        n("expand"),
        n("verify"),
        n("dispatch"),
        n("fault"),
        n("meta"),
        n("proxy")
    ));

    let blob = fake_blob(&mut rng, blob_bytes);
    let mut blob_block = vec![format!("  {}={}", n("blob_len"), blob.len())];
    blob_block.push(format!("  {}=\"\"", n("blob")));
    for chunk in blob.as_bytes().chunks(200) {
        let chunk = std::str::from_utf8(chunk).expect("ASCII facade blob");
        blob_block.push(format!("  {}={}..\"{}\"", n("blob"), n("blob"), chunk));
    }

    let key_a = number_list(&mut rng, 32, 255, true);
    let key_b = number_list(&mut rng, 16, 255, true);
    let digest = number_list(&mut rng, 8, 255, true);
    let key_block = vec![
        format!("  {}={{{}}}", n("key_a"), key_a),
        format!("  {}={{{}}}", n("key_b"), key_b),
        format!("  {}={{{}}}", n("digest"), digest),
        format!("  {}={}", n("nonce"), rng.next_u32()),
    ];

    let op_count = 32 + rng.pick(16);
    let mut op_values: Vec<usize> = (0..op_count).collect();
    rng.shuffle(&mut op_values);
    let mut op_block = vec![format!("  {}={{}}", n("ops"))];
    for (index, value) in op_values.into_iter().enumerate() {
        op_block.push(format!("  {}[{}]={}", n("ops"), index, value));
    }

    let mut const_block = vec![format!("  {}={{}}", n("constants"))];
    for index in 0..constant_count {
        let value = if index < 6 {
            diagnostic_label(&mut rng, index)
        } else {
            let value_length = 12 + rng.pick(48);
            fake_blob(&mut rng, value_length)
        };
        const_block.push(format!("  {}[{}]=\"{}\"", n("constants"), index, value));
    }

    let meta_guard = rng.next_u32() & 0xffff;
    let meta_block = vec![
        format!(
            "  {}={{__index=function(t,k)return (rawget(t,k)or 0)+{} end,__newindex=function(t,k,v)rawset(t,k,(v or 0)*{})end,__call=function(_,v)return((v or 0)+{})%2147483647 end,__metatable={}}}",
            n("meta"), meta_guard, 1 + rng.pick(15), meta_guard, rng.next_u32() & 0x7fff_ffff
        ),
        format!("  {}=setmetatable({{}},{})", n("proxy"), n("meta")),
    ];

    let decoder_block = vec![format!(
        "  {}=function(s)local o,a,z={{}},0,0 local l={{}} for i=0,25 do l[string.char(65+i)]=i l[string.char(97+i)]=i+26 end for i=0,9 do l[string.char(48+i)]=i+52 end l[string.char(43)]=62 for i=1,#s do local v=l[string.sub(s,i,i)] if v then a=a*64+v z=z+6 if z>=8 then z=z-8 o[#o+1]=string.char(math.floor(a/(2^z))%256)a=a-math.floor(a/(2^z))*(2^z)end end end return table.concat(o)end",
        n("decode")
    )];
    let mix_block = vec![format!(
        "  {}=function(s,k)local o={{}} local z=#k for i=1,#s do local b=string.byte(s,i)local q=k[((i-1)-math.floor((i-1)/z)*z)+1]o[i]=string.char(bit32.bxor(b,q)%256)end return table.concat(o)end",
        n("mix")
    )];
    let expand_block = vec![format!(
        "  {}=function(s)local o={{}} local i=1 while i<=#s do local b=string.byte(s,i)if b<128 then o[#o+1]=string.sub(s,i+1,i+b)i=i+b+1 else local d=b-128 local z=string.byte(s,i+1)or 0 o[#o+1]=string.rep(string.sub(s,i-d,i-d),z)i=i+2 end end return table.concat(o)end",
        n("expand")
    )];
    let verify_block = vec![format!(
        "  {}=function(s)local h={} for i=1,#s do h=(h*33+string.byte(s,i))%4294967296 end return h%256=={}[1]end",
        n("verify"), rng.next_u32() & 0xff, n("digest")
    )];
    let fault_block = vec![format!("  {}=function(c)error(c,2)end", n("fault"))];

    let mut handler_block = vec![format!("  {}={{}}", n("handlers"))];
    for index in 0..handler_count {
        let add = rng.next_u32() & 0xffff;
        let mul_a = 1 + rng.pick(15);
        let mul_b = 1 + rng.pick(15);
        let modulus = 2 + rng.pick(63);
        handler_block.push(format!(
            "  {}[{}]={{{},{},{},{},{}}}",
            n("handlers"),
            index,
            mul_a,
            mul_b,
            modulus,
            add,
            rng.pick(40)
        ));
    }
    handler_block.push(format!(
        "  {}.run=function(i,{},{},{})local h={}[i]if not h then return nil end local v=({} or 0)*h[1]+({} or 0)*h[2]-({} or 0)if v%h[3]==h[4]%h[3]then v=v+h[4]else v=v-h[2]end return v+h[4],{}[i%16]or h[5],h[3]end",
        n("handlers"),
        n("a"),
        n("b"),
        n("c"),
        n("handlers"),
        n("a"),
        n("b"),
        n("c"),
        n("ops")
    ));

    let mut blocks = vec![
        blob_block,
        key_block,
        op_block,
        const_block,
        meta_block,
        decoder_block,
        mix_block,
        expand_block,
        verify_block,
        fault_block,
        handler_block,
    ];
    rng.shuffle(&mut blocks);
    for block in blocks {
        lines.extend(block);
    }

    lines.push(format!(
        "  {}={{{}=0,{}=0,{}=0,{}={}}}",
        n("state"),
        n("pc"),
        n("sp"),
        n("top"),
        n("acc"),
        rng.next_u32() & 0xffff
    ));
    let dispatch_noise = rng.next_u32() & 0xffff;
    let dispatch_fault = 1000 + rng.pick(60_000);
    lines.push(format!(
        "  {dispatch}=function()while {state}.{pc}<{blob_len} do local q=string.byte({blob},{state}.{pc}+1)or 0 local h={handlers}[q%{handler_count}]if h then local v={handlers}.run(q%{handler_count},{state}.{pc},{state}.{sp},{state}.{top}){state}.{pc}={state}.{pc}+1 {state}.{sp}=((v or 0)+{dispatch_noise})%256 else {fault}({dispatch_fault})end end end",
        dispatch = n("dispatch"),
        state = n("state"),
        pc = n("pc"),
        blob_len = n("blob_len"),
        blob = n("blob"),
        handlers = n("handlers"),
        sp = n("sp"),
        top = n("top"),
        fault = n("fault"),
    ));
    lines.push(format!(
        "  local {}={}({})local {}={}({}, {})local d={}({}, {})if not {}({})then {}({})end return {},{},d",
        n("raw"), n("decode"), n("blob"), n("plain"), n("mix"), n("raw"),
        n("key_a"), n("expand"), n("plain"), n("constants"), n("verify"),
        n("plain"), n("fault"), 1000 + rng.pick(60_000), n("proxy"), n("state")
    ));
    lines.push("end".to_owned());

    let code = format!("{}\n", lines.join("\n"));
    Ok(DecoyFacadeResult {
        bytes: code.len(),
        code,
    })
}

fn unique_names(rng: &mut ShellRng, labels: &[&'static str]) -> HashMap<&'static str, String> {
    let mut used = HashSet::new();
    labels
        .iter()
        .map(|label| {
            let name = loop {
                let candidate = random_name(rng);
                if used.insert(candidate.clone()) {
                    break candidate;
                }
            };
            (*label, name)
        })
        .collect()
}

fn random_name(rng: &mut ShellRng) -> String {
    const ALPHABET: &[u8] = b"IlO01";
    let mut value = String::from("_");
    for _ in 0..(7 + rng.pick(4)) {
        value.push(ALPHABET[rng.pick(ALPHABET.len())] as char);
    }
    let suffix = base36(rng.next_u32());
    value.push_str(&suffix[..suffix.len().min(4)]);
    value
}

fn fake_blob(rng: &mut ShellRng, length: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+";
    (0..length)
        .map(|_| ALPHABET[rng.pick(ALPHABET.len())] as char)
        .collect()
}

fn number_list(rng: &mut ShellRng, count: usize, ceiling: usize, nonzero: bool) -> String {
    (0..count)
        .map(|_| {
            let value = rng.pick(ceiling) + usize::from(nonzero);
            value.to_string()
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_bounded_and_parseable() {
        let first = build_decoy_facade(DecoyFacadeOptions::new(42, 4_096)).unwrap();
        let again = build_decoy_facade(DecoyFacadeOptions::new(42, 4_096)).unwrap();
        assert_eq!(first, again);
        assert_eq!(first.bytes, first.code.len());
        assert!(first.bytes < 80_000);
        if let Ok(binary) = std::env::var("LUARIS_LUAU_BIN") {
            let path = std::env::temp_dir().join(format!(
                "luaris-decoy-{}-{}.luau",
                std::process::id(),
                first.bytes
            ));
            std::fs::write(&path, &first.code).unwrap();
            let status = std::process::Command::new(binary)
                .arg(&path)
                .status()
                .unwrap();
            let _ = std::fs::remove_file(path);
            assert!(status.success());
        }
    }

    #[test]
    fn seeds_and_input_sizes_change_the_facade() {
        let small = build_decoy_facade(DecoyFacadeOptions::new(1, 500)).unwrap();
        let other = build_decoy_facade(DecoyFacadeOptions::new(2, 500)).unwrap();
        let huge = build_decoy_facade(DecoyFacadeOptions::new(1, 500_000)).unwrap();
        assert_ne!(small.code, other.code);
        assert!(huge.bytes > small.bytes);
        assert!(huge.bytes < 100_000);
    }

    #[test]
    fn avoids_canonical_dead_code_and_readable_vm_markers() {
        let output = build_decoy_facade(DecoyFacadeOptions::new(9, 8_000)).unwrap();
        for marker in [
            "if false",
            "MOVE",
            "LOADK",
            "license",
            "integrity",
            "vm panic",
        ] {
            assert!(!output.code.contains(marker), "leaked marker: {marker}");
        }
    }
}
