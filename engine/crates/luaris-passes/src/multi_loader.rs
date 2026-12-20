//! Seeded encrypted loader shells owned entirely by Rust.
//!
//! The protocol deliberately separates transport encryption from compression:
//! up to three independent add/xor rounds conceal the payload, while the large
//! shell reuses `payload_pack`'s bounded LZ codec.  The runtime compiler is
//! attested before plaintext is decoded, and decoded bytes are build-bound
//! before they can reach `loadstring`.

use std::collections::{HashMap, HashSet};

use crate::{
    bootstrap_mangle::mangle_bootstrap_locals,
    decoy_facade::diagnostic_label,
    loader_guard::{
        emit_loader_guard, emit_payload_integrity, inherit_lua51_environment, load_payload, payload_loader,
        LoaderGuardConfig, PayloadIntegrityConfig,
    },
    payload_pack::{buffer_lz_table_decoder, compress_bytes_lz, compress_entropy, encode_dense, lua_literal, split_string},
    shell_rng::{base36, ShellRng},
};

const BASE64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const DENSE_ALPHABET: &str =
    " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}";
const PROTOCOL_MULTIPLIERS: &[u64] = &[16_807, 40_692, 48_271, 69_621];
const PROTOCOL_MODULUS: u64 = 2_147_483_647;
const PROTOCOL_PAD_LEN: usize = 32;
const MIN_PACK_BYTES: usize = 64 * 1024;
const MIN_NUMERIC_SAVINGS: usize = 16 * 1024;
const MIN_NUMERIC_REPLACEMENTS: usize = 128;
const MIN_NUMBER_CHANNEL_BYTES: usize = 2 * 1024 * 1024;
const MAX_SAFE_LUA_INTEGER: u64 = 9_007_199_254_740_991;
const TOKEN_MARKER: u8 = 1;
const TOKEN_MIN_BYTES: usize = 128 * 1024;
const TOKEN_MIN_GAIN_BYTES: usize = 16 * 1024;
const TOKEN_MAX_DICTIONARY: usize = 180;
const MAX_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_GENERATED_BYTES: usize = 192 * 1024 * 1024;

const TOKEN_STATIC_CANDIDATES: &[&str] = &[
    "local ",
    "function(",
    "function ",
    "return ",
    "elseif",
    "while ",
    "repeat",
    "until ",
    " then",
    " do",
    " end",
    "table.",
    "string.",
    "math.",
    "pcall",
    "unpack",
    "select(",
    "setmetatable",
    "getmetatable",
    "loadstring",
    " or load",
    "nil",
    "true",
    "false",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultiLoaderOptions {
    pub seed: u64,
    pub layers: u8,
    pub external_compatibility: bool,
    pub lua51_source: bool,
    pub lua_lexical_env: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoaderCodec {
    Deflate,
    Lz,
    Lzma,
    None,
}

impl LoaderCodec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deflate => "deflate",
            Self::Lz => "lz",
            Self::Lzma => "lzma",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedLoaderResult {
    pub code: String,
    pub packed: bool,
    pub codec: LoaderCodec,
    pub tokenized: bool,
    pub number_packed: bool,
    pub raw_bytes: usize,
    pub compressed_bytes: usize,
    pub encoded_bytes: usize,
}

#[derive(Clone, Debug)]
struct LoaderRound {
    label_slots: [usize; 2],
    add: [u8; PROTOCOL_PAD_LEN],
    xor: [u8; PROTOCOL_PAD_LEN],
}

#[derive(Clone, Debug)]
struct LoaderProtocol {
    seed: u64,
    multiplier: u64,
    seed_mask: u64,
    labels: Vec<String>,
    rounds: Vec<LoaderRound>,
}

#[derive(Clone, Debug)]
struct NumericPackedPayload {
    bytes: Vec<u8>,
    replacements: usize,
    packed_strings: usize,
}

#[derive(Clone, Debug)]
struct TokenizedPayload {
    bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
struct NumberChannel {
    skeleton_bytes: usize,
    replacements: usize,
}

#[derive(Clone, Debug)]
struct CompressionChoice {
    codec:LoaderCodec,
    bytes: Vec<u8>,
    decoded_bytes: usize,
    tokenized: bool,
    number_packed: bool,
}

struct PackedTransport {
    encoded: String,
    byte_count: usize,
    entropy: Option<[u8; 256]>,
}

fn checked_payload(payload: &str) -> Result<(), String> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(format!(
            "loader payload exceeds the {MAX_PAYLOAD_BYTES}-byte safety limit"
        ));
    }
    Ok(())
}

fn fake_identifier(rng: &mut ShellRng, used: &mut HashSet<String>) -> String {
    const ALPHABET: &[u8] = b"IlO0";
    loop {
        let length = 5 + rng.pick(4);
        let mut output = String::with_capacity(length + 5);
        output.push('_');
        for _ in 0..length {
            output.push(ALPHABET[rng.pick(ALPHABET.len())] as char);
        }
        let suffix = base36(rng.next_u32());
        output.push_str(&suffix[..suffix.len().min(3)]);
        if used.insert(output.clone()) {
            return output;
        }
    }
}

fn generated_names(rng: &mut ShellRng, count: usize) -> Vec<String> {
    let mut used = HashSet::new();
    (0..count)
        .map(|_| fake_identifier(rng, &mut used))
        .collect()
}

fn emit_scattered_string(
    rng: &mut ShellRng,
    target: &str,
    value: &str,
    parts: usize,
) -> Vec<String> {
    let chunks = split_string(value, parts);
    let mut used = HashSet::new();
    used.insert(target.to_owned());
    let vault = fake_identifier(rng, &mut used);
    let mut assignments: Vec<String> = chunks
        .into_iter()
        .enumerate()
        .map(|(index, chunk)| format!("{vault}[{}]={}", index + 1, lua_literal(&chunk)))
        .collect();
    rng.shuffle(&mut assignments);
    let mut lines = vec![format!("local {vault}={{}}")];
    lines.extend(assignments);
    lines.push(format!("local {target}=table.concat({vault})"));
    lines
}

fn build_protocol(rng: &mut ShellRng, layers: usize) -> LoaderProtocol {
    let seed = 1 + rng.pick((PROTOCOL_MODULUS - 1) as usize) as u64;
    let multiplier = PROTOCOL_MULTIPLIERS[rng.pick(PROTOCOL_MULTIPLIERS.len())];
    let seed_mask = 4096 + rng.pick(65_536) as u64;
    let mut state = seed;
    let mut rounds = Vec::with_capacity(layers);
    let mut slots: Vec<usize> = (0..layers * 4).collect();
    rng.shuffle(&mut slots);
    let labels: Vec<_> = (0..slots.len()).map(|slot| diagnostic_label(rng, slot)).collect();
    for pair in slots[..layers * 2].chunks_exact(2) {
        let label_slots = [pair[0], pair[1]];
        // Only the selected records contribute to the key.
        for byte in label_slots.iter().flat_map(|&slot| labels[slot].bytes()) {
            state = state * multiplier % PROTOCOL_MODULUS;
            state = (state - 1 + u64::from(byte)) % (PROTOCOL_MODULUS - 1) + 1;
        }
        let mut add = [0_u8; PROTOCOL_PAD_LEN];
        let mut xor = [0_u8; PROTOCOL_PAD_LEN];
        for index in 0..PROTOCOL_PAD_LEN {
            state = state * multiplier % PROTOCOL_MODULUS;
            add[index] = (1 + state % 255) as u8;
            state = state * multiplier % PROTOCOL_MODULUS;
            xor[index] = (1 + state % 255) as u8;
        }
        rounds.push(LoaderRound { label_slots, add, xor });
    }
    LoaderProtocol {
        seed,
        multiplier,
        seed_mask,
        labels,
        rounds,
    }
}

fn emit_protocol(rounds: &str, protocol: &LoaderProtocol) -> String {
    let labels = protocol.labels.iter().map(|label| lua_literal(label)).collect::<Vec<_>>().join(",");
    let slots = protocol.rounds.iter().flat_map(|round| round.label_slots)
        .map(|slot| (slot + 1).to_string()).collect::<Vec<_>>().join(",");
    let multiplier = protocol.multiplier;
    let label_modulus = PROTOCOL_MODULUS - 1;
    format!(
        "local {rounds}={{}} do local ps={}-{} local rows,slots={{{labels}}},{{{slots}}} local byte=string.byte \
         for pl=1,{} do for j=pl*2-1,pl*2 do local label=rows[slots[j]] \
         for i=1,#label do ps=((ps*{multiplier})%{PROTOCOL_MODULUS}-1+byte(label,i))%{label_modulus}+1 end end \
         local pa,px={{}},{{}} for pi=1,{PROTOCOL_PAD_LEN} do \
         ps=(ps*{multiplier})%{PROTOCOL_MODULUS} pa[pi]=1+(ps%255) \
         ps=(ps*{multiplier})%{PROTOCOL_MODULUS} px[pi]=1+(ps%255) end \
         {rounds}[pl]={{pa,px}} end end",
        protocol.seed + protocol.seed_mask,
        protocol.seed_mask,
        protocol.rounds.len(),
    )
}

fn encode_rounds(bytes: &[u8], rounds: &[LoaderRound]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            let mut value = *byte;
            for round in rounds {
                value = value.wrapping_add(round.add[index % PROTOCOL_PAD_LEN]);
                value ^= round.xor[index % PROTOCOL_PAD_LEN];
            }
            value
        })
        .collect()
}

// Apply every transport round, but traverse the payload only once. Round keys
// and native XOR are invariant for this non-yielding decoder invocation.
fn decrypt_rounds_source(xor: &str, layers: usize) -> String {
    let mut source = format!("local bx=(bit32 and bit32.bxor) or {xor} ");
    for layer in 1..=layers {
        source.push_str(&format!("local a{layer},x{layer}=k[{layer}][1],k[{layer}][2] "));
    }
    source.push_str(&format!("for i=1,outN do local p=(i-1)%{PROTOCOL_PAD_LEN}+1 local v=out[i] "));
    for layer in (1..=layers).rev() {
        source.push_str(&format!("v=(bx(v,x{layer}[p])-a{layer}[p])%256 "));
    }
    source.push_str("out[i]=v end");
    source
}

/// Decode transport digits and apply every round directly into the compressed
/// byte buffer. Avoid a Lua number slot per ciphertext byte and a second
/// traversal. Portable hosts use the same protocol with a table destination.
fn dense_decode_source(name: &str, xor: &str, base: usize, size: usize, layers: usize) -> String {
    let threshold = base * base - 8192;
    let mut source = format!("local function {name}(s,l,k) local bx=(bit32 and bit32.bxor) or {xor} ");
    for layer in 1..=layers {
        source.push_str(&format!("local a{layer},x{layer}=k[{layer}][1],k[{layer}][2] "));
    }
    let cached_rounds=size>=65536;
    if cached_rounds {
        source.push_str(&format!("local rounds={{}} for p=1,{PROTOCOL_PAD_LEN} do for byte=0,255 do local v=byte "));
        for layer in (1..=layers).rev(){source.push_str(&format!("v=(bx(v,x{layer}[p])-a{layer}[p])%256 "));}
        source.push_str("rounds[(p-1)*256+byte+1]=v end end ");
    }
    source.push_str("local byte,floor=string.byte,math.floor local buf=buffer local native=type(buf)==\"table\" and type(buf.create)==\"function\" and type(buf.readu8)==\"function\" and type(buf.writeu8)==\"function\" and type(buf.copy)==\"function\" and type(buf.readstring)==\"function\" ");
    for native in [true, false] {
        source.push_str(if native { "if native then " } else { "else " });
        if native {
            source.push_str(&format!("local o=buf.create({size}) local write=buf.writeu8 "));
        } else {
            source.push_str(&format!("local make=table.create local o=(make and ((make==table.new and make({size},0)) or make({size}))) or {{}} "));
        }
        source.push_str("local on,b,n,p,length=0,0,0,1,#s ");
        let emit = |value: &str| {
            let mut emit = format!("do if on>={size} then error(70031,0) end ");
            if cached_rounds {emit.push_str(&format!("local v=rounds[(p-1)*256+({value})+1] "));}
            else {emit.push_str(&format!("local v={value} "));for layer in (1..=layers).rev() {emit.push_str(&format!("v=(bx(v,x{layer}[p])-a{layer}[p])%256 "));}}
            if native { emit.push_str("write(o,on,v) "); }
            else { emit.push_str("o[on+1]=v "); }
            emit.push_str(&format!("on=on+1 p=p+1 if p>{PROTOCOL_PAD_LEN} then p=1 end end "));
            emit
        };
        source.push_str(&format!("for i=1,length-1,2 do local x,y=byte(s,i,i+1) x,y=l[x],l[y] if x==nil or y==nil then error(70031,0) end local v=x+y*{base} b=b+v*2^n if v%8192>={threshold} then n=n+13 else n=n+14 end "));
        source.push_str(&emit("b%256"));
        source.push_str("b=floor(b/256) n=n-8 if n>7 then ");
        source.push_str(&emit("b%256"));
        source.push_str("b=floor(b/256) n=n-8 end end if length%2==1 then local v=l[byte(s,length)] if v==nil then error(70031,0) end ");
        source.push_str(&emit("(b+v*2^n)%256"));
        source.push_str(&format!("end if on~={size} then error(70031,0) end return o,on "));
    }
    source.push_str("end end");
    source
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(BASE64_ALPHABET[((word >> 18) & 63) as usize] as char);
        output.push(BASE64_ALPHABET[((word >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            output.push(BASE64_ALPHABET[((word >> 6) & 63) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(BASE64_ALPHABET[(word & 63) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn shuffled_alphabet(rng: &mut ShellRng, alphabet: &str) -> String {
    let mut bytes = alphabet.as_bytes().to_vec();
    rng.shuffle(&mut bytes);
    String::from_utf8(bytes).expect("loader alphabets are ASCII")
}

fn finalize_shell(seed: u64, rng: &mut ShellRng, lines: Vec<String>) -> Result<String, String> {
    let code = lines.join("\n");
    if code.len() > MAX_GENERATED_BYTES {
        return Err(format!(
            "generated loader exceeds the {MAX_GENERATED_BYTES}-byte safety limit"
        ));
    }
    let mangle_seed = (u64::from(rng.next_u32()) << 32) | u64::from(rng.next_u32());
    let mangled = std::thread::Builder::new()
        .name("luaris-loader-mangle".to_owned())
        .stack_size(256 * 1024 * 1024)
        .spawn(move || mangle_bootstrap_locals(seed ^ mangle_seed, &code));
    let worker =
        mangled.map_err(|error| format!("loader generation worker could not start: {error}"))?;
    worker
        .join()
        .map_err(|_| "loader generation worker failed".to_owned())
}

fn build_basic_shell(
    payload: &str,
    options: MultiLoaderOptions,
    layers: usize,
) -> Result<String, String> {
    let mut rng = ShellRng::new(options.seed);
    let protocol = build_protocol(&mut rng, layers);
    let encrypted = encode_rounds(payload.as_bytes(), &protocol.rounds);
    let encoded = encode_base64(&encrypted);
    let names = generated_names(&mut rng, 10);
    let (data, rounds, decode, lookup, load, guard, fail, xor, source, loaded) = (
        &names[0], &names[1], &names[2], &names[3], &names[4], &names[5], &names[6], &names[7],
        &names[8], &names[9],
    );
    let lookup_entries = BASE64_ALPHABET
        .iter()
        .enumerate()
        .map(|(index, byte)| format!("[\"{}\"]={index}", *byte as char))
        .collect::<Vec<_>>()
        .join(",");
    let mut lines = vec![emit_protocol(rounds, &protocol)];
    lines.push(format!("local {lookup}={{{lookup_entries}}}"));
    let scatter_count = 5 + rng.pick(5);
    lines.extend(emit_scattered_string(
        &mut rng,
        data,
        &encoded,
        scatter_count,
    ));
    lines.push(format!("local function {xor}(a,b)"));
    lines.push("if bit32 and bit32.bxor then return bit32.bxor(a,b) end".to_owned());
    lines.push("local r,p=0,1".to_owned());
    lines.push("while a>0 or b>0 do local x=a%2 local y=b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end".to_owned());
    lines.push("return r end".to_owned());
    lines.push(format!("local function {decode}(s,l,k)"));
    lines.push("local out,outN,acc,bits={},0,0,0 local sl=#s".to_owned());
    lines.push("for i=1,sl do local c=string.sub(s,i,i) if c==\"=\" then break end local v=l[c] if v~=nil then acc=acc*64+v bits=bits+6 if bits>=8 then bits=bits-8 outN=outN+1 out[outN]=math.floor(acc/(2^bits))%256 acc=acc%(2^bits) end end end".to_owned());
    lines.push(decrypt_rounds_source(xor, layers));
    lines.push(
        "local r={} for i=1,outN do r[i]=string.char(out[i]) end return table.concat(r) end"
            .to_owned(),
    );
    lines.push(format!("local {load}={}", payload_loader(options.lua_lexical_env)));
    lines.extend(emit_loader_guard(&LoaderGuardConfig {
        load_var: load,
        guard_var: guard,
        fail_var: fail,
        nonce: rng.next_u32(),
        fail_code: None,
        compatibility_mode: options.external_compatibility,
    })?);
    lines.push(format!("local {source}={decode}({data},{lookup},{rounds})"));
    lines.extend(emit_payload_integrity(&PayloadIntegrityConfig {
        source_var: source,
        fail_var: fail,
        payload,
        nonce: rng.next_u32(),
        allow_trailing_spaces: false,
    })?);
    let compile = load_payload(&load, &source, options.lua_lexical_env);
    lines.push(format!("local {loaded}={compile}"));
    lines.push(format!("if type({loaded})~=\"function\" then {fail}() end"));
    if options.lua51_source {
        lines.push(inherit_lua51_environment(loaded));
    }
    lines.push(format!("{source}=nil"));
    lines.push(format!("return {loaded}(...)"));
    finalize_shell(options.seed, &mut rng, lines)
}

fn is_identifier_or_dot(byte: u8) -> bool {
    byte == b'.' || byte == b'_' || byte.is_ascii_alphanumeric()
}

fn quoted_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut index = start + 1;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        if byte == b'\\' {
            index = (index + 1).min(bytes.len());
        } else if byte == quote {
            break;
        }
    }
    index
}

fn long_bracket_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') {
        return None;
    }
    let mut open = start + 1;
    while bytes.get(open) == Some(&b'=') {
        open += 1;
    }
    if bytes.get(open) != Some(&b'[') {
        return None;
    }
    let equals = open - start - 1;
    let mut index = open + 1;
    while index < bytes.len() {
        if bytes[index] == b']' {
            let mut close = index + 1;
            let mut seen = 0;
            while seen < equals && bytes.get(close) == Some(&b'=') {
                seen += 1;
                close += 1;
            }
            if seen == equals && bytes.get(close) == Some(&b']') {
                return Some(close + 1);
            }
        }
        index += 1;
    }
    Some(bytes.len())
}

fn comment_end(bytes: &[u8], start: usize) -> usize {
    let content = start + 2;
    long_bracket_end(bytes, content).unwrap_or_else(|| {
        bytes[content..].iter().position(|&byte| matches!(byte, b'\n' | b'\r'))
            .map_or(bytes.len(), |length| content + length)
    })
}

fn interpolated_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut depth = vec![0usize];
    let mut index = start + 1;
    while index < bytes.len() {
        let braces = depth.last_mut()?;
        if *braces == 0 {
            match bytes[index] {
                b'\\' if bytes[index + 1..].starts_with(b"u{") => {
                    index += 3;
                    index += bytes[index..].iter().position(|&byte| byte == b'}')? + 1;
                }
                b'\\' => index += 2,
                b'{' => { *braces = 1; index += 1; }
                b'`' => {
                    depth.pop();
                    index += 1;
                    if depth.is_empty() { return Some(index); }
                }
                _ => index += 1,
            }
        } else {
            match bytes[index] {
                b'"' | b'\'' => index = quoted_end(bytes, index),
                b'[' => index = long_bracket_end(bytes, index).unwrap_or(index + 1),
                b'-' if bytes[index..].starts_with(b"--") => index = comment_end(bytes, index),
                b'{' => { *braces += 1; index += 1; }
                b'}' => { *braces -= 1; index += 1; }
                b'`' => {
                    if depth.len() == 64 { return None; }
                    depth.push(0);
                    index += 1;
                }
                _ => index += 1,
            }
        }
    }
    None
}

fn append_escaped_marker(output: &mut Vec<u8>, bytes: &[u8], marker: u8) {
    for byte in bytes {
        output.push(*byte);
        if *byte == marker {
            output.push(0);
        }
    }
}

fn encode_varint(mut value: u64, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            byte |= 128;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decimal_token(bytes: &[u8], start: usize) -> (usize, Option<u64>) {
    let mut end = start + 1;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let token = &bytes[start..end];
    let value = if (token.len() > 1 && token[0] == b'0')
        || bytes.get(end).is_some_and(|&byte| is_identifier_or_dot(byte))
    {
        None
    } else {
        std::str::from_utf8(token)
            .ok()
            .and_then(|text| text.parse::<u64>().ok())
            .filter(|&number| number <= MAX_SAFE_LUA_INTEGER)
    };
    (end, value)
}

fn pack_numeric_literals(source: &str, marker: u8) -> Option<NumericPackedPayload> {
    let bytes = source.as_bytes();
    if bytes.len() < MIN_PACK_BYTES {
        return None;
    }
    let mut output = Vec::with_capacity(bytes.len());
    let mut replacements = 0;
    let mut packed_strings = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\"' | b'\'' => {
                let end = quoted_end(bytes, index);
                if let Some(packed)=pack_dense_literal(&bytes[index..end],marker) {output.extend(packed);packed_strings+=1;}
                else {append_escaped_marker(&mut output, &bytes[index..end], marker);}
                index = end;
            }
            b'[' => {
                if let Some(end) = long_bracket_end(bytes, index) {
                    if let Some(packed)=pack_dense_literal(&bytes[index..end],marker) {output.extend(packed);packed_strings+=1;}
                    else {append_escaped_marker(&mut output, &bytes[index..end], marker);}
                    index = end;
                } else {
                    output.push(bytes[index]);
                    index += 1;
                }
            }
            byte if byte == marker => {
                output.extend_from_slice(&[marker, 0]);
                index += 1;
            }
            byte if byte.is_ascii_digit()
                && (index == 0 || !is_identifier_or_dot(bytes[index - 1])) =>
            {
                let (end, value) = decimal_token(bytes, index);
                let token = &bytes[index..end];
                let mut encoded = Vec::with_capacity(10);
                if let Some(number) = value.filter(|_| token.len() >= 3) {
                    encoded.push(marker);
                    encode_varint(number, &mut encoded);
                }
                if !encoded.is_empty() && encoded.len() < token.len() {
                    output.extend_from_slice(&encoded);
                    replacements += 1;
                } else {
                    output.extend_from_slice(token);
                }
                index = end;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    let savings = bytes.len().saturating_sub(output.len());
    ((replacements >= MIN_NUMERIC_REPLACEMENTS || packed_strings>0) && savings >= MIN_NUMERIC_SAVINGS).then_some(
        NumericPackedPayload {
            bytes: output,
            replacements,
            packed_strings,
        },
    )
}

fn pack_number_channel(source: &str, marker: u8) -> Option<(Vec<u8>, NumberChannel)> {
    let bytes = source.as_bytes();
    if !(2..=8).contains(&marker) || bytes.contains(&marker) {
        return None;
    }
    let mut skeleton = Vec::with_capacity(bytes.len());
    let mut numbers = Vec::new();
    let (mut index, mut copied, mut replacements) = (0, 0, 0);
    while index < bytes.len() {
        let start = index;
        match bytes[index] {
            b'"' | b'\'' => index = quoted_end(bytes, index),
            b'[' => index = long_bracket_end(bytes, index).unwrap_or(index + 1),
            b'-' if bytes[index..].starts_with(b"--") => index = comment_end(bytes, index),
            b'`' => index = interpolated_end(bytes, index)?,
            byte if byte.is_ascii_digit()
                && (index == 0 || (bytes[index - 1].is_ascii() && !is_identifier_or_dot(bytes[index - 1]))) =>
            {
                let (end, number) = decimal_token(bytes, index);
                index = end;
                let exponent = start >= 2 && matches!(bytes[start - 1], b'+' | b'-')
                    && matches!(bytes[start - 2], b'e' | b'E' | b'p' | b'P');
                if let Some(number) = number.filter(|_| !exponent) {
                    skeleton.extend_from_slice(&bytes[copied..start]);
                    skeleton.push(marker);
                    encode_varint(number, &mut numbers);
                    copied = end;
                    replacements += 1;
                }
            }
            _ => index += 1,
        }
    }
    if replacements == 0 {
        return None;
    }
    skeleton.extend_from_slice(&bytes[copied..]);
    let channel = NumberChannel { skeleton_bytes: skeleton.len(), replacements };
    if skeleton.len() + numbers.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    skeleton.extend_from_slice(&numbers);
    Some((skeleton, channel))
}

// Decode source spelling, not Lua values: quotes and escapes round-trip exactly.
fn pack_dense_literal(bytes:&[u8],marker:u8)->Option<Vec<u8>> {
    if bytes.len()>=18 && matches!(bytes[0],b'"'|b'\'') && bytes.last()==Some(&bytes[0]) && (bytes.len()-2)%4==0 {
        let mut binary=Vec::with_capacity((bytes.len()-2)/4);
        for chunk in bytes[1..bytes.len()-1].chunks_exact(4){
            if chunk[0]!=b'\\' || !chunk[1..].iter().all(u8::is_ascii_digit) {binary.clear();break;}
            let value=u16::from(chunk[1]-b'0')*100+u16::from(chunk[2]-b'0')*10+u16::from(chunk[3]-b'0');
            if value>255 {binary.clear();break;} binary.push(value as u8);
        }
        if !binary.is_empty(){
            let mut output=vec![marker,128,0,if bytes[0]==b'"' {2}else{3}];
            encode_varint(bytes.len()as u64,&mut output);output.extend(binary);return Some(output);
        }
    }
    if bytes.len()<40 || bytes.iter().any(|byte|!(32..=126).contains(byte)) {return None;}
    let mut symbols=[false;95];
    for &byte in bytes.iter().take(2048) {symbols[(byte-32)as usize]=true;}
    if symbols.iter().filter(|&&present|present).count()<64.min(bytes.len()/2) {return None;}
    let radix=if bytes.iter().all(|byte|(33..=117).contains(byte)) {85u64}else{95};
    let base=if radix==85 {33}else{32};
    let groups=bytes.len()/5;
    let mut output=vec![marker,128,0,if radix==85 {0}else{1}];
    encode_varint(bytes.len()as u64,&mut output);
    let flags=output.len();output.resize(flags+groups.div_ceil(8),0);
    for (index,chunk) in bytes[..groups*5].chunks_exact(5).enumerate(){
        let mut value=0;let mut scale=1;
        for &byte in chunk {value+=u64::from(byte-base)*scale;scale*=radix;}
        if value>=1u64<<32 {output[flags+index/8]|=1<<(index%8);}
        output.extend_from_slice(&(value as u32).to_le_bytes());
    }
    output.extend_from_slice(&bytes[groups*5..]);
    (output.len()<bytes.len()).then_some(output)
}

fn count_nonoverlapping(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.len() < 3 {
        return 0;
    }
    let mut count = 0;
    let mut index = 0;
    while index + needle.len() <= haystack.len() {
        if &haystack[index..index + needle.len()] == needle {
            count += 1;
            index += needle.len();
        } else {
            index += 1;
        }
    }
    count
}

fn token_candidates(source: &str) -> Vec<Vec<u8>> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let bytes = source.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'_' || bytes[index].is_ascii_alphabetic() {
            let start = index;
            index += 1;
            while index < bytes.len()
                && (bytes[index] == b'_' || bytes[index].is_ascii_alphanumeric())
            {
                index += 1;
            }
            if (3..=u16::MAX as usize).contains(&(index - start)) {
                let word = &source[start..index];
                *counts.entry(word).or_default() += 1;
            }
        } else {
            index += 1;
        }
    }
    let mut seen = HashSet::new();
    let mut candidates: Vec<(Vec<u8>,usize)> = TOKEN_STATIC_CANDIDATES
        .iter()
        .map(|value| (value.as_bytes().to_vec(),count_nonoverlapping(bytes,value.as_bytes())))
        .chain(
            counts
                .into_iter()
                .filter(|(_, count)| *count >= 4)
                .map(|(word, count)| (word.as_bytes().to_vec(),count)),
        )
        .filter(|(value,_)| seen.insert(value.clone()))
        .collect();
    // Rank lexical counts once; rescanning the payload inside sort is quadratic.
    candidates.sort_by(|(left,left_count), (right,right_count)| {
        let left_score = left_count.saturating_mul(left.len().saturating_sub(2));
        let right_score = right_count.saturating_mul(right.len().saturating_sub(2));
        right_score
            .cmp(&left_score)
            .then(right.len().cmp(&left.len()))
            .then(left.cmp(right))
    });
    candidates.truncate(256);
    candidates.into_iter().map(|(value,_)|value).collect()
}

fn tokenized_package(source: &str) -> Option<TokenizedPayload> {
    if source.len() < TOKEN_MIN_BYTES {
        return None;
    }
    let phrases = token_candidates(source);
    let matcher = aho_corasick::AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&phrases)
        .expect("bounded token candidates compile");
    let mut counts = vec![0usize; phrases.len()];
    for found in matcher.find_iter(source) {
        counts[found.pattern().as_usize()] += 1;
    }
    let dictionary: Vec<_> = phrases
        .into_iter()
        .zip(counts)
        .filter_map(|(phrase, count)| {
            let gain = count
                .saturating_mul(phrase.len().saturating_sub(2))
                .saturating_sub(phrase.len() + 3);
            (count >= 2 && gain > 32).then_some(phrase)
        })
        .take(TOKEN_MAX_DICTIONARY)
        .collect();
    if dictionary.is_empty() {
        return None;
    }
    let matcher = aho_corasick::AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&dictionary)
        .expect("bounded token dictionary compiles");
    let codes: Vec<_> = (2..=u8::MAX)
        .filter(|code| *code != b'\n' && *code != b'\r')
        .take(dictionary.len())
        .collect();
    let mut packed = Vec::with_capacity(source.len());
    packed.push(dictionary.len() as u8);
    for (&code, phrase) in codes.iter().zip(&dictionary) {
        packed.push(code);
        packed.extend_from_slice(&(phrase.len() as u16).to_be_bytes());
        packed.extend_from_slice(phrase);
    }
    let bytes = source.as_bytes();
    let mut previous_end = 0;
    // Match only original bytes so codes can never be consumed as later tokens.
    for found in matcher.find_iter(bytes) {
        append_escaped_marker(&mut packed, &bytes[previous_end..found.start()], TOKEN_MARKER);
        packed.extend_from_slice(&[TOKEN_MARKER, codes[found.pattern().as_usize()]]);
        previous_end = found.end();
    }
    append_escaped_marker(&mut packed, &bytes[previous_end..], TOKEN_MARKER);
    (source.len().saturating_sub(packed.len()) >= TOKEN_MIN_GAIN_BYTES)
        .then_some(TokenizedPayload { bytes: packed })
}

fn joined<T>(handle: std::thread::ScopedJoinHandle<'_, T>) -> T {
    handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// The slower codec only runs on payloads this large.
const LZMA_MIN_BYTES: usize = 256 * 1024;

fn lzma_candidate(bytes: &[u8]) -> Option<Vec<u8>> {
    (bytes.len() >= LZMA_MIN_BYTES).then(|| crate::lzma::compress(bytes)).flatten()
}

/// Both codecs for one prepared payload, run side by side.
fn both_codecs(bytes: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    std::thread::scope(|scope| {
        let lz = scope.spawn(|| compress_bytes_lz(bytes));
        let lzma = lzma_candidate(bytes);
        (joined(lz), lzma)
    })
}

fn choose_compression(payload: &str, marker: u8, token_pack: bool) -> Option<CompressionChoice> {
    if payload.len() < MIN_PACK_BYTES {
        return None;
    }
    // Every candidate is independent, so they are computed at once; the selection
    // below keeps the original order and rules, so the chosen encoding is unchanged.
    let ((raw_lz, raw_lzma), numeric, tokenized) = std::thread::scope(|scope| {
        let numeric = scope.spawn(|| pack_numeric_literals(payload, marker).map(|numeric| {
            let codecs = both_codecs(&numeric.bytes);
            (numeric, codecs)
        }));
        let tokenized = scope.spawn(|| token_pack.then(|| tokenized_package(payload)).flatten().map(|tokenized| {
            let codecs = both_codecs(&tokenized.bytes);
            (tokenized, codecs)
        }));
        let raw = both_codecs(payload.as_bytes());
        (raw, joined(numeric), joined(tokenized))
    });
    let mut best = raw_lz.map(|bytes| CompressionChoice {
        codec:LoaderCodec::Lz,
        bytes,
        decoded_bytes: payload.len(),
        tokenized: false,
        number_packed: false,
    });
    if let Some(bytes)=raw_lzma {
        if best.as_ref().is_none_or(|current|bytes.len()+8192<current.bytes.len()) {
            best=Some(CompressionChoice {codec:LoaderCodec::Lzma,bytes,decoded_bytes:payload.len(),tokenized:false,number_packed:false});
        }
    }
    if let Some((numeric, (numeric_lz, numeric_lzma))) = numeric {
        debug_assert!(numeric.replacements >= MIN_NUMERIC_REPLACEMENTS || numeric.packed_strings>0);
        if let Some(bytes) = numeric_lz {
            if best
                .as_ref()
                .is_none_or(|current| bytes.len() < current.bytes.len())
            {
                best = Some(CompressionChoice {
                    codec:LoaderCodec::Lz,
                    bytes,
                    decoded_bytes: numeric.bytes.len(),
                    tokenized: false,
                    number_packed: true,
                });
            }
        }
        if let Some(bytes)=numeric_lzma {
            if best.as_ref().is_none_or(|current|bytes.len()+8192<current.bytes.len()) {
                best=Some(CompressionChoice {codec:LoaderCodec::Lzma,bytes,decoded_bytes:numeric.bytes.len(),tokenized:false,number_packed:true});
            }
        }
    }
    {
        if let Some((tokenized, (tokenized_lz, tokenized_lzma))) = tokenized {
            if let Some(bytes) = tokenized_lz {
                if best
                    .as_ref()
                    .is_none_or(|current| bytes.len() < current.bytes.len())
                {
                    best = Some(CompressionChoice {
                        codec:LoaderCodec::Lz,
                        bytes,
                        decoded_bytes: tokenized.bytes.len(),
                        tokenized: true,
                        number_packed: false,
                    });
                }
            }
            if let Some(bytes)=tokenized_lzma {
                if best.as_ref().is_none_or(|current|bytes.len()+8192<current.bytes.len()) {
                    best=Some(CompressionChoice {codec:LoaderCodec::Lzma,bytes,decoded_bytes:tokenized.bytes.len(),tokenized:true,number_packed:false});
                }
            }
        }
    }
    if std::env::var_os("LUARIS_PROFILE").is_some() {if let Some(selected)=&best {
        let mut frequencies=[0usize;256];for &byte in &selected.bytes {frequencies[byte as usize]+=1;}
        let total=selected.bytes.len()as f64;
        let entropy=frequencies.into_iter().filter(|&n|n>0).map(|n|{let p=n as f64/total;-p*p.log2()}).sum::<f64>();
        eprintln!("[profile] loader LZ: {} bytes, {entropy:.4} bits/byte",selected.bytes.len());
    }}
    best
}

fn token_decoder_source(name:&str,expected:usize)->String {
    format!(r#"local function {name}(s)
local function bad() error('LUARIS_PAYLOAD_STREAM',0) end
local marker=string.char(1) local p=2 local n=s:byte(1) local dictionary={{}}
if not n or n>{TOKEN_MAX_DICTIONARY} then bad() end
for i=1,n do
 if p+2>#s then bad() end local code=s:byte(p) local length=s:byte(p+1)*256+s:byte(p+2) p=p+3
 if code<2 or code==10 or code==13 or dictionary[code] or length<3 or p+length-1>#s then bad() end
 dictionary[code]=s:sub(p,p+length-1) p=p+length
end
local find,gsub=string.find,string.gsub local at,total=p,0
while true do
 local nextMarker=find(s,marker,at,true)
 if not nextMarker then total=total+#s-at+1 break end
 total=total+nextMarker-at
 local code=s:byte(nextMarker+1) if not code then bad() end
 if code==0 then total=total+1 else local word=dictionary[code] if not word then bad() end total=total+#word end
 if total>{expected} then bad() end at=nextMarker+2
end
if total~={expected} then bad() end
return (gsub(s:sub(p),marker..'(.)',function(code) local value=code:byte() if value==0 then return marker end local word=dictionary[value] if not word then bad() end return word end))
end"#)
}

fn number_channel_decoder_source(name: &str, marker: u8, channel: NumberChannel, expected: usize) -> String {
    let NumberChannel { skeleton_bytes, replacements } = channel;
    format!(r#"local function {name}(s)
 local function bad() error("LUARIS_PAYLOAD_STREAM",0) end
 local length=#s
 if length<{skeleton_bytes}+{replacements} or length>{skeleton_bytes}+8*{replacements} then bad() end
 local byte,sub,gsub,format=string.byte,string.sub,string.gsub,string.format
 local marker=string.char({marker})
 local position,seen,remaining={skeleton_bytes}+1,0,{expected}-{skeleton_bytes}
 local small={{}}
 for value=0,127 do small[value]=tostring(value) end
 local function replace()
  seen=seen+1
  if seen>{replacements} then bad() end
  local part=byte(s,position) position=position+1
  if part==nil then bad() end
  local text=small[part]
  if text==nil then
   local value,power=part-128,128
   while part>=128 do
    part=byte(s,position) position=position+1
    if part==nil or (power==562949953421312 and part>15) then bad() end
    value=value+(part%128)*power power=power*128
   end
   if part==0 then bad() end
   if value<1000000000000 then text=tostring(value) else text=format("%.0f",value) end
  end
  remaining=remaining-(#text-1)
  if remaining<0 then bad() end
  return text
 end
 local ok,result,count=pcall(gsub,sub(s,1,{skeleton_bytes}),marker,replace)
 s=nil
 if not ok then error(result,0) end
 if count~={replacements} or seen~={replacements} or position~=length+1 or remaining~=0 or #result~={expected} then bad() end
 return result
end"#)
}

fn encode_packed_transport(compressed: &CompressionChoice, protocol: &LoaderProtocol, alphabet: &str) -> PackedTransport {
    let entropy = compress_entropy(&compressed.bytes);
    let bytes = entropy.as_ref().map_or(compressed.bytes.as_slice(), |(bytes, _)| bytes.as_slice());
    let byte_count = bytes.len();
    let encoded = encode_dense(&encode_rounds(bytes, &protocol.rounds), alphabet);
    PackedTransport { encoded, byte_count, entropy: entropy.map(|(_, lengths)| lengths) }
}

fn packed_literal_bytes(encoded: &str, parts: usize) -> usize {
    split_string(encoded, parts).iter().map(|chunk| lua_literal(chunk).len()).sum()
}

fn build_packed_shell(
    payload: &str,
    options: MultiLoaderOptions,
    layers: usize,
) -> Result<Option<PackedLoaderResult>, String> {
    let mut rng = ShellRng::new(options.seed);
    let number_marker = 2 + rng.pick(7) as u8;
    let token_pack = payload.len()>=256*1024 || std::env::var("LUARIS_TOKEN_PACK").is_ok_and(|value| value == "1");
    let Some(mut compressed) = choose_compression(payload, number_marker, token_pack) else {
        return Ok(None);
    };
    let protocol = build_protocol(&mut rng, layers);
    let alphabet = shuffled_alphabet(&mut rng, DENSE_ALPHABET);
    let mut transport = encode_packed_transport(&compressed, &protocol, &alphabet);
    let names = generated_names(&mut rng, 14);
    let (
        data,
        rounds,
        decode,
        lookup,
        load,
        guard,
        fail,
        xor,
        dense,
        inflate,
        expand,
        numbers,
        alphabet_var,
        source,
    ) = (
        &names[0], &names[1], &names[2], &names[3], &names[4], &names[5], &names[6], &names[7],
        &names[8], &names[9], &names[10], &names[11], &names[12], &names[13],
    );
    let mut used: HashSet<String> = names.iter().cloned().collect();
    let loaded = fake_identifier(&mut rng, &mut used);
    let mut lines = vec![emit_protocol(rounds, &protocol)];
    let alphabet_parts = 3 + rng.pick(3);
    lines.extend(emit_scattered_string(
        &mut rng,
        alphabet_var,
        &alphabet,
        alphabet_parts,
    ));
    lines.push(format!(
        "local {lookup}={{}} for i=1,#{alphabet_var} do {lookup}[{alphabet_var}:byte(i)]=i-1 end"
    ));
    let data_parts = 7 + rng.pick(7);
    // A separate number stream lets LZMA match code across different literals.
    let mut channel_decoder = None;
    if payload.len() >= MIN_NUMBER_CHANNEL_BYTES && compressed.codec == LoaderCodec::Lzma {
        if let Some((package, channel)) = pack_number_channel(payload, number_marker) {
            if channel.replacements >= MIN_NUMERIC_REPLACEMENTS {
                if let Some(bytes) = crate::lzma::compress(&package) {
                    if bytes.len() + 8192 < compressed.bytes.len() {
                        let candidate = CompressionChoice {
                            codec: LoaderCodec::Lzma,
                            bytes,
                            decoded_bytes: package.len(),
                            tokenized: false,
                            number_packed: false,
                        };
                        let wire = encode_packed_transport(&candidate, &protocol, &alphabet);
                        let decoder = number_channel_decoder_source(numbers, number_marker, channel, payload.len());
                        let entropy_bytes = wire.entropy.as_ref().map_or(0, |lengths| {
                            huffman_decoder_source(numbers, wire.byte_count, candidate.bytes.len(), lengths).len()
                        });
                        // Price the emitted string literals and added decoders.
                        // Keep a margin for surrounding shell and identifier sizes.
                        let cost = packed_literal_bytes(&wire.encoded, data_parts) + decoder.len() + entropy_bytes + 8192;
                        if cost < packed_literal_bytes(&transport.encoded, data_parts) {
                            compressed = candidate;
                            transport = wire;
                            channel_decoder = Some(decoder);
                        }
                    }
                }
            }
        }
    }
    let number_channel = channel_decoder.is_some();
    lines.extend(emit_scattered_string(&mut rng, data, &transport.encoded, data_parts));
    lines.push(format!("local function {xor}(a,b)"));
    lines.push("if bit32 and bit32.bxor then return bit32.bxor(a,b) end".to_owned());
    lines.push("local r,p=0,1".to_owned());
    lines.push("while a>0 or b>0 do local x=a%2 local y=b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end".to_owned());
    lines.push("return r end".to_owned());
    let base = alphabet.len();
    lines.push(dense_decode_source(dense, xor, base, transport.byte_count, layers));
    lines.push(format!("local function {decode}(s,l,k) return {dense}(s,l,k) end"));
    if compressed.codec==LoaderCodec::Lzma {
        lines.push(crate::lzma::outer_decoder(inflate,compressed.decoded_bytes));
    }else{
    let buffer_inflate = fake_identifier(&mut rng, &mut used);
    lines.push(buffer_lz_table_decoder(&buffer_inflate, compressed.decoded_bytes));
    lines.push(format!("local function {inflate}(a,al)"));
    lines.push(format!("local fast={buffer_inflate}(a,al) if fast~=nil then return fast end"));
    lines.push("local o,on,i={},0,1".to_owned());
    lines.push("while i<=al do local f=a[i] or 0 i=i+1 local b=1 while b<256 and i<=al do if f%(2*b)>=b then on=on+1 o[on]=string.char(a[i] or 0) i=i+1 else if i+2>al then i=al+1 break end local h=a[i] or 0 local l=a[i+1] or 0 local n=(a[i+2] or 0)+4 i=i+3 local p=on-(h*256+l)+1 if p<1 then error(70031,0) end for j=0,n-1 do on=on+1 o[on]=o[p+j] end end b=b*2 end end".to_owned());
    lines.push("return table.concat(o) end".to_owned());
    }
    if compressed.tokenized {
        lines.push(token_decoder_source(expand,payload.len()));
    }
    if compressed.number_packed {
        lines.push(numeric_decoder_source(numbers, number_marker));
    }
    lines.extend(channel_decoder);
    lines.push(format!("local {load}={}", payload_loader(options.lua_lexical_env)));
    lines.extend(emit_loader_guard(&LoaderGuardConfig {
        load_var: load,
        guard_var: guard,
        fail_var: fail,
        nonce: rng.next_u32(),
        fail_code: None,
        compatibility_mode: options.external_compatibility,
    })?);
    if let Some(lengths)=&transport.entropy {
        let entropy_name=fake_identifier(&mut rng,&mut used);
        let stream=fake_identifier(&mut rng,&mut used);let finish=fake_identifier(&mut rng,&mut used);
        lines.push(huffman_decoder_source(&entropy_name,transport.byte_count,compressed.bytes.len(),lengths));
        lines.push(format!("local {stream},{finish}={entropy_name}({decode}({data},{lookup},{rounds}))"));
        lines.push(format!("local {source}={inflate}({stream},{}) {finish}() {stream},{finish}=nil,nil",compressed.bytes.len()));
        if compressed.tokenized {lines.push(format!("{source}={expand}({source})"));}
        if compressed.number_packed || number_channel {lines.push(format!("{source}={numbers}({source})"));}
    }else{
        let mut decoded = format!("{inflate}({decode}({data},{lookup},{rounds}))");
        if compressed.tokenized {decoded = format!("{expand}({decoded})");}
        if compressed.number_packed || number_channel {decoded = format!("{numbers}({decoded})");}
        lines.push(format!("local {source}={decoded}"));
    }
    let integrity_nonce = rng.next_u32();
    lines.extend(emit_payload_integrity(&PayloadIntegrityConfig {
        source_var: source,
        fail_var: fail,
        payload,
        nonce: integrity_nonce,
        allow_trailing_spaces: true,
    })?);
    let compile = load_payload(&load, &source, options.lua_lexical_env);
    lines.push(format!("local {loaded}={compile}"));
    lines.push(format!("if type({loaded})~=\"function\" then {fail}() end"));
    if options.lua51_source {
        lines.push(inherit_lua51_environment(&loaded));
    }
    lines.push(format!("{source}=nil"));
    lines.push(format!("return {loaded}(...)"));
    let code = finalize_shell(options.seed, &mut rng, lines)?;
    Ok(Some(PackedLoaderResult {
        code,
        packed: true,
        codec: compressed.codec,
        tokenized: compressed.tokenized,
        number_packed: compressed.number_packed || number_channel,
        raw_bytes: payload.len(),
        compressed_bytes: transport.byte_count,
        encoded_bytes: transport.encoded.len(),
    }))
}

fn huffman_decoder_source(name:&str,encoded:usize,raw:usize,lengths:&[u8;256])->String{
    include_str!("multi_loader/huffman.lua").replace("__NAME__",name).replace("__ENCODED__",&encoded.to_string()).replace("__RAW__",&raw.to_string()).replace("__LENGTHS__",&lengths.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
}

/// Copy unchanged source spans in native string operations. A table entry for
/// every source byte made numeric transport expansion dominate large bundles'
/// temporary memory; only markers require interpreted work. The decoded source
/// still crosses the complete payload integrity gate before compilation.
fn numeric_decoder_source(name: &str, marker: u8) -> String {
    format!(r#"local function {name}(s)
 local marker=string.char({marker})
 local byte,find,sub=string.byte,string.find,string.sub
 local out,count,position,length,total,decimals={{}},0,1,#s,0
 while position<=length do
  local next_marker=find(s,marker,position,true)
  if not next_marker then if total+length-position+1>{MAX_PAYLOAD_BYTES}+7 then error("LUARIS_PAYLOAD_STREAM",0) end count=count+1 out[count]=sub(s,position) break end
  if next_marker>position then total=total+next_marker-position if total>{MAX_PAYLOAD_BYTES}+7 then error("LUARIS_PAYLOAD_STREAM",0) end count=count+1 out[count]=sub(s,position,next_marker-1) end
  position=next_marker+1
  local value=byte(s,position)
  if value==nil then error("LUARIS_PAYLOAD_STREAM",0) end
  count=count+1
  if value==0 then out[count]=marker position=position+1
  elseif value==128 and byte(s,position+1)==0 then
   position=position+2 local mode=byte(s,position) position=position+1
   if mode~=0 and mode~=1 and mode~=2 and mode~=3 then error("LUARIS_PAYLOAD_STREAM",0) end
   local radix,base=mode==0 and 85 or 95,mode==0 and 33 or 32
   local size,power=0,1
   while true do
    local part=byte(s,position) if part==nil or power>268435456 then error("LUARIS_PAYLOAD_STREAM",0) end
    position=position+1 size=size+(part%128)*power
    if part<128 then if power>1 and part==0 then error("LUARIS_PAYLOAD_STREAM",0) end break end power=power*128
   end
   if size<(mode>=2 and 18 or 40) or size>{MAX_PAYLOAD_BYTES} or size+total>{MAX_PAYLOAD_BYTES}+7 then error("LUARIS_PAYLOAD_STREAM",0) end
   local B=buffer local fast=type(B)=="table" and type(B.create)=="function" and type(B.writeu32)=="function" and type(B.writeu8)=="function" and type(B.tostring)=="function"
   if mode>=2 then
    local countBytes=(size-2)/4
    if countBytes%1~=0 or countBytes<4 or position+countBytes-1>length then error("LUARIS_PAYLOAD_STREAM",0) end
    local quote=mode==2 and 34 or 39 local target=fast and B.create(size) or {{string.char(quote)}}
    if fast then B.writeu8(target,0,quote) B.writeu8(target,size-1,quote)
    elseif not decimals then decimals={{}} for value=0,255 do decimals[value+1]=string.format("\\%03d",value) end end
    for i=0,countBytes-1 do
     local value=byte(s,position+i)
     if fast then B.writeu32(target,1+i*4,92+(48+math.floor(value/100))*256+(48+math.floor(value/10)%10)*65536+(48+value%10)*16777216)
     else target[i+2]=decimals[value+1] end
    end
    if not fast then target[countBytes+2]=string.char(quote) end
    out[count]=fast and B.tostring(target) or table.concat(target) position=position+countBytes
   else
   local groups=math.floor(size/5) local flags=math.floor((groups+7)/8) local tail=size%5
   local start=position+flags local finish=start+groups*4+tail-1
   if finish>length then error("LUARIS_PAYLOAD_STREAM",0) end
   if groups%8~=0 and byte(s,position+flags-1)>=2^(groups%8) then error("LUARIS_PAYLOAD_STREAM",0) end
   local target=fast and B.create(size) or {{}}
   for group=0,groups-1 do
    local offset=start+group*4
    local value=byte(s,offset)+byte(s,offset+1)*256+byte(s,offset+2)*65536+byte(s,offset+3)*16777216
    local flag=math.floor(byte(s,position+math.floor(group/8))/2^(group%8))%2 value=value+flag*4294967296
    if value>=radix^5 then error("LUARIS_PAYLOAD_STREAM",0) end
    local a=value%radix+base value=math.floor(value/radix)
    local b=value%radix+base value=math.floor(value/radix)
    local c=value%radix+base value=math.floor(value/radix)
    local d=value%radix+base local e=math.floor(value/radix)+base
    if fast then B.writeu32(target,group*5,a+b*256+c*65536+d*16777216) B.writeu8(target,group*5+4,e)
    else target[group+1]=string.char(a,b,c,d,e) end
   end
   local ending=""
   for i=1,tail do local value=byte(s,start+groups*4+i-1) if value<base or value>=base+radix then error("LUARIS_PAYLOAD_STREAM",0) end
    if fast then B.writeu8(target,groups*5+i-1,value) else ending=ending..string.char(value) end
   end
   out[count]=fast and B.tostring(target) or table.concat(target)..ending position=finish+1
   end
  else
   local number,power=0,1
   while true do
    value=byte(s,position)
    if value==nil or power>562949953421312 then error("LUARIS_PAYLOAD_STREAM",0) end
    position=position+1 number=number+(value%128)*power
    if value<128 then break end
    power=power*128
   end
   if number>9007199254740991 then error("LUARIS_PAYLOAD_STREAM",0) end
   -- tostring may round a large integer or use exponent notation, changing
   -- the authenticated source bytes even when the numeric value is valid.
   if number<1000000000000 then out[count]=tostring(number) else out[count]=string.format("%.0f",number) end
  end
  total=total+#out[count] if total>{MAX_PAYLOAD_BYTES}+7 then error("LUARIS_PAYLOAD_STREAM",0) end
 end
 return table.concat(out)
end"#)
}

/// Always wrap a payload when at least one layer is requested.
pub fn wrap_in_loader_chain(payload: &str, options: MultiLoaderOptions) -> Result<String, String> {
    checked_payload(payload)?;
    if options.layers == 0 {
        return Ok(payload.to_owned());
    }
    build_basic_shell(payload, options, usize::from(options.layers.clamp(1, 3)))
}

/// Attempt a compressed loader shell, returning an explicit passthrough result
/// when the bounded codec cannot save enough bytes.
pub fn wrap_packed_in_loader_chain(
    payload: &str,
    options: MultiLoaderOptions,
) -> Result<PackedLoaderResult, String> {
    checked_payload(payload)?;
    if options.layers == 0 {
        return Ok(PackedLoaderResult {
            code: payload.to_owned(),
            packed: false,
            codec: LoaderCodec::None,
            tokenized: false,
            number_packed: false,
            raw_bytes: payload.len(),
            compressed_bytes: 0,
            encoded_bytes: 0,
        });
    }
    let layers = usize::from(options.layers.clamp(1, 3));
    if let Some(result) = build_packed_shell(payload, options, layers)? {
        Ok(result)
    } else {
        Ok(PackedLoaderResult {
            code: payload.to_owned(),
            packed: false,
            codec: LoaderCodec::None,
            tokenized: false,
            number_packed: false,
            raw_bytes: payload.len(),
            compressed_bytes: 0,
            encoded_bytes: 0,
        })
    }
}

/// Encode integer tables without recognizable comma-separated constants.
pub fn encode_disguised_ints(values: &[u32], alphabet: &str, key: u32) -> Result<String, String> {
    let symbols = alphabet.as_bytes();
    if symbols.len() < 2 || symbols.len() > 255 {
        return Err("disguise alphabet must contain 2 to 255 ASCII bytes".to_owned());
    }
    if !alphabet.is_ascii()
        || symbols.iter().copied().collect::<HashSet<_>>().len() != symbols.len()
    {
        return Err("disguise alphabet must contain unique ASCII bytes".to_owned());
    }
    let base = symbols.len() as u64;
    let capacity = base * base * base;
    let mut output = String::with_capacity(values.len() * 3);
    for value in values {
        let shifted = u64::from(*value) + u64::from(key);
        if shifted >= capacity {
            return Err("disguised integer exceeds alphabet capacity".to_owned());
        }
        output.push(symbols[(shifted % base) as usize] as char);
        output.push(symbols[((shifted / base) % base) as usize] as char);
        output.push(symbols[((shifted / (base * base)) % base) as usize] as char);
    }
    Ok(output)
}

pub fn decode_disguised_ints(encoded: &str, alphabet: &str, key: u32) -> Result<Vec<u32>, String> {
    if !encoded.len().is_multiple_of(3) {
        return Err("disguised integer payload must be a multiple of three".to_owned());
    }
    let mut positions = [u16::MAX; 256];
    let symbols = alphabet.as_bytes();
    if symbols.len() < 2 || !alphabet.is_ascii() {
        return Err("invalid disguise alphabet".to_owned());
    }
    for (index, symbol) in symbols.iter().enumerate() {
        if positions[*symbol as usize] != u16::MAX {
            return Err("disguise alphabet contains duplicate bytes".to_owned());
        }
        positions[*symbol as usize] = index as u16;
    }
    let base = symbols.len() as u64;
    encoded
        .as_bytes()
        .chunks_exact(3)
        .map(|chunk| {
            let a = positions[chunk[0] as usize];
            let b = positions[chunk[1] as usize];
            let c = positions[chunk[2] as usize];
            if a == u16::MAX || b == u16::MAX || c == u16::MAX {
                return Err("disguised integer uses a byte outside the alphabet".to_owned());
            }
            let shifted = u64::from(a) + u64::from(b) * base + u64::from(c) * base * base;
            let value = shifted
                .checked_sub(u64::from(key))
                .ok_or_else(|| "disguised integer underflow".to_owned())?;
            u32::try_from(value).map_err(|_| "disguised integer overflow".to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        process::{Command, Stdio},
        sync::atomic::{AtomicU64, Ordering},
    };

    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn execute_with_luau(source: &str) -> Option<String> {
        if Command::new("luau")
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            return None;
        }
        let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let mut path: PathBuf = std::env::temp_dir();
        path.push(format!("luaris-loader-{}-{id}.luau", std::process::id()));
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

    fn run_loader(code: &str) -> Option<String> {
        execute_with_luau(&format!(
            "local function __luaris_run(...)\n{code}\nend\nprint('LUARIS_RESULT:'..tostring(__luaris_run()))"
        ))
    }

    fn parses_with_large_stack(source: &str) -> bool {
        let source = source.to_owned();
        std::thread::Builder::new()
            .stack_size(128 * 1024 * 1024)
            .spawn(move || luaris_ast::parse(&source).is_ok())
            .expect("start parser thread")
            .join()
            .expect("parser thread must complete")
    }

    fn options(seed: u64, layers: u8) -> MultiLoaderOptions {
        MultiLoaderOptions {
            seed,
            layers,
            external_compatibility: true,
            ..Default::default()
        }
    }

    fn assert_numeric_roundtrip(payload:&str) {
        let numeric=pack_numeric_literals(payload,3).expect("exercise numeric transport independently of compressor selection");
        let source=format!("{} local actual=expand({}) assert(actual=={}) return true",numeric_decoder_source("expand",3),crate::string_encrypt::lua_bytes(&numeric.bytes),crate::string_encrypt::lua_bytes(payload.as_bytes()));
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&source,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));}
    }

    #[test]
    fn fused_dense_transport_preserves_all_bytes_rounds_and_fallbacks() {
        let mut harness = String::from("local env=getfenv(0) local originalBuffer,originalBits=buffer,bit32 local read=buffer.readu8\n");
        for layers in 1..=3 {
            for size in [0, 1, 2, 31, 32, 33, 8192, 65536] {
                let mut rng = ShellRng::new(7000 + size as u64 + layers as u64);
                let protocol = build_protocol(&mut rng, layers);
                let alphabet = shuffled_alphabet(&mut rng, DENSE_ALPHABET);
                // Every byte value at every pad position, plus boundary tails.
                let bytes: Vec<u8> = (0..size).map(|i| (i / PROTOCOL_PAD_LEN) as u8).collect();
                let encoded = encode_dense(&encode_rounds(&bytes, &protocol.rounds), &alphabet);
                harness.push_str("do\n");
                harness.push_str(&emit_protocol("rounds", &protocol));
                harness.push_str(&format!("\nlocal alphabet={} local encoded={} local map={{}} for i=1,#alphabet do map[string.byte(alphabet,i)]=i-1 end\n", lua_literal(&alphabet), lua_literal(&encoded)));
                harness.push_str("local function xor(a,b) local r,p=0,1 while a>0 or b>0 do local x,y=a%2,b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end\n");
                harness.push_str(&dense_decode_source("decode", "xor", alphabet.len(), size, layers));
                harness.push_str(&format!(r#"
for mode=1,3 do
 env.buffer=mode==1 and originalBuffer or {{}}
 if mode==3 then env.bit32={{}} else env.bit32=originalBits end
 local output,count=decode(encoded,map,rounds)
 assert(count=={size},'count mode '..mode..' size {size}: '..count) assert(type(output)==(mode==1 and "buffer" or "table"),'destination mode '..mode..': '..type(output))
 for i=1,count do local actual=mode==1 and read(output,i-1) or output[i] assert(actual==math.floor((i-1)/32)%256) end
 assert(not pcall(decode,encoded..string.char(0),map,rounds))
 assert(not pcall(decode,encoded..string.sub(alphabet,1,2),map,rounds))
 if #encoded>2 then assert(not pcall(decode,string.sub(encoded,1,#encoded-2),map,rounds)) end
end
env.buffer,env.bit32=originalBuffer,originalBits
end
"#));
            }
        }
        harness.push_str("print('LUARIS_RESULT:fused-rounds-ok')");
        assert_eq!(execute_with_luau(&harness).as_deref(), Some("LUARIS_RESULT:fused-rounds-ok"));
    }

    #[test]
    fn diagnostic_labels_bind_each_loader_round() {
        use crate::onyx_vm::language::tests::execute;

        let options = options(73, 3);
        let body = format!("local n=0;{} return n,...", "n=n+1;".repeat(12000));
        let basic = wrap_in_loader_chain(&body, options).unwrap();
        let packed = wrap_packed_in_loader_chain(&body, options).unwrap();
        assert!(packed.packed);
        for (code, packed) in [(basic, false), (packed.code, true)] {
            let mut rng = ShellRng::new(options.seed);
            if packed {
                rng.pick(7); // The packed shell reserves a number marker first.
            }
            let protocol = build_protocol(&mut rng, usize::from(options.layers));
            let selected: HashSet<_> = protocol.rounds.iter().flat_map(|round| round.label_slots).collect();
            assert_eq!(selected.len(), 6);
            assert_eq!(protocol.labels.len(), 12);
            assert!(protocol.labels.iter().all(|label| code.matches(label).count() == 1));

            let mut harness = format!("local function intact(...) {code}\nend\n");
            harness.push_str("local a,b,c,d=intact(nil,false,7) assert(a==12000 and b==nil and c==false and d==7)\n");
            for (slot, label) in protocol.labels.iter().enumerate() {
                let changed = code.replacen(label, "", 1);
                let expected = if selected.contains(&slot) { "not ok" } else { "ok and result==12000" };
                use std::fmt::Write;
                writeln!(harness, "do local function changed(...) {changed}\nend local ok,result=pcall(changed,nil,false,7) assert({expected}) end").unwrap();
            }
            harness.push_str("return true");
            for lua51 in [false, true] {
                assert_eq!(execute(&harness, lua51), execute("return true", lua51));
            }
        }
    }

    #[test]
    fn zero_layers_is_an_exact_passthrough() {
        let payload = "return 'hello'";
        assert_eq!(
            wrap_in_loader_chain(payload, options(1, 0)).unwrap(),
            payload
        );
        let packed = wrap_packed_in_loader_chain(payload, options(1, 0)).unwrap();
        assert!(!packed.packed);
        assert_eq!(packed.codec, LoaderCodec::None);
        assert_eq!(packed.code, payload);
    }

    #[test]
    fn basic_shell_is_deterministic_polymorphic_and_runnable() {
        let payload = "local total=0;for i=1,40 do total=total+i*3 end;return total";
        let first = wrap_in_loader_chain(payload, options(123_456_789, 3)).unwrap();
        assert_eq!(
            first,
            wrap_in_loader_chain(payload, options(123_456_789, 3)).unwrap()
        );
        assert_ne!(
            first,
            wrap_in_loader_chain(payload, options(123_456_790, 3)).unwrap()
        );
        assert!(parses_with_large_stack(&first));
        assert_eq!(run_loader(&first).as_deref(), Some("LUARIS_RESULT:2460"));
    }

    #[test]
    fn layer_count_is_clamped_to_three() {
        let payload = "return 17";
        assert_eq!(
            wrap_in_loader_chain(payload, options(77, 3)).unwrap(),
            wrap_in_loader_chain(payload, options(77, u8::MAX)).unwrap()
        );
    }

    #[test]
    fn compatibility_shells_execute_across_many_seeds() {
        let payload = "local s='🙂漢字-é';return s..':'..tostring(#s)";
        for seed in 1..=64 {
            let code = wrap_in_loader_chain(payload, options(seed, 3)).unwrap();
            assert_eq!(
                run_loader(&code).as_deref(),
                Some("LUARIS_RESULT:🙂漢字-é:13"),
                "seed {seed}"
            );
        }
    }

    #[test]
    fn packed_lz_shell_is_compact_hidden_and_runnable() {
        let payload = format!(
            "local packed_payload_counter=0;{};return packed_payload_counter",
            std::iter::repeat_n("packed_payload_counter=packed_payload_counter+1", 12_000)
                .collect::<Vec<_>>()
                .join(";")
        );
        let packed = wrap_packed_in_loader_chain(&payload, options(987_654_321, 3)).unwrap();
        assert!(packed.packed);
        assert_eq!(packed.codec, LoaderCodec::Lz);
        assert!(packed.code.len() < payload.len() / 2);
        // A generated loop can legitimately spell `x=x+1` after minification.
        assert!(!packed.code.contains("packed_payload_counter"));
        assert!(parses_with_large_stack(&packed.code));
        assert_eq!(
            run_loader(&packed.code).as_deref(),
            Some("LUARIS_RESULT:12000")
        );
    }

    #[test]
    fn numeric_literal_pack_preserves_markers_and_unicode() {
        let marker = char::from(2);
        let body = (0..9_000_u64)
            .map(|index| format!("x=x+{};x=x%900719925", if index % 2 == 0 { MAX_SAFE_LUA_INTEGER - index * 7_919 } else { 100_000_000 + index * 7_919 }))
            .collect::<Vec<_>>()
            .join(";");
        let payload = format!(
            "local q=\"a{marker}b\";local r=[=[c{marker}d]=];local u=\"🙂漢字-é\";local x=0;{body};return tostring(x+string.byte(q,2)+string.byte(r,2))..\"|\"..u"
        );
        let packed = wrap_packed_in_loader_chain(&payload, options(13_579, 2)).unwrap();
        assert!(packed.packed);
        assert_eq!(packed.codec,LoaderCodec::Lzma);
        assert_numeric_roundtrip(&payload);
        assert!(!packed.code.contains("🙂漢字-é"));
        let expected = execute_with_luau(&format!(
            "local function __luaris_expected()\n{payload}\nend\nprint('LUARIS_RESULT:'..tostring(__luaris_expected()))"
        ));
        assert_eq!(run_loader(&packed.code), expected);
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&packed.code,lua51),crate::onyx_vm::language::tests::execute(&payload,lua51));}
    }

    #[test]
    fn numeric_transport_copies_spans_and_rejects_truncation() {
        let source = format!(r#"{}
local marker=string.char(3)
local prefix=string.rep("unchanged UTF-8: 漢字🙂;",20000)
assert(expand(prefix..marker..string.char(232,7).."tail") == prefix.."1000tail")
assert(expand(marker..string.char(0).."end") == marker.."end")
assert(expand("plain") == "plain" and expand("") == "")
assert(expand(marker..string.char(255,255,255,255,255,255,255,15)) == "9007199254740991")
for _,broken in ipairs({{marker,marker..string.char(128),marker..string.rep(string.char(255),9),marker..string.char(255,255,255,255,255,255,255,31)}}) do
 assert(not pcall(expand,broken))
end
print("LUARIS_RESULT:spans-ok")"#, numeric_decoder_source("expand", 3));
        assert_eq!(execute_with_luau(&source).as_deref(), Some("LUARIS_RESULT:spans-ok"));
    }

    #[test]
    fn dense_literal_transport_roundtrips_exact_spelling_and_bounds_on_both_hosts() {
        use crate::onyx_vm::language::tests::execute;
        let binary_literal=|bytes:&[u8]|format!("\"{}\"",bytes.iter().map(|byte|format!("\\{byte:03}")).collect::<String>());
        for marker in [1,7,31] {
            let mut source=format!("{} local env=getfenv(0) local original=buffer\n",numeric_decoder_source("expand",marker));
            for (base,radix) in [(33u8,85u8),(32,95)] {for size in [40,41,44,45,63,64,65,127,128,255,256,257,259,260,261,279,280,281,4096] {
                let mut bytes=(0..size).map(|i|base+(i*37%radix as usize)as u8).collect::<Vec<_>>();
                for byte in &mut bytes[size-5..] {*byte=base+radix-1;}
                let packed=pack_dense_literal(&bytes,marker).unwrap();
                assert!(packed.len()<bytes.len());
                let expected=lua_literal(std::str::from_utf8(&bytes).unwrap());
                source.push_str(&format!(r#"do local packed={} local expected={expected}
for mode=1,2 do
 env.buffer=mode==1 and original or {{}}
 assert(expand(packed)==expected,'radix {radix} size {size} mode '..mode)
 assert(expand('prefix'..packed..string.char({marker},0)..'tail')=='prefix'..expected..string.char({marker})..'tail')
 for cut=1,#packed-1 do assert(not pcall(expand,string.sub(packed,1,cut)),'accepted truncated block '..cut) end
end end
"#,binary_literal(&packed)));
            }}
            for quote in [b'"',b'\''] {for size in [4,5,7,8,16,63,64,65,66,256,513,4096] {
                let original=format!("{}{}{}",quote as char,(0..size).map(|i|format!("\\{:03}",i%256)).collect::<String>(),quote as char);
                let packed=pack_dense_literal(original.as_bytes(),marker).unwrap();
                let expected=lua_literal(&original);
                source.push_str(&format!(r#"do local packed={} local expected={expected}
for mode=1,2 do
 env.buffer=mode==1 and original or {{}} assert(expand(packed)==expected,'decimal quote {quote} size {size}')
 for cut=1,#packed-1 do assert(not pcall(expand,string.sub(packed,1,cut)),'accepted truncated decimal block '..cut) end
end end
"#,binary_literal(&packed)));
            }}
            source.push_str("env.buffer=original return true");
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
        assert!(pack_dense_literal(&vec![b'x';1024],7).is_none());
        assert!(pack_dense_literal("🙂".repeat(1024).as_bytes(),7).is_none());
    }

    #[test]
    fn dense_literal_codec_and_entropy_loader_keep_identical_source() {
        use crate::onyx_vm::language::tests::execute;
        let mut rng=ShellRng::new(991);
        let text=(0..160000).map(|i|if i%2==0 {'!'}else{(33+rng.pick(85))as u8 as char}).collect::<String>();
        let source=format!("local value={} local n=0 {} return n+#value",lua_literal(&text),"n=n+1;".repeat(8000));
        assert!(source.len()<256*1024,"keep the legacy LZ and entropy path covered");
        let packed=pack_numeric_literals(&source,7).expect("dense source spelling should compact");
        assert!(packed.packed_strings>0 && packed.bytes.len()<source.len()-16000);
        assert_numeric_roundtrip(&source);
        let built=wrap_packed_in_loader_chain(&source,options(991,3)).unwrap();
        let lz=choose_compression(&source,7,false).unwrap();
        assert!(compress_entropy(&lz.bytes).is_some(),"fixture must exercise entropy expansion");
        assert!(built.packed);
        assert_eq!(built.codec,LoaderCodec::Lz);
        for lua51 in [false,true] {assert_eq!(execute(&built.code,lua51),execute(&source,lua51),"{lua51}");}
    }

    #[test]
    fn entropy_stream_preserves_bytes_and_rejects_broken_books_and_padding() {
        use crate::onyx_vm::language::tests::execute;
        let raw=(0..400003).map(|i|if i%4==0 {(i%256)as u8}else{255}).collect::<Vec<_>>();
        let (packed,lengths)=compress_entropy(&raw).unwrap();
        let binary=format!("\"{}\"",packed.iter().map(|byte|format!("\\{byte:03}")).collect::<String>());
        let bits:usize=raw.iter().map(|&byte|usize::from(lengths[byte as usize])).sum();
        let mut bad=[0u8;256];bad[0]=1;bad[1]=1;bad[2]=1;
        let source=format!(r#"{} {}
local env=getfenv(0) local original=buffer local encoded={binary} local bytes={{}}
for i=1,#encoded do bytes[i]=string.byte(encoded,i) end
for mode=1,2 do
 local input=bytes env.buffer=mode==1 and original or {{}}
 if mode==1 and original then input=original.fromstring(encoded) end
 local stream,finish=expand(input,#encoded) assert(not pcall(finish))
 for i=1,400003 do
  local expected=(i-1)%4==0 and (i-1)%256 or 255 assert(stream[i]==expected,'wrong decoded byte '..i)
  if i%17==0 then assert(stream[i]==expected) end
 end finish() assert(not pcall(function()return stream[400004]end))
 assert(not pcall(expand,input,#encoded-1)) assert(not pcall(badbook,input,#encoded))
end
env.buffer={{}} local invalid={{}} for i=1,#bytes do invalid[i]=bytes[i] end invalid[1]=false
local stream=expand(invalid,#encoded) assert(not pcall(function()return stream[1]end))
if {bits}%8~=0 then
 invalid={{}} for i=1,#bytes do invalid[i]=bytes[i] end invalid[#invalid]=invalid[#invalid]+1
 stream=expand(invalid,#encoded) assert(not pcall(function()for i=1,400003 do local value=stream[i] end end),'accepted nonzero padding')
end env.buffer=original return true"#,huffman_decoder_source("expand",packed.len(),raw.len(),&lengths),huffman_decoder_source("badbook",packed.len(),raw.len(),&bad));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn token_package_round_trips_its_explicit_code_table() {
        let source = std::iter::repeat_n("local repeated_identifier=string.char(65);", 8_000)
            .collect::<String>();
        let package = tokenized_package(&source).expect("source should tokenize");
        assert!(package.bytes.len() + TOKEN_MIN_GAIN_BYTES <= source.len());
        let compressed = choose_compression(&source, 7, true).expect("source should compress");
        assert!(!compressed.bytes.is_empty());
        let compressed=crate::lzma::compress(&package.bytes).unwrap();
        let mut fixture=format!("{} {} local encoded={} local input={{}} for i=1,#encoded do input[i]=string.byte(encoded,i) end assert(expand(inflate(input,#encoded))=={}) ",
            crate::lzma::outer_decoder("inflate",package.bytes.len()),token_decoder_source("expand",source.len()),crate::string_encrypt::lua_bytes(&compressed),crate::string_encrypt::lua_bytes(source.as_bytes()));
        for invalid in [vec![],vec![1,2],vec![1,2,0,3,b'a'],vec![1,0,0,3,b'f',b'o',b'o'],vec![2,2,0,3,b'f',b'o',b'o',2,0,3,b'b',b'a',b'r'],vec![0,1],vec![0,1,2]] {
            fixture.push_str(&format!("do local ok,reason=pcall(expand,{}) assert(not ok and reason=='LUARIS_PAYLOAD_STREAM') end ",crate::string_encrypt::lua_bytes(&invalid)));
        }
        fixture.push_str(&format!("{} assert(expandMarker(string.char(0,1,0))==string.char(1)) return true",token_decoder_source("expandMarker",1)));
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&fixture,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));}
    }

    #[test]
    fn number_channel_keeps_exact_source_and_rejects_malformed_tapes() {
        use crate::onyx_vm::language::tests::execute;
        use crate::string_encrypt::lua_bytes;

        let marker = 3;
        let original = "local x123='9001'; local y456=[=[789]=] -- 321\n--[==[654]==]\nlocal z=`outer {({n=42}).n} {`inner {99}`} \\u{7d}`\nreturn 0,7,127,128,9007199254740991,1e+123,0x1p-123,0012,3.14,.5,9007199254740992,-300";
        let (package, channel) = pack_number_channel(original, marker).unwrap();
        assert_eq!(channel.replacements, 6);
        assert_eq!(&package[..channel.skeleton_bytes], b"local x123='9001'; local y456=[=[789]=] -- 321\n--[==[654]==]\nlocal z=`outer {({n=42}).n} {`inner {99}`} \\u{7d}`\nreturn \x03,\x03,\x03,\x03,\x03,1e+123,0x1p-123,0012,3.14,.5,9007199254740992,-\x03");
        assert!(pack_number_channel("return '\u{3}',12", marker).is_none());
        assert!(pack_number_channel("return `unterminated {42}", marker).is_none());

        let mut fixture = format!("{}\n{}\nassert(expand({})=={})\nassert(small(string.char(3,128,1))=='128')\n",
            number_channel_decoder_source("expand", marker, channel, original.len()),
            number_channel_decoder_source("small", marker, NumberChannel { skeleton_bytes: 1, replacements: 1 }, 3),
            lua_bytes(&package), lua_bytes(original.as_bytes()));
        for invalid in [
            vec![3, 128],                           // unterminated
            vec![3, 128, 0],                        // redundant group
            vec![3, 128, 128, 128, 128, 128, 128, 128, 16], // outside exact range
            vec![3, 128, 128, 128, 128, 128, 128, 128, 128, 1], // ninth group
            vec![3, 128, 1, 1],                     // trailing value
            vec![b'x', 128, 1],                     // missing marker
            vec![3, 1],                             // wrong restored length
            vec![3, 255, 127],                      // exceeds growth bound
        ] {
            fixture.push_str(&format!("do local ok,reason=pcall(small,{}) assert(not ok and reason=='LUARIS_PAYLOAD_STREAM') end\n", lua_bytes(&invalid)));
        }
        fixture.push_str("return true");
        for lua51 in [false, true] {
            assert_eq!(execute(&fixture, lua51), execute("return true", lua51));
        }
    }

    #[test]
    fn token_expansion_rejects_wrong_lengths_before_allocating_the_expanded_source() {
        let source=format!(r#"{}
local env=getfenv(0) local original=string local calls=0 local hooked={{}}
for key,value in pairs(original) do hooked[key]=value end
hooked.gsub=function(...) calls=calls+1 return original.gsub(...) end env.string=hooked
local phrase=string.rep('x',4096) local entry=string.char(1,2,16,0)..phrase
for _,input in ipairs({{
 string.char(0)..'ab',string.char(0)..'abcd',
 string.char(1,2,0,3)..'foo'..string.char(1,2,1,2),
 string.char(1,2,0,3)..'foo'..string.char(1,2)..'!',
 entry..string.rep(string.char(1,2),4096),
 string.char(0,1),string.char(0,1,9)
}}) do
 calls=0 local ok,reason=pcall(expand,input)
 assert(not ok and reason=='LUARIS_PAYLOAD_STREAM' and calls==0,'expanded before validating its size')
end
for _,input in ipairs({{string.char(0)..'abc',string.char(1,2,0,3)..'foo'..string.char(1,2),entry..'abc'}}) do
 calls=0 assert(#expand(input)==3 and calls==1)
end
assert(expand(string.char(0)..'a'..string.char(1,0)..'b')=='a'..string.char(1)..'b')
env.string=original return true"#,token_decoder_source("expand",3));
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&source,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));}
    }

    #[test]
    fn disguised_integer_tables_round_trip_and_validate() {
        let alphabet: String = (33_u8..=126)
            .filter(|byte| *byte != b'\"' && *byte != b'\\')
            .map(char::from)
            .collect();
        let values = [3, 4, 5, 258, 24_577];
        for key in [1, 7, 250, 900] {
            let encoded = encode_disguised_ints(&values, &alphabet, key).unwrap();
            assert_eq!(encoded.len(), values.len() * 3);
            assert_eq!(
                decode_disguised_ints(&encoded, &alphabet, key).unwrap(),
                values
            );
            assert!(!encoded.contains('"'));
            assert!(!encoded.contains('\\'));
        }
        assert!(encode_disguised_ints(&values, "aa", 1).is_err());
        assert!(decode_disguised_ints("xx", &alphabet, 1).is_err());
    }

    #[test]
    fn generated_guards_run_before_plaintext_decode() {
        let payload = "local secret='LOADER_DUMP_SECRET';return secret";
        let code = wrap_in_loader_chain(
            payload,
            MultiLoaderOptions {
                seed: 246_813_579,
                layers: 2,
                external_compatibility: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!code.contains("LOADER_DUMP_SECRET"));
        assert!(code.contains("string.dump"));
        let capability = code.find("pcall").expect("compiler capability guard");
        let decoded = code.find("table.concat").expect("decoder");
        assert!(capability < code.len());
        assert!(decoded < code.len());
    }
}
