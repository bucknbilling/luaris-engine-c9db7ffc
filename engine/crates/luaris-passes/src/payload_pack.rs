//! Rust-owned final payload packing.
//!
//! Small/medium outputs use a seeded phrase dictionary. Large repetitive
//! outputs use a byte-oriented LZ stream with a shuffled dense transport
//! alphabet. Both shells attest the runtime compiler and bind decoded bytes
//! before calling it.

use std::collections::{BinaryHeap, HashMap, HashSet};
use std::cmp::Reverse;

use crate::loader_guard::{
    emit_loader_guard, emit_payload_integrity, inherit_lua51_environment, load_payload, payload_loader,
    LoaderGuardConfig, PayloadIntegrityConfig,
};
use crate::rng::Rng;

const STATIC_CANDIDATES: &[&str] = &[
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
const MARKER_CHARS: &[u8] = b"~|`";
const MARKER_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&*+,-./:;<=>?@^_";
const DENSE_ALPHABET: &str =
    " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}";
const LZ_MIN_BYTES: usize = 64 * 1024;
const LZ_MIN_MATCH: usize = 4;
const LZ_MAX_MATCH: usize = LZ_MIN_MATCH + 255;
const LZ_WINDOW: usize = 65_535;
const LZ_MAX_CHAIN_PROBES: usize = 256;
const LZ_SEARCH_CANDIDATES: usize = 96;

#[derive(Clone, Copy, Debug, Default)]
pub struct PayloadPackOptions {
    pub external_compatibility: bool,
    pub favor_size: bool,
    pub lua51_source: bool,
    pub lua_lexical_env: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadPackResult {
    pub size_optimized: bool,
    pub code: String,
    pub packed: bool,
    pub savings_bytes: usize,
    pub replacements: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LzCompressedPayload {
    pub raw_bytes: usize,
    pub compressed: Vec<u8>,
}

fn next_u32(rng: &mut Rng) -> u32 {
    (rng.next() >> 32) as u32
}

fn pick(rng: &mut Rng, exclusive: usize) -> usize {
    debug_assert!(exclusive > 0);
    (rng.next() % exclusive as u64) as usize
}

fn to_base36(mut value: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        return "0".to_owned();
    }
    let mut bytes = Vec::new();
    while value > 0 {
        bytes.push(DIGITS[(value % 36) as usize]);
        value /= 36;
    }
    bytes.reverse();
    String::from_utf8(bytes).expect("base36 is ascii")
}

fn wrapper_ident(rng: &mut Rng) -> String {
    const ALPHABET: &[u8] = b"IlO01";
    let length = 3 + pick(rng, 4);
    let mut value = String::from("_");
    for _ in 0..length {
        value.push(ALPHABET[pick(rng, ALPHABET.len())] as char);
    }
    let suffix = to_base36(u64::from(next_u32(rng)));
    value.push_str(&suffix[..3.min(suffix.len())]);
    value
}

fn unique_ident(rng: &mut Rng, used: &mut HashSet<String>) -> String {
    loop {
        let value = wrapper_ident(rng);
        if used.insert(value.clone()) {
            return value;
        }
    }
}

#[derive(Clone)]
struct WrapperIdentity {
    marker: char,
    names: Vec<String>,
    guard_nonce: u32,
    integrity_nonce: u32,
}

fn wrapper_identity(seed: Option<u64>) -> WrapperIdentity {
    if seed.is_none() {
        return WrapperIdentity {
            marker: '~',
            names: ["_d", "_s", "_v", "_o", "_p", "_i", "c", "_l", "_g", "_x"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            guard_nonce: 619_731,
            integrity_nonce: 72_901,
        };
    }
    let mut rng = Rng::new(seed.unwrap() ^ 0x9e37_79b9_7f4a_7c15);
    let marker = MARKER_CHARS[pick(&mut rng, MARKER_CHARS.len())] as char;
    let mut used = HashSet::new();
    let names = (0..10).map(|_| unique_ident(&mut rng, &mut used)).collect();
    WrapperIdentity {
        marker,
        names,
        guard_nonce: next_u32(&mut rng),
        integrity_nonce: next_u32(&mut rng),
    }
}

pub(crate) fn lua_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '\\' => output.push_str("\\\\"),
            '"' => output.push_str("\\\""),
            '\r' => output.push_str("\\r"),
            '\n' => output.push_str("\\n"),
            '\t' => output.push_str("\\t"),
            _ => output.push(character),
        }
    }
    output.push('"');
    output
}

fn lua_long_string(value: &str) -> Option<String> {
    if value.contains(['\n', '\r']) {
        return None;
    }
    for level in 0..=12 {
        // Stock Lua 5.1 rejects nested [[ openers at level zero even without
        // an embedded closer. Higher-level delimiters are portable to Luau.
        if level == 0 && value.contains("[[") { continue; }
        let equals = "=".repeat(level);
        let close = format!("]{equals}]");
        let combined = format!("{value}{close}");
        if combined.find(&close) == Some(value.len()) {
            return Some(format!("[{equals}[{value}{close}"));
        }
    }
    None
}

pub(crate) fn lua_literal(value: &str) -> String {
    let quoted = lua_string(value);
    match lua_long_string(value) {
        Some(long) if long.len() < quoted.len() => long,
        _ => quoted,
    }
}

pub(crate) fn split_string(value: &str, requested_parts: usize) -> Vec<String> {
    if value.is_ascii() && !value.is_empty() {
        let parts = requested_parts.clamp(1, value.len());
        return (0..parts).map(|part| {
            value[value.len() * part / parts..value.len() * (part + 1) / parts].to_owned()
        }).collect();
    }
    let boundaries: Vec<usize> = value
        .char_indices()
        .map(|(index, _)| index)
        .chain(std::iter::once(value.len()))
        .collect();
    let char_count = boundaries.len().saturating_sub(1);
    if char_count == 0 {
        return vec![String::new()];
    }
    let parts = requested_parts.clamp(1, char_count);
    let mut output = Vec::with_capacity(parts);
    let mut start = 0;
    for part in 1..parts {
        let char_index = char_count * part / parts;
        let end = boundaries[char_index];
        output.push(value[start..end].to_owned());
        start = end;
    }
    output.push(value[start..].to_owned());
    output
}

pub(crate) fn numeric_slot(slot: usize, rng: &mut Rng) -> String {
    let mask = 257 + pick(rng, 8192);
    format!("{}-{mask}", slot + mask)
}

#[cfg(test)]
fn count_occurrences(haystack: &str, needle: &str) -> usize {
    if needle.len() < 3 {
        return 0;
    }
    haystack.match_indices(needle).count()
}

fn contains_marker(value: &str) -> bool {
    MARKER_CHARS
        .iter()
        .any(|marker| value.as_bytes().contains(marker))
}

fn hex_encode(value: &str) -> String {
    let mut output = String::with_capacity(value.len() * 2);
    for byte in value.as_bytes() {
        use std::fmt::Write as _;
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

#[cfg(test)]
fn score_candidate(source: &str, phrase: &str) -> Option<(usize, usize)> {
    if phrase.len() < 4 || contains_marker(phrase) {
        return None;
    }
    let count = count_occurrences(source, phrase);
    if count < 2 {
        return None;
    }
    let score = count
        .saturating_mul(phrase.len().saturating_sub(2))
        .saturating_sub(phrase.len() + 8);
    (score > 8).then_some((score, count))
}

fn candidate_scores(source: &str, phrases: &[String]) -> Vec<Option<usize>> {
    if phrases.is_empty() { return Vec::new(); }
    let matcher = aho_corasick::AhoCorasick::new(phrases).expect("bounded literal phrases compile");
    let mut counts = vec![0usize; phrases.len()];
    let mut ends = vec![0usize; phrases.len()];
    // Each phrase must keep str::match_indices' independent non-overlap rule.
    for found in matcher.find_overlapping_iter(source) {
        let id = found.pattern().as_usize();
        if found.start() >= ends[id] {
            counts[id] += 1;
            ends[id] = found.end();
        }
    }
    phrases.iter().zip(counts).map(|(phrase,count)| {
        if phrase.len() < 4 || contains_marker(phrase) || count < 2 { return None; }
        let score = count.saturating_mul(phrase.len()-2).saturating_sub(phrase.len()+8);
        (score > 8).then_some(score)
    }).collect()
}

fn dynamic_candidates(source: &str) -> Vec<String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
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
            if index - start >= 3 {
                *counts.entry(source[start..index].to_owned()).or_default() += 1;
            }
        } else {
            index += 1;
        }
    }
    let mut values: Vec<(String, usize)> = counts
        .into_iter()
        .filter(|(_, count)| *count >= 4)
        .map(|(value, count)| {
            let score = count * value.len().saturating_sub(2);
            (value, score)
        })
        .collect();
    values.sort_by(|left, right| right.1.cmp(&left.1).then(right.0.len().cmp(&left.0.len())));
    values.into_iter().take(512).map(|entry| entry.0).collect()
}

fn sorted_candidates(source: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let phrases: Vec<String> = STATIC_CANDIDATES
        .iter()
        .map(|value| (*value).to_owned())
        .chain(dynamic_candidates(source))
        .filter(|value| seen.insert(value.clone()))
        .collect();
    let scores = candidate_scores(source, &phrases);
    let mut values: Vec<(String, usize)> = phrases.into_iter().zip(scores)
        .filter_map(|(phrase, score)| score.map(|score| (phrase,score))).collect();
    values.sort_by(|left, right| right.1.cmp(&left.1).then(right.0.len().cmp(&left.0.len())));
    values.into_iter().map(|entry| entry.0).collect()
}

fn build_dictionary_wrapper(
    payload: &str,
    decoded_payload: &str,
    dictionary: &[(char, String)],
    identity: &WrapperIdentity,
    options: PayloadPackOptions,
    seed: Option<u64>,
) -> Result<String, String> {
    let n = &identity.names;
    let (d, s, vault, order, parts, index, cap, load, guard, fail) = (
        &n[0], &n[1], &n[2], &n[3], &n[4], &n[5], &n[6], &n[7], &n[8], &n[9],
    );
    let mut rng = Rng::new(seed.unwrap_or(0x6a09_e667_f3bc_c909) ^ 0xbb67_ae85_84ca_a73b);
    let mut used: HashSet<String> = n.iter().cloned().collect();
    let loaded = unique_ident(&mut rng, &mut used);
    let chunks = split_string(payload, 7 + pick(&mut rng, 7));
    #[derive(Clone)]
    struct Entry {
        slot: usize,
        value: String,
        kind: u8,
        order: usize,
        marker: char,
    }
    let mut entries = Vec::new();
    for (chunk_index, chunk) in chunks.iter().enumerate() {
        entries.push(Entry {
            slot: 0,
            value: chunk.clone(),
            kind: 0,
            order: chunk_index,
            marker: '\0',
        });
    }
    for (marker, phrase) in dictionary {
        entries.push(Entry {
            slot: 0,
            value: hex_encode(phrase),
            kind: 1,
            order: 0,
            marker: *marker,
        });
    }
    for decoy in 0..(4 + pick(&mut rng, 5)) {
        entries.push(Entry {
            slot: 0,
            value: format!(
                "{}_{}",
                wrapper_ident(&mut rng),
                to_base36(u64::from(next_u32(&mut rng) ^ decoy as u32))
            ),
            kind: 2,
            order: 0,
            marker: '\0',
        });
    }
    let mut slots: Vec<usize> = (1..=entries.len()).collect();
    rng.shuffle(&mut slots);
    for (entry, slot) in entries.iter_mut().zip(slots) {
        entry.slot = slot;
    }
    let mut assignments: Vec<String> = entries
        .iter()
        .map(|entry| {
            format!(
                "{vault}[{}]={};",
                numeric_slot(entry.slot, &mut rng),
                lua_literal(&entry.value)
            )
        })
        .collect();
    rng.shuffle(&mut assignments);
    let mut payload_order = vec![0; chunks.len()];
    for entry in entries.iter().filter(|entry| entry.kind == 0) {
        payload_order[entry.order] = entry.slot;
    }
    let mut dictionary_assignments: Vec<String> = entries
        .iter()
        .filter(|entry| entry.kind == 1)
        .map(|entry| {
            format!(
                "{d}[string.char({})]={cap}({vault}[{}]);",
                entry.marker as u32,
                numeric_slot(entry.slot, &mut rng)
            )
        })
        .collect();
    rng.shuffle(&mut dictionary_assignments);
    let mut output = String::from("return(function(...)");
    output.push_str(&format!("local {vault}={{}};"));
    output.push_str(&assignments.join(""));
    output.push_str(&format!(
        "local {order}={{{}}};local {parts}={{}};for {index}=1,#{order} do {parts}[{index}]={vault}[{order}[{index}]]end;local {s}=table.concat({parts});local {d}={{}};local function {cap}(v)return(v:gsub(\"..\",function({index})return string.char(tonumber({index},16))end))end;",
        payload_order
            .iter()
            .map(|slot| numeric_slot(*slot, &mut rng))
            .collect::<Vec<_>>()
            .join(",")
    ));
    output.push_str(&dictionary_assignments.join(""));
    output.push_str(&format!(
        "{s}={s}:gsub(string.char({marker})..\"(.)\",function({cap})if string.byte({cap})=={marker} then return string.char({marker})end return {d}[{cap}]or string.char({marker})..{cap} end);local {load}={builtin};",
        marker = identity.marker as u32,
        builtin = payload_loader(options.lua_lexical_env)
    ));
    output.push_str(
        &emit_loader_guard(&LoaderGuardConfig {
            load_var: load,
            guard_var: guard,
            fail_var: fail,
            nonce: identity.guard_nonce,
            fail_code: None,
            compatibility_mode: options.external_compatibility,
        })?
        .join(""),
    );
    output.push_str(
        &emit_payload_integrity(&PayloadIntegrityConfig {
            source_var: s,
            fail_var: fail,
            payload: decoded_payload,
            nonce: identity.integrity_nonce,
            allow_trailing_spaces: false,
        })?
        .join(""),
    );
    let compile = load_payload(&load, &s, options.lua_lexical_env);
    output.push_str(&format!("local {loaded}=assert({compile});"));
    if options.lua51_source {
        output.push_str(&inherit_lua51_environment(&loaded));
    }
    output.push_str(&format!(
        "{s}=nil;{parts}=nil;{order}=nil;{vault}=nil;{d}=nil;return {loaded}(...)end)(...)"
    ));
    Ok(output)
}

fn key_at(bytes: &[u8], index: usize) -> Option<u32> {
    let values = bytes.get(index..index + 4)?;
    Some(
        (u32::from(values[0]) << 24)
            | (u32::from(values[1]) << 16)
            | (u32::from(values[2]) << 8)
            | u32::from(values[3]),
    )
}

fn compress_lz(bytes: &[u8]) -> Vec<u8> {
    let mut best=compress_lz_parse(bytes,false,5);
    for lazy in [false,true] {
        let candidate=compress_lz_parse(bytes,lazy,LZ_MIN_MATCH);
        if candidate.len()<best.len() {best=candidate;}
    }
    best
}

fn lz_match(bytes:&[u8],index:usize,heads:&[usize],previous:&[usize])->(usize,usize) {
    let (mut best_length,mut best_offset)=(0,0);
    if let Some(key)=key_at(bytes,index) {
        let bucket=(key.wrapping_mul(2_654_435_761)>>16) as usize;
        let mut position=heads[bucket];
        let (mut checked,mut probes)=(0,0);
        while position!=usize::MAX && index-position<=LZ_WINDOW && probes<LZ_MAX_CHAIN_PROBES {
            probes+=1;
            if key_at(bytes,position)==Some(key) {
                checked+=1;
                if checked>LZ_SEARCH_CANDIDATES {break;}
                let max=LZ_MAX_MATCH.min(bytes.len()-index);
                // A candidate that differs at the current best length cannot win.
                if best_length >= LZ_MIN_MATCH && best_length < max
                    && bytes[position + best_length] != bytes[index + best_length]
                {
                    position = previous[position & LZ_WINDOW];
                    continue;
                }
                let mut length=4;
                let left = &bytes[position..position + max];
                let right = &bytes[index..index + max];
                while length + 8 <= max && left[length..length + 8] == right[length..length + 8] {
                    length += 8;
                }
                while length < max && left[length] == right[length] {length+=1;}
                if length>best_length {
                    best_length=length;best_offset=index-position;
                    if length==max {break;}
                }
            }
            position=previous[position&LZ_WINDOW];
        }
    }
    (best_length,best_offset)
}

fn compress_lz_parse(bytes: &[u8],lazy:bool,min_match:usize) -> Vec<u8> {
    // Fixed hash chains bound matcher memory; expired links cannot be followed.
    let mut heads = vec![usize::MAX; LZ_WINDOW + 1];
    let mut previous = vec![usize::MAX; LZ_WINDOW + 1];
    let mut output = Vec::new();
    let mut index = 0;
    let mut flag_index: Option<usize> = None;
    let mut flags = 0_u8;
    let mut bit = 1_u16;

    while index < bytes.len() {
        if flag_index.is_none() {
            flag_index = Some(output.len());
            output.push(0);
        }
        let (mut best_length,best_offset)=lz_match(bytes,index,&heads,&previous);
        let mut inserted=false;
        if lazy && best_length>=min_match && best_length<LZ_MAX_MATCH {
            if let Some(key)=key_at(bytes,index) {
                let bucket=(key.wrapping_mul(2_654_435_761)>>16) as usize;
                previous[index&LZ_WINDOW]=heads[bucket];heads[bucket]=index;inserted=true;
                if lz_match(bytes,index+1,&heads,&previous).0>best_length+1 {best_length=0;}
            }
        }
        let consumed = if best_length >= min_match {
            output.extend_from_slice(&[
                ((best_offset >> 8) & 0xff) as u8,
                (best_offset & 0xff) as u8,
                (best_length - LZ_MIN_MATCH) as u8,
            ]);
            best_length
        } else {
            flags |= bit as u8;
            output.push(bytes[index]);
            1
        };
        for position in index+usize::from(inserted)..index + consumed {
            if let Some(key) = key_at(bytes, position) {
                let bucket = (key.wrapping_mul(2_654_435_761) >> 16) as usize;
                previous[position & LZ_WINDOW] = heads[bucket];
                heads[bucket] = position;
            }
        }
        index += consumed;
        bit <<= 1;
        if bit > 128 {
            output[flag_index.take().expect("flag group exists")] = flags;
            flags = 0;
            bit = 1;
        }
    }
    if let Some(group) = flag_index {
        while bit < 256 {
            flags |= bit as u8;
            output.push(0x20);
            bit <<= 1;
        }
        output[group] = flags;
    }
    output
}

/// Compress an arbitrary byte payload with the loader's bounded LZ codec.
///
/// This is crate-visible so the multi-loader can first replace large numeric
/// literals with binary varints and then reuse the exact same audited codec.
/// Keeping a single compressor prevents the two Rust-owned shells from
/// silently drifting on match limits or malformed tail handling.
pub(crate) fn compress_bytes_lz(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < LZ_MIN_BYTES {
        return None;
    }
    let compressed = compress_lz(raw);
    (compressed.len() < raw.len().saturating_sub(1024)).then_some(compressed)
}

pub(crate) fn compress_record_bytes_lz(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len()<32 { return None; }
    let compressed=compress_lz(raw);
    (compressed.len()+4<raw.len()).then_some(compressed)
}

pub(crate) fn compress_entropy(raw:&[u8])->Option<(Vec<u8>,[u8;256])> {
    if raw.len()<65536 {return None;}
    let mut frequency=[0u64;256];for &byte in raw {frequency[byte as usize]+=1;}
    let lengths=huffman_lengths(&frequency)?;
    let codes=huffman_codes(&lengths);
    let (mut accumulator,mut bits)=(0u64,0u32);let mut output=Vec::new();
    for &byte in raw {
        let width=u32::from(lengths[byte as usize]);accumulator=(accumulator<<width)|u64::from(codes[byte as usize]);bits+=width;
        while bits>=8 {bits-=8;output.push((accumulator>>bits)as u8);}
        accumulator&=(1u64<<bits)-1;
    }
    if bits!=0 {output.push((accumulator<<(8-bits))as u8);}
    (output.len()+4352<raw.len()-raw.len()/100*3).then_some((output,lengths))
}

pub fn compress_payload_lz(code: &str) -> Option<LzCompressedPayload> {
    let raw = code.as_bytes();
    let compressed = compress_bytes_lz(raw)?;
    Some(LzCompressedPayload {
        raw_bytes: raw.len(),
        compressed,
    })
}

pub(crate) fn huffman_lengths(frequency: &[u64; 256]) -> Option<[u8; 256]> {
    let mut heap = BinaryHeap::new();
    let mut parents = [usize::MAX; 511];
    for (i, &count) in frequency.iter().enumerate() {
        if count != 0 {
            heap.push(Reverse((count, i)));
        }
    }
    if heap.len() < 2 {
        return None;
    }
    let mut next = 256;
    while heap.len() > 1 {
        let Reverse((a, left)) = heap.pop()?;
        let Reverse((b, right)) = heap.pop()?;
        parents[left] = next;
        parents[right] = next;
        heap.push(Reverse((a + b, next)));
        next += 1;
    }
    let mut lengths = [0u8; 256];
    for i in 0..256 {
        if frequency[i] == 0 {
            continue;
        }
        let mut node = i;
        while parents[node] != usize::MAX {
            lengths[i] += 1;
            node = parents[node];
        }
        if lengths[i] > 24 {
            return None;
        }
    }
    Some(lengths)
}

pub(crate) fn huffman_codes(lengths: &[u8; 256]) -> [u32; 256] {
    let mut order = (0..256).filter(|&i| lengths[i] != 0).collect::<Vec<_>>();
    order.sort_unstable_by_key(|&i| (lengths[i], i));
    let (mut code, mut previous) = (0u32, 0u8);
    let mut codes = [0u32; 256];
    for i in order {
        code <<= lengths[i] - previous;
        codes[i] = code;
        code += 1;
        previous = lengths[i];
    }
    codes
}

pub(crate) fn encode_dense(bytes: &[u8], alphabet: &str) -> String {
    let symbols = alphabet.as_bytes();
    let base = symbols.len();
    let threshold = base * base - 8192;
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    let mut output = String::with_capacity(bytes.len().saturating_mul(16).div_ceil(13));
    for byte in bytes {
        buffer |= u32::from(*byte) << bits;
        bits += 8;
        if bits > 13 {
            let mut value = (buffer & 8191) as usize;
            if value >= threshold {
                buffer >>= 13;
                bits -= 13;
            } else {
                value = (buffer & 16_383) as usize;
                buffer >>= 14;
                bits -= 14;
            }
            output.push(symbols[value % base] as char);
            output.push(symbols[value / base] as char);
        }
    }
    if bits > 0 {
        output.push(symbols[buffer as usize % base] as char);
        if bits > 7 || buffer as usize >= base {
            output.push(symbols[buffer as usize / base] as char);
        }
    }
    output
}

fn shuffled_alphabet(rng: &mut Rng, value: &str, length: usize) -> String {
    let mut bytes = value.as_bytes().to_vec();
    rng.shuffle(&mut bytes);
    String::from_utf8(bytes[..length].to_vec()).expect("dense alphabet is ascii")
}

fn chain_parts(parts: &[String], alphabet: &str, initial: usize, step: usize) -> Vec<String> {
    let indices: HashMap<u8, usize> = alphabet
        .as_bytes()
        .iter()
        .enumerate()
        .map(|(index, byte)| (*byte, index))
        .collect();
    let symbols = alphabet.as_bytes();
    let mut key = initial;
    parts
        .iter()
        .map(|part| {
            let mut output = String::new();
            for (index, byte) in part.as_bytes().iter().enumerate() {
                let plain = indices[byte];
                let shifted = (plain + key + (index + 1) * step) % symbols.len();
                output.push(symbols[shifted] as char);
                key = (key + plain + index + step) % symbols.len();
            }
            output
        })
        .collect()
}

#[derive(Clone)]
struct LzIdentity {
    names: Vec<String>,
    alphabet: String,
    guard_nonce: u32,
    integrity_nonce: u32,
}

fn lz_identity(seed: Option<u64>) -> LzIdentity {
    const DEFAULTS: &[&str] = &[
        "_b", "_a", "_m", "_i", "_u", "_s", "_o", "_on", "_ub", "_n", "_v", "_ui", "_c", "_d",
        "_ds", "_do", "_don", "_sl", "_di", "_f", "_db", "_h", "_l", "_dn", "_p", "_j", "_q",
        "_qs", "_qo", "_qn", "_qk", "_qj", "_qc", "_qv", "_qw", "_ld", "_lg", "_lf",
    ];
    if seed.is_none() {
        return LzIdentity {
            names: DEFAULTS.iter().map(|value| (*value).to_owned()).collect(),
            alphabet: DENSE_ALPHABET.to_owned(),
            guard_nonce: 619_731,
            integrity_nonce: 72_901,
        };
    }
    let mut rng = Rng::new(seed.unwrap() ^ 0xc2b2_ae3d_27d4_eb4f);
    let mut used = HashSet::new();
    let names = (0..DEFAULTS.len())
        .map(|_| unique_ident(&mut rng, &mut used))
        .collect();
    let length = 91 + pick(&mut rng, 4);
    LzIdentity {
        names,
        alphabet: shuffled_alphabet(&mut rng, DENSE_ALPHABET, length),
        guard_nonce: next_u32(&mut rng),
        integrity_nonce: next_u32(&mut rng),
    }
}

/// Luau's byte buffers avoid a table slot per decompressed byte. Keep the
/// portable decoder below for hosts without this capability; malformed streams
/// never fall back, and the existing payload integrity gate still runs afterward.
fn buffer_lz_decoder(name: &str, map: &str, base: usize, threshold: usize, raw: usize, compressed: usize) -> String {
    let inflate = buffer_lz_body(raw, false);
    format!(r#"local {name}=(function(map)
 return function(source)
  local b=buffer
  if type(b)~="table" or type(b.create)~="function" or type(b.readu8)~="function" or type(b.writeu8)~="function" or type(b.copy)~="function" or type(b.readstring)~="function" then return nil end
  local create,read,write,copy,finish=b.create,b.readu8,b.writeu8,b.copy,b.readstring
  local floor,byte=math.floor,string.byte
  local input=create({compressed})
  local count,bits,width,pending=0,0,0,-1
  local function emit(value)
   if count>={compressed} then error("LUARIS_PAYLOAD_STREAM",0) end
   write(input,count,value) count=count+1
  end
  for index=1,#source do
   local digit=map[byte(source,index)]
   if digit==nil then error("LUARIS_PAYLOAD_STREAM",0) end
   if pending<0 then pending=digit else
    pending=pending+digit*{base}
    bits=bits+pending*2^width
    if pending%8192>={threshold} then width=width+13 else width=width+14 end
    while width>7 do emit(bits%256) bits=floor(bits/256) width=width-8 end
    pending=-1
   end
  end
  if pending>=0 then emit((bits+pending*2^width)%256) end
  if count~={compressed} then error("LUARIS_PAYLOAD_STREAM",0) end
  {inflate}
 end
end)({map});"#)
}

pub(crate) fn buffer_lz_table_decoder(name: &str, raw: usize) -> String {
    let inflate = buffer_lz_body(raw, true);
    let buffer_inflate = buffer_lz_body(raw, false);
    format!(r#"local function {name}(input,count)
  local b=buffer
  if type(b)~="table" or type(b.create)~="function" or type(b.readu8)~="function" or type(b.writeu8)~="function" or type(b.copy)~="function" or type(b.readstring)~="function" then return nil end
  local create,read,write,copy,finish=b.create,b.readu8,b.writeu8,b.copy,b.readstring
  if type(input)=="buffer" then
   {buffer_inflate}
  else
  {inflate}
  end
end"#)
}

fn buffer_lz_body(raw: usize, table_input: bool) -> String {
    let at = |offset: usize| if table_input { format!("input[position+{}]", offset + 1) } else { format!("read(input,position+{offset})") };
    let (first, second, third) = (at(0), at(1), at(2));
    format!(r#"
  local output=create({raw}+7)
  local position,length=0,0
  while position<count do
   local flags={first} position=position+1
   local mask=1
   while mask<256 and position<count do
    if flags%(2*mask)>=mask then
     if length>={raw}+7 then error("LUARIS_PAYLOAD_STREAM",0) end
     write(output,length,{first}) length=length+1 position=position+1
    else
     if position+2>=count then error("LUARIS_PAYLOAD_STREAM",0) end
     local distance={first}*256+{second}
     local size={third}+{LZ_MIN_MATCH} position=position+3
     if distance<1 or distance>length or length+size>{raw}+7 then error("LUARIS_PAYLOAD_STREAM",0) end
     local copied=math.min(distance,size)
     copy(output,length,output,length-distance,copied)
     -- Grow overlapping matches from bytes already written, doubling each copy.
     while copied<size do
      local part=math.min(copied,size-copied)
      copy(output,length+copied,output,length,part) copied=copied+part
     end
     length=length+size
    end
    mask=mask*2
   end
  end
  if length<{raw} then error("LUARIS_PAYLOAD_STREAM",0) end
  -- The compressor pads its last flag group with at most seven literal spaces.
  for index={raw},length-1 do if read(output,index)~=32 then error("LUARIS_PAYLOAD_STREAM",0) end end
  return finish(output,0,{raw})
"#)
}

fn build_lz_wrapper(
    code: &str,
    compressed: &[u8],
    lzma: bool,
    seed: Option<u64>,
    options: PayloadPackOptions,
) -> Result<PayloadPackResult, String> {
    let identity = lz_identity(seed);
    let q = &identity.names;
    let base = identity.alphabet.len();
    let threshold = base * base - 8192;
    let encoded = encode_dense(compressed, &identity.alphabet);
    let mut rng = Rng::new(seed.unwrap_or(0) ^ 0x1656_67b1_9e37_79f9);
    let alphabet_parts = split_string(&identity.alphabet, 7 + pick(&mut rng, 5));
    let payload_parts = split_string(&encoded, 17 + pick(&mut rng, 13));
    let initial = 1 + pick(&mut rng, base - 1);
    let step = 1 + pick(&mut rng, base - 1);
    let stored_parts = if seed.is_some() {
        chain_parts(&payload_parts, &identity.alphabet, initial, step)
    } else {
        payload_parts.clone()
    };
    #[derive(Clone)]
    struct VaultEntry {
        slot: usize,
        expression: String,
    }
    let mut vault_entries = Vec::new();
    let mut alphabet_slots = Vec::new();
    let mut payload_slots = Vec::new();
    let mut next_slot = 1;
    for part in alphabet_parts {
        alphabet_slots.push(next_slot);
        vault_entries.push(VaultEntry {
            slot: next_slot,
            expression: format!(
                "string.char({})",
                part.as_bytes()
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        });
        next_slot += 1;
    }
    for part in stored_parts {
        payload_slots.push(next_slot);
        vault_entries.push(VaultEntry {
            slot: next_slot,
            expression: lua_literal(&part),
        });
        next_slot += 1;
    }
    for _ in 0..(4 + pick(&mut rng, 5)) {
        let bytes: Vec<String> = (0..(9 + pick(&mut rng, 24)))
            .map(|_| (33 + pick(&mut rng, 90)).to_string())
            .collect();
        vault_entries.push(VaultEntry {
            slot: next_slot,
            expression: format!("string.char({})", bytes.join(",")),
        });
        next_slot += 1;
    }
    rng.shuffle(&mut vault_entries);
    let vault = &q[14];
    let assignments = vault_entries
        .iter()
        .map(|entry| {
            format!(
                "{vault}[{}]={};",
                numeric_slot(entry.slot, &mut rng),
                entry.expression
            )
        })
        .collect::<String>();
    let alphabet_assembly = alphabet_slots
        .iter()
        .map(|slot| format!("{vault}[{}]", numeric_slot(*slot, &mut rng)))
        .collect::<Vec<_>>()
        .join(",");
    let payload_assembly = payload_slots
        .iter()
        .map(|slot| format!("{vault}[{}]", numeric_slot(*slot, &mut rng)))
        .collect::<Vec<_>>()
        .join(",");
    let mut used: HashSet<String> = q.iter().cloned().collect();
    let loaded = unique_ident(&mut rng, &mut used);
    let buffer_decode = unique_ident(&mut rng, &mut used);
    let buffer_result = unique_ident(&mut rng, &mut used);
    let (p, a, m, i0, u, us, uo, uon, ub, un, uv, ui, uc) = (
        &q[0], &q[1], &q[2], &q[3], &q[4], &q[5], &q[6], &q[7], &q[8], &q[9], &q[10], &q[11],
        &q[12],
    );
    let (d, ds, dout, don, dsl, di, df, db, dh, dl, dn, dp, dj) = (
        &q[13], &q[14], &q[15], &q[16], &q[17], &q[18], &q[19], &q[20], &q[21], &q[22], &q[23],
        &q[24], &q[25],
    );
    let (
        chain,
        chain_source,
        chain_output,
        chain_values,
        chain_key,
        chain_index,
        chain_char,
        chain_value,
        chain_word,
    ) = (
        &q[26], &q[27], &q[28], &q[29], &q[30], &q[31], &q[32], &q[33], &q[34],
    );
    let (load, guard, fail) = (&q[35], &q[36], &q[37]);
    let mut output = format!(
        "return(function(...)local {p};local {vault}={{}};{assignments}local {a}=table.concat({{{alphabet_assembly}}});local {m}={{}};for {i0}=1,#{a} do {m}[{a}:byte({i0})]={i0}-1 end;"
    );
    if seed.is_some() {
        output.push_str(&format!(
            r#"local function {chain}({chain_source})
 local {chain_output}, {chain_values} = {{}}, {{}}
 local {chain_key} = {initial}
 local byte, sub, concat = string.byte, string.sub, table.concat
 local digits={{}}
 for i=1,#{a} do digits[i-1]=sub({a},i,i) end
 local used = 0
 for {chain_index} = 1, #{chain_source} do
  local {chain_word} = {chain_source}[{chain_index}]
  for {chain_char} = 1, #{chain_word} do
   local {chain_value} = ({m}[byte({chain_word}, {chain_char})] - {chain_key} - {chain_char} * {step}) % {base}
   used = used + 1 {chain_values}[used] = digits[{chain_value}]
   {chain_key} = ({chain_key} + {chain_value} + {chain_char} - 1 + {step}) % {base}
   if used == 4096 then
    {chain_output}[#{chain_output} + 1] = concat({chain_values}, "", 1, used) used = 0
   end
  end
 end
 if used > 0 then {chain_output}[#{chain_output} + 1] = concat({chain_values}, "", 1, used) end
 return concat({chain_output})
end;"#
        ));
    }
    let payload_source = if seed.is_some() {
        format!("{chain}({{{payload_assembly}}})")
    } else {
        format!("table.concat({{{payload_assembly}}})")
    };
    output.push_str(&format!(
        "local function {u}({us})local {uo},{uon},{ub},{un},{uv}={{}},0,0,0,-1;for {ui}=1,#{us} do local {uc}={m}[{us}:byte({ui})]if {uc} then if {uv}<0 then {uv}={uc} else {uv}={uv}+{uc}*{base};{ub}={ub}+{uv}*(2^{un});if {uv}%8192>={threshold} then {un}={un}+13 else {un}={un}+14 end;while {un}>7 do {uon}={uon}+1;{uo}[{uon}]=string.char({ub}%256);{ub}=math.floor({ub}/256);{un}={un}-8 end;{uv}=-1 end end end;if {uv}>=0 then {uon}={uon}+1;{uo}[{uon}]=string.char(({ub}+{uv}*(2^{un}))%256)end;return table.concat({uo})end;"
    ));
    if lzma {
        output.push_str(&crate::lzma::outer_decoder(&buffer_decode, code.len()));
        output.push_str(&format!(
            ";local function {d}({ds})local packed={u}({ds});return {buffer_decode}(packed,{})end;",
            compressed.len()
        ));
    } else {
        output.push_str(&buffer_lz_decoder(&buffer_decode, m, base, threshold, code.len(), compressed.len()));
        output.push_str(&format!(
            "local function {d}({ds})local {buffer_result}={buffer_decode}({ds});if {buffer_result}~=nil then return {buffer_result} end;{ds}={u}({ds});local {dout}={{}};local {don}=0;local {dsl}=#{ds};local {di}=1;while {di}<={dsl} do local {df}={ds}:byte({di});{di}={di}+1;local {db}=1;while {db}<256 and {di}<={dsl} do if {df}%(2*{db})>={db} then {don}={don}+1;{dout}[{don}]=string.char({ds}:byte({di}));{di}={di}+1 else if {di}+2>{dsl} then {di}={dsl}+1;break end;local {dh}={ds}:byte({di});local {dl}={ds}:byte({di}+1);local {dn}={ds}:byte({di}+2)+{LZ_MIN_MATCH};{di}={di}+3;local {dp}={don}-({dh}*256+{dl})+1;if {dp}<1 then {dp}=1 end;for {dj}=0,{dn}-1 do {don}={don}+1;{dout}[{don}]={dout}[{dp}+{dj}]end end;{db}={db}*2 end end;return table.concat({dout})end;"
        ));
    }
    output.push_str(&format!("local {load}={};", payload_loader(options.lua_lexical_env)));
    output.push_str(
        &emit_loader_guard(&LoaderGuardConfig {
            load_var: load,
            guard_var: guard,
            fail_var: fail,
            nonce: identity.guard_nonce,
            fail_code: None,
            compatibility_mode: options.external_compatibility,
        })?
        .join(""),
    );
    output.push_str(&format!("{p}={d}({payload_source});"));
    output.push_str(
        &emit_payload_integrity(&PayloadIntegrityConfig {
            source_var: p,
            fail_var: fail,
            payload: code,
            nonce: identity.integrity_nonce,
            allow_trailing_spaces: !lzma,
        })?
        .join(""),
    );
    let compile = load_payload(&load, &p, options.lua_lexical_env);
    output.push_str(&format!("local {loaded}=assert({compile});"));
    if options.lua51_source {
        output.push_str(&inherit_lua51_environment(&loaded));
    }
    output.push_str(&format!(
        "{p}=nil;{vault}=nil;{a}=nil;{m}=nil;return {loaded}(...)end)(...)"
    ));
    let savings = code.len().saturating_sub(output.len());
    if savings <= 1024 {
        return Ok(PayloadPackResult {
            size_optimized: false,
            code: code.to_owned(),
            packed: false,
            savings_bytes: 0,
            replacements: 0,
        });
    }
    Ok(PayloadPackResult {
        size_optimized: false,
        code: output,
        packed: true,
        savings_bytes: savings,
        replacements: 0,
    })
}

/// Replace `phrase` with its dictionary reference, except where the match starts
/// on the letter of an earlier reference: an odd run of markers before it means
/// that letter is not text, and consuming it would decode to different source.
fn replace_phrase(working: &str, phrase: &str, marker: char, letter: char) -> String {
    let bytes = working.as_bytes();
    let mut output = String::with_capacity(working.len());
    let mut copied = 0;
    for (start, _) in working.match_indices(phrase) {
        if bytes[..start].iter().rev().take_while(|&&byte| byte == marker as u8).count() % 2 == 1 { continue; }
        output.push_str(&working[copied..start]);
        output.push(marker);
        output.push(letter);
        copied = start + phrase.len();
    }
    output.push_str(&working[copied..]);
    output
}

pub fn pack_payload(
    code: &str,
    seed: Option<u64>,
    options: PayloadPackOptions,
) -> Result<PayloadPackResult, String> {
    if code.len() < 4096 {
        return Ok(PayloadPackResult {
            size_optimized: false,
            code: code.to_owned(),
            packed: false,
            savings_bytes: 0,
            replacements: 0,
        });
    }
    let identity = wrapper_identity(seed);
    let prefix = identity.marker.to_string();
    let mut working = code.replace(&prefix, &format!("{prefix}{prefix}"));
    let mut candidates = sorted_candidates(&working);
    let mut dictionary = Vec::new();
    let alphabet = if code.len() >= 1024 * 1024 {
        &MARKER_ALPHABET[..32]
    } else {
        MARKER_ALPHABET
    };
    for marker in alphabet.chars() {
        let mut best: Option<(usize, usize, String)> = None;
        for (index, (phrase, score)) in candidates.iter().zip(candidate_scores(&working, &candidates)).enumerate() {
            let Some(score) = score else {
                continue;
            };
            if best.as_ref().is_none_or(|(_, best_score, best_phrase)| {
                score > *best_score || (score == *best_score && phrase.len() > best_phrase.len())
            }) {
                best = Some((index, score, phrase.clone()));
            }
        }
        let Some((index, _, phrase)) = best else {
            break;
        };
        working = replace_phrase(&working, &phrase, identity.marker, marker);
        dictionary.push((marker, phrase));
        candidates.remove(index);
    }
    let dictionary_result = if dictionary.is_empty() {
        PayloadPackResult {
            size_optimized: false,
            code: code.to_owned(),
            packed: false,
            savings_bytes: 0,
            replacements: 0,
        }
    } else {
        let output =
            build_dictionary_wrapper(&working, code, &dictionary, &identity, options, seed)?;
        let savings = code.len().saturating_sub(output.len());
        if savings > 128 {
            PayloadPackResult {
                size_optimized: false,
                code: output,
                packed: true,
                savings_bytes: savings,
                replacements: dictionary.len(),
            }
        } else {
            PayloadPackResult {
                size_optimized: false,
                code: code.to_owned(),
                packed: false,
                savings_bytes: 0,
                replacements: 0,
            }
        }
    };
    let mut best = dictionary_result;
    if let Some(compressed) = compress_bytes_lz(code.as_bytes()) {
        let candidate = build_lz_wrapper(code, &compressed, false, seed, options)?;
        if candidate.code.len() < best.code.len() {
            best = candidate;
        }
    }
    if options.favor_size && code.len() >= 256 * 1024 && best.code.len() >= 64 * 1024 {
        if let Some(compressed) = crate::lzma::compress_outer(code.as_bytes()) {
            // Charge for the larger decoder and the range decoder's startup work.
            let minimum_savings = (best.code.len() / 10).max(8 * 1024);
            if compressed.len() + minimum_savings < best.code.len() {
                let mut candidate = build_lz_wrapper(code, &compressed, true, seed, options)?;
                if candidate.code.len() + minimum_savings < best.code.len() {
                    candidate.size_optimized = true;
                    best = candidate;
                }
            }
        }
    }
    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_pattern_scores_preserve_independent_literal_matches() {
        let phrases:Vec<String>=["aaaa","aaaaa","local ","local","λ🙂","x~yz","nothing"].into_iter().map(str::to_owned).collect();
        for source in ["aaaaaaaaaaaaaaa", "local local local local aaaaa local λ🙂λ🙂λ🙂λ🙂λ🙂λ🙂λ🙂λ🙂λ🙂λ🙂", "", "aaaa~aaaaa|local local local local"] {
            let expected:Vec<_>=phrases.iter().map(|phrase|score_candidate(source,phrase).map(|(score,_)|score)).collect();
            assert_eq!(candidate_scores(source,&phrases),expected);
        }
        assert!(candidate_scores("anything",&[]).is_empty());
    }

    #[test]
    fn both_payload_packers_forward_exact_chunk_tuples_yields_and_errors() {
        let source=format!("local n=0;{}\nlocal mode,sentinel=... if mode=='error' then error(sentinel,0) end if mode=='yield' then return coroutine.yield(select(2,...)) end return ...", "n=n+1;".repeat(12000));
        let options=PayloadPackOptions {external_compatibility:true,..Default::default()};
        let dictionary=build_dictionary_wrapper(&source,&source,&[],&wrapper_identity(Some(13)),options,Some(13)).unwrap();
        let compressed=compress_payload_lz(&source).unwrap();
        let lz=build_lz_wrapper(&source,&compressed.compressed,false,Some(13),options).unwrap();
        assert!(lz.packed,"fixture must exercise compression");
        let compressed=crate::lzma::compress(source.as_bytes()).unwrap();
        let lzma=build_lz_wrapper(&source,&compressed,true,Some(13),options).unwrap();
        assert!(lzma.packed,"fixture must exercise LZMA");
        for body in [&source,&dictionary,&lz.code,&lzma.code] {
            let harness=format!(r#"
local function entry(...) {body} end
local r=table.pack(entry(nil,false,7,nil))
assert(r.n==4 and r[1]==nil and r[2]==false and r[3]==7 and r[4]==nil)
assert(select('#',entry())==0 and select('#',entry(false))==1 and entry(false)==false)
local sentinel={{}} local ok,err=pcall(entry,'error',sentinel) assert(not ok and err==sentinel)
local co=coroutine.create(entry)
r=table.pack(coroutine.resume(co,'yield',nil,false,nil))
assert(r.n==4 and r[1] and r[2]==nil and r[3]==false and r[4]==nil)
r=table.pack(coroutine.resume(co,9,nil,false,nil))
assert(r.n==5 and r[1] and r[2]==9 and r[3]==nil and r[4]==false and r[5]==nil)
assert(coroutine.status(co)=='dead')
"#);
            let path=std::env::temp_dir().join(format!("luaris-pack-tuples-{}.luau",std::process::id()));
            std::fs::write(&path,harness).unwrap();
            let output=std::process::Command::new("luau.exe").arg(&path).output().expect("Luau required");
            std::fs::remove_file(path).unwrap();
            assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        }
    }

    #[test]
    fn outer_lzma_reduces_large_scripts_and_preserves_integrity() {
        use crate::onyx_vm::language::tests::execute;

        let mut source = String::from("local n=0;\n");
        for index in 0..20_000u32 {
            let value = index.wrapping_mul(2_654_435_761);
            source.push_str(&format!("n=({value}+n)%65521;\n"));
        }
        source.push_str("return n,...");
        let options = PayloadPackOptions { external_compatibility: true, favor_size: true, ..Default::default() };
        let seed = Some(803);
        let compressed = compress_bytes_lz(source.as_bytes()).expect("fixture compresses with LZ");
        let old = build_lz_wrapper(&source, &compressed, false, seed, options).unwrap();
        let default = pack_payload(&source, seed, PayloadPackOptions { favor_size: false, ..options }).unwrap();
        assert_eq!(default.code, old.code);
        let packed = pack_payload(&source, seed, options).unwrap();
        assert!(packed.size_optimized && packed.packed && packed.code.len() * 10 < old.code.len() * 9);
        let lzma = crate::lzma::compress_outer(source.as_bytes()).unwrap();
        let mut changed = source.clone();
        changed.replace_range(8..9, "1");
        let changed_bytes = crate::lzma::compress_outer(changed.as_bytes()).unwrap();
        let altered = build_lz_wrapper(&source, &changed_bytes, true, seed, options).unwrap();
        assert!(altered.packed);
        let outer = build_lz_wrapper(&source, &lzma, true, seed, options).unwrap();
        assert_eq!(packed.code, outer.code);
        println!("outer payload bytes: legacy LZ {}, LZMA {}", old.code.len(), packed.code.len());
        for lua51 in [false, true] {
            let control = format!("local function run(...) {source} end return run(nil,false,7)");
            let intact = format!("local function run(...) {} end return run(nil,false,7)", packed.code);
            assert_eq!(execute(&intact, lua51), execute(&control, lua51));
            let tampered = format!("local function run(...) {} end return (pcall(run))", altered.code);
            assert_eq!(execute(&tampered, lua51), execute("return false", lua51));
        }
    }

    #[test]
    fn long_literals_avoid_lua51_nested_openers_and_boundary_closers() {
        assert_eq!(lua_long_string("a[[b"),Some("[=[a[[b]=]".into()));
        assert_eq!(lua_long_string("a]"),Some("[=[a]]=]".into()));
        assert_eq!(lua_long_string("a]=]b[[c"),Some("[==[a]=]b[[c]==]".into()));
        assert_eq!(lua_long_string("a\nb"),None);
        let samples=["a[[b", "a]", "a]=]b[[c", "'\"'\"'\" [[ embedded opener"];
        let mut source=String::new();
        for value in samples {source.push_str(&format!("assert({}=={})\n",lua_long_string(value).unwrap(),lua_string(value)));}
        let path=std::env::temp_dir().join(format!("luaris-long-literals-{}.lua",std::process::id()));
        std::fs::write(&path,source).unwrap();
        for runtime in std::iter::once("luau.exe".to_owned()).chain(std::env::var("LUARIS_LUA51").ok()) {
            let output=std::process::Command::new(&runtime).arg(&path).output().unwrap();
            assert!(output.status.success(),"{runtime}: {}",String::from_utf8_lossy(&output.stderr));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn buffer_decoder_roundtrips_overlapping_matches_and_rejects_truncation() {
        let mut harness = String::new();
        let samples = [String::new(), "a".repeat(70_000), "abcde".repeat(16_000),
            (0..70_000).map(|n| char::from(32 + ((n * 17 + n / 97) % 91) as u8)).collect::<String>()];
        for seed in [None, Some(3), Some(71), Some(9918273)] {
            let identity = lz_identity(seed);
            let base = identity.alphabet.len();
            for sample in &samples {
                let compressed = compress_lz(sample.as_bytes());
                let encoded = encode_dense(&compressed, &identity.alphabet);
                let decoder = buffer_lz_decoder("decode", "map", base, base * base - 8192, sample.len(), compressed.len());
                harness.push_str(&format!(r#"do
local alphabet={alphabet} local map={{}}
for n=1,#alphabet do map[string.byte(alphabet,n)]=n-1 end
{decoder}
local encoded={encoded}
assert(decode(encoded)=={expected})
if #encoded>0 then
 assert(not pcall(decode,string.sub(encoded,1,#encoded-2)))
 assert(not pcall(decode,"~"..string.sub(encoded,2)))
end
end
"#, alphabet=lua_literal(&identity.alphabet), encoded=lua_literal(&encoded), expected=lua_literal(sample)));
            }
        }
        // Missing capability takes the portable path, never a partially decoded result.
        harness.push_str(&buffer_lz_decoder("decode", "{}", 91, 89, 0, 0));
        harness.push_str("local previous=buffer getfenv(0).buffer={} assert(decode('')==nil) getfenv(0).buffer=previous print('BUFFER_OK')");
        let file = std::env::temp_dir().join(format!("luaris-buffer-lz-{}.luau", std::process::id()));
        std::fs::write(&file, harness).unwrap();
        let result = std::process::Command::new("luau.exe").arg(&file).output().unwrap();
        let _ = std::fs::remove_file(file);
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "BUFFER_OK");
    }

    #[test]
    fn lz_match_chains_roundtrip_wraparound_collisions_and_binary_tails() {
        let mut rng = Rng::new(718_963);
        let random: Vec<u8> = (0..150_000).map(|_| rng.next() as u8).collect();
        let mut collisions = Vec::new();
        for value in 0..4096_u32 {
            // Invert the multiplicative hash to exercise a single long bucket.
            let key = ((7 << 16) | value).wrapping_mul(244_002_641);
            collisions.extend_from_slice(&key.to_be_bytes());
        }
        let mut window = random[..LZ_WINDOW].to_vec();
        window.extend_from_slice(&random[..4096]);
        window.extend_from_slice(&random[4096..8192]);
        let mut samples = vec![random, collisions.repeat(5), window];
        for length in [0, 1, 4, 5, 258, 259, 260, 65_534, 65_535, 65_536, 65_537, 131_073] {
            samples.push(vec![0; length]);
            samples.push((0..length).map(|index| (index % 251) as u8).collect());
        }
        for raw in samples {
          let selected=compress_lz(&raw);
          let greedy=compress_lz_parse(&raw,false,5);
          let short=compress_lz_parse(&raw,false,4);
          let lazy=compress_lz_parse(&raw,true,4);
          assert!(selected.len()<=greedy.len() && selected.len()<=short.len() && selected.len()<=lazy.len());
          for compressed in [selected,greedy,short,lazy] {
            let mut decoded = Vec::new();
            let mut position = 0;
            while position < compressed.len() {
                let flags = compressed[position];
                position += 1;
                for bit in 0..8 {
                    if flags & (1 << bit) != 0 {
                        decoded.push(compressed[position]);
                        position += 1;
                    } else {
                        let distance = usize::from(u16::from_be_bytes([
                            compressed[position], compressed[position + 1],
                        ]));
                        let length = usize::from(compressed[position + 2]) + LZ_MIN_MATCH;
                        position += 3;
                        assert!(distance > 0 && distance <= decoded.len());
                        for _ in 0..length {
                            decoded.push(decoded[decoded.len() - distance]);
                        }
                    }
                }
            }
            assert_eq!(&decoded[..raw.len()], raw.as_slice());
            assert!(decoded.len() <= raw.len() + 7);
            assert!(decoded[raw.len()..].iter().all(|byte| *byte == b' '));
          }
        }
    }

    #[test]
    fn lz_compression_handles_partial_flag_groups() {
        let base = "local x=0;".to_owned() + &"x=x+1;".repeat(12_000);
        for tail in 0..64 {
            let source = format!("{base}local p=\"{}\";return x", "a".repeat(tail));
            let compressed = compress_payload_lz(&source).expect("large repetitive source packs");
            assert!(compressed.compressed.len() < source.len());
            let final_flag = compressed.compressed[compressed.compressed.len() - 9];
            assert_ne!(final_flag, 0, "tail {tail} left phantom match flags");
        }
    }

    #[test]
    fn dictionary_pack_is_deterministic_and_hides_repeated_phrase() {
        let source = format!(
            "local total=0;{}return total",
            "total=total+string.byte(\"scatter\",1);".repeat(700)
        );
        let first = pack_payload(&source, Some(9918273), PayloadPackOptions::default()).unwrap();
        let second = pack_payload(&source, Some(9918273), PayloadPackOptions::default()).unwrap();
        assert!(first.packed);
        assert_eq!(first, second);
        assert!(!first.code.contains("scatter"));
        assert!(first.code.contains("table.concat"));
        assert!(luaris_ast::parse(&first.code).is_ok());
    }

    #[test]
    fn dictionary_phrases_never_consume_an_earlier_marker_letter() {
        use crate::onyx_vm::language::tests::execute;
        // `function ` scores highest and takes marker letter A, so `function xyz`
        // is stored as <marker>Axyz while `Axyz` is itself a later phrase.
        // Blocks of 100 keep every scope under Luau's 200-local limit.
        let mut source = String::from("local Axyz = 1\nfunction xyz() return 5 end\nlocal total = 0\n");
        for block in 0..3 {
            source.push_str("do\n");
            for index in block * 100..block * 100 + 100 { source.push_str(&format!("local function g{index}() return Axyz end\n")); }
            source.push_str(&format!("total = total + g{}()\nend\n", block * 100 + 7));
        }
        // Escaped markers before a real occurrence are text and must still decode.
        source.push_str("return xyz(), Axyz, total, '~Axyz|Axyz`Axyz~~Axyz||Axyz``Axyz'");
        let options = PayloadPackOptions { external_compatibility: true, ..Default::default() };
        for seed in [None, Some(1), Some(2), Some(3)] {
            let packed = pack_payload(&source, seed, options).unwrap();
            assert!(packed.packed && packed.replacements > 1, "fixture must use the dictionary");
            assert_eq!(execute(&packed.code, false), execute(&source, false), "seed {seed:?}");
        }
    }
}
