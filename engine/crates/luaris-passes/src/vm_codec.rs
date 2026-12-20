//! Private wire codec for VM frames. This raises extraction cost; it is not a
//! cryptographic boundary against a host which can observe decoded values.
//! Two feedback streams bind deserialization to the preceding bootstrap VM.
//! Numeric constants remain sealed between reads and acquire a new key on every
//! read. Strings are authenticated and resealed on every materialization;
//! plaintext can live in customer/VM registers but never a retained codec cache.
//! Shared-VM instruction records likewise stay sealed between individual reads.

use crate::{rng::Rng, string_encrypt::expression_string_bytes, util::parse_expr};
use luaris_ast::Transform;
use full_moon::visitors::VisitorMut;
mod runtime_types;
pub(crate) use runtime_types::{bind_runtime_type_expression, bind_runtime_type_literals};

/// Codec coefficients are immutable across invocations. Bind them in the
/// factory scope before later source transforms, so numeric-expression
/// hardening does not reconstruct the same large coefficients on every read.
/// This changes lifetime, not protection coverage: the factory and its values
/// still pass through the normal pipeline when used by SharedStringPool.
pub(crate) fn bind_coefficients(ast: full_moon::ast::Ast) -> full_moon::ast::Ast {
    bind_coefficients_matching(ast, None, None)
}

/// Bind a bounded set of emitter-owned coefficients in direct child routines.
/// HOSTCASE may contain arbitrary nested customer functions and data pools;
/// those must not create unbounded factory locals or new child upvalues.
pub(crate) fn bind_known_coefficients(ast: full_moon::ast::Ast, values: &[u64], seed: u64) -> full_moon::ast::Ast {
    bind_coefficients_matching(ast, Some(values.iter().copied().collect()), Some(seed))
}

fn bind_coefficients_matching(ast: full_moon::ast::Ast, known: Option<std::collections::HashSet<u64>>, compact_seed: Option<u64>) -> full_moon::ast::Ast {
    struct Bind {
        depth: usize,
        coefficients: std::collections::BTreeMap<String, String>,
        reserved: std::collections::HashSet<String>,
        known: Option<std::collections::HashSet<u64>>,
        short_names: Option<crate::namegen::NameGen>,
        tables: Vec<usize>,
    }
    impl VisitorMut for Bind {
        fn visit_table_constructor(&mut self, table:full_moon::ast::TableConstructor)->full_moon::ast::TableConstructor {
            self.tables.push(self.depth);table
        }
        fn visit_table_constructor_end(&mut self, table:full_moon::ast::TableConstructor)->full_moon::ast::TableConstructor {
            self.tables.pop();table
        }
        fn visit_function_body(
            &mut self,
            body: full_moon::ast::FunctionBody,
        ) -> full_moon::ast::FunctionBody {
            self.depth += 1;
            body
        }
        fn visit_expression(
            &mut self,
            expression: full_moon::ast::Expression,
        ) -> full_moon::ast::Expression {
            // Data initializers stay local; lifting SHA tables breaches Lua 5.1's upvalue limit.
            if self.depth < 2 || self.tables.last()==Some(&self.depth) || self.known.is_some() && self.depth != 2 {
                return expression;
            }
            if let full_moon::ast::Expression::Number(token) = &expression {
                let text = token.token().to_string();
                if text.parse::<u64>().is_ok_and(|value| self.known.as_ref().map_or(value >= 256, |known| known.contains(&value))) {
                    let next = self.coefficients.len();
                    let reserved = &mut self.reserved;
                    let short_names = &mut self.short_names;
                    let name = self
                        .coefficients
                        .entry(text)
                        .or_insert_with(|| {
                            if let Some(names)=short_names { return names.fresh(); }
                            let mut index=next;
                            loop {
                                let candidate=format!("__codec_coefficient_{index}");
                                if reserved.insert(candidate.clone()) { break candidate; }
                                index+=1;
                            }
                        });
                    return crate::util::graft_trivia(
                        parse_expr(name).expect("owned coefficient name"),
                        token.leading_trivia().cloned().collect(),
                        token.trailing_trivia().cloned().collect(),
                    );
                }
            }
            expression
        }
        fn visit_function_body_end(
            &mut self,
            body: full_moon::ast::FunctionBody,
        ) -> full_moon::ast::FunctionBody {
            self.depth -= 1;
            if self.depth != 0 || self.coefficients.is_empty() {
                return body;
            }
            let definitions = self
                .coefficients
                .iter()
                .map(|(value, name)| format!("local {name}={value}\n"))
                .collect::<String>();
            let prefix = luaris_ast::parse(&definitions).expect("owned coefficient declarations");
            let statements = prefix
                .nodes()
                .stmts_with_semicolon()
                .cloned()
                .chain(body.block().stmts_with_semicolon().cloned())
                .collect();
            let block = body.block().clone().with_stmts(statements);
            body.with_block(block)
        }
    }
    let reserved=crate::scope::all_identifier_texts(&ast);
    let short_names=compact_seed.map(|seed|crate::namegen::NameGen::new(seed,reserved.clone()));
    Bind {
        depth: 0,
        coefficients: Default::default(),
        reserved,
        known,
        short_names,
        tables:Vec::new(),
    }
    .visit_ast(ast)
}

const MOD: u64 = 16_777_213;
// A second arithmetic integrity modulus. These linear checks are not
// cryptographic MACs; their combined width establishes no forgery work factor.
// Both limbs stay exact in Lua doubles (all products < 2^53) without bitops.
const MOD2: u64 = 15_485_863;
fn advance(a: &mut u64, b: &mut u64, feedback: u64, position: u64) {
    *a = (*a * 157 + *b + feedback + position) % MOD;
    *b = (*b * 173 + *a + feedback * 17 + 97) % MOD;
}

pub(crate) fn seal_rows(rows: &[[i64; 6]], key: u64, seed: u64) -> Vec<[i64; 6]> {
    let (mut a, mut b) = (key % MOD, seed % MOD);
    rows.iter()
        .map(|row| {
            std::array::from_fn(|field| {
                advance(&mut a, &mut b, 0, field as u64 + 1);
                let luaris = (row[field].rem_euclid(MOD as i64) as u64 + a + b) % MOD;
                advance(&mut a, &mut b, luaris, field as u64 + 1);
                luaris as i64
            })
        })
        .collect()
}

pub(crate) fn instruction_nonce(seed: u64, slot: usize) -> u64 {
    1 + Rng::new(seed ^ (slot as u64).wrapping_mul(0x9E37_79B9)).next() % (MOD - 1)
}

/// Compact transport for already sealed 24-bit instruction words. This is
/// serialization, not encryption: the existing feedback envelope, per-slot
/// tags, layout seal and per-read resealing remain the security boundary.
fn instruction_alphabet(seed: u64) -> [u8; 64] {
    let mut alphabet: [u8; 64] = STRING_WORD_ALPHABET.as_bytes().try_into().expect("64 transport digits");
    Rng::new(seed ^ 0x5749_5245_4D41_50).shuffle(&mut alphabet);
    alphabet
}

fn instruction_field_order(seed: u64) -> [usize; 8] {
    let mut fields = std::array::from_fn(|index| index);
    Rng::new(seed ^ 0x5749_5245_4649_454C).shuffle(&mut fields);
    fields
}

pub(crate) fn pack_instruction_words(rows: &[[u64; 8]], seed: u64) -> String {
    let alphabet = instruction_alphabet(seed);
    let fields = instruction_field_order(seed);
    let mut packed = String::with_capacity(rows.len() * 32);
    for row in rows {
        for field in fields {
            let word = row[field];
            assert!(word < 1 << 24, "instruction word exceeds transport width");
            for shift in [18, 12, 6, 0] {
                packed.push(alphabet[((word >> shift) & 63) as usize] as char);
            }
        }
    }
    packed
}

/// Independent records permit on-demand reads without opening a whole program.
/// The nonce is replaced after every read, before any customer code can yield.
pub(crate) fn seal_instruction_rows(rows: &[[i64; 6]], key: u64, seed: u64) -> Vec<[i64; 6]> {
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            let slot = index + 1;
            let nonce = instruction_nonce(seed, slot);
            seal_rows(&[*row], (key + nonce) % MOD, (seed + slot as u64) % MOD)[0]
        })
        .collect()
}

/// Preserve the source number spelling (including overflow), normalizing only
/// Luau separators and binary literals which tonumber does not accept.
fn literal_bytes(source: &str) -> Option<(u8, Vec<u8>)> {
    let expression = parse_expr(source)?;
    if let Some(bytes) = expression_string_bytes(&expression) {
        return Some((0, bytes));
    }
    if matches!(source.trim(), "true" | "false") {
        return Some((3, source.trim().as_bytes().to_vec()));
    }
    if !matches!(expression, full_moon::ast::Expression::Number(_)) {
        return None;
    }
    let normalized = source.replace('_', "");
    let text = if let Some(binary) = normalized
        .strip_prefix("0b")
        .or_else(|| normalized.strip_prefix("0B"))
    {
        let value = u64::from_str_radix(binary, 2).ok()?;
        (value as f64).to_string()
    } else {
        normalized
    };
    Some((1, text.into_bytes()))
}

pub(crate) fn supported_literal(source: &str) -> bool {
    literal_bytes(source).is_some()
}

fn numeric_literal(source: &str) -> Option<f64> {
    crate::numbers::parse_number(source).filter(|value| {
        value.abs() <= 9_007_199_254_740_991.0
            || source.contains('.')
            || if source.starts_with("0x") || source.starts_with("0X") {
                source.contains(['p', 'P'])
            } else {
                source.contains(['e', 'E'])
            }
    })
}

// Initial nonces are public. A seeded permutation avoids collisions and stored entropy.
fn initial_nonce_stride(seed:u64)->u64 {
    let modulus=MOD-1;let mut stride=(seed%(modulus/2))*2+1;
    loop {
        let (mut a,mut b)=(stride,modulus);while b!=0 {let next=a%b;a=b;b=next;}
        if a==1 {return stride;}
        stride=(stride+2)%modulus;
    }
}

const INITIAL_NONCE_SETUP:&str=r#"
  local nonceStride=(seed%8388606)*2+1
  while true do
   local a,b=nonceStride,16777212
   while b~=0 do a,b=b,a%b end
   if a==1 then break end nonceStride=(nonceStride+2)%16777212
  end
  local nonceBase=((seed%16777212)*173)%16777212
"#;

pub(crate) fn seal_constants(constants: &[String], key: u64, seed: u64) -> String {
    seal_constants_with_transport(constants, key, seed, false)
}

pub(crate) fn seal_string_constants(constants: &[String], key: u64, seed: u64) -> String {
    seal_constants_with_transport(constants, key, seed, true)
}

const STRING_WORD_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn seal_constants_with_transport(constants: &[String], key: u64, seed: u64, compact_strings: bool) -> String {
    assert!(constants.len()<(MOD-1)as usize,"constant pool exceeds initial nonce space");
    let stride=initial_nonce_stride(seed);let base=((seed%(MOD-1))*173)%(MOD-1);
    constants
        .iter()
        .enumerate()
        .map(|(slot, source)| {
            let (kind, bytes) =
                literal_bytes(source).expect("compiler checked literal codec coverage");
            let nonce = 1 + (base+(slot as u64+1)*stride)%(MOD-1);
            if kind == 1 {
                // Preserve spellings beyond the host's exact double range.
                if let Some(value) = numeric_literal(source) {
                    let spelling = source.replace('_', "");
                    let integer_spelling = if let Some(hex) = spelling
                        .strip_prefix("0x")
                        .or_else(|| spelling.strip_prefix("0X"))
                    {
                        hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                    } else {
                        spelling.bytes().all(|byte| byte.is_ascii_digit())
                            || spelling.starts_with("0b")
                            || spelling.starts_with("0B")
                    };
                    // Most instruction operands and codec coefficients are
                    // exact 24-bit integers. Seal that representation directly
                    // instead of reconstructing a 53-bit mantissa on each read.
                    // The spelling flag preserves Lua 5.3's numeric subtype.
                    if value >= 0.0 && value < 16_777_216.0 && value.fract() == 0.0 {
                        let plain = value as u64;
                        let integer = u64::from(integer_spelling);
                        let (mut a, mut b) = ((key + nonce) % MOD, (seed + slot as u64 + 1) % MOD);
                        advance(&mut a, &mut b, 0, 1);
                        let tag =
                            (plain * 257 + nonce * 17 + seed + slot as u64 + 1 + integer) % MOD;
                        let tag2 = (plain * 263
                            + nonce * 19
                            + seed % MOD2
                            + slot as u64
                            + 1
                            + integer)
                            % MOD2;
                        return format!(
                            "{{{},-1,5,{tag},{integer},{tag2}}}",
                            (plain + a + b) % 16_777_216
                        );
                    }
                    let bits = value.to_bits();
                    let exponent_bits = ((bits >> 52) & 2047) as i64;
                    let mut mantissa = bits & ((1u64 << 52) - 1);
                    let exponent = if exponent_bits > 0 {
                        mantissa |= 1u64 << 52;
                        exponent_bits - 1022
                    } else if mantissa == 0 {
                        0
                    } else {
                        let shift = mantissa.leading_zeros() - 11;
                        mantissa <<= shift;
                        -1021 - i64::from(shift)
                    };
                    let high = mantissa >> 26;
                    let low = mantissa & ((1u64 << 26) - 1);
                    let info = (exponent + 2048) as u64
                        + if value.is_sign_negative() { 8192 } else { 0 }
                        + if integer_spelling { 16384 } else { 0 };
                    let (mut a, mut b) = ((key + nonce) % MOD, (seed + slot as u64 + 1) % MOD);
                    advance(&mut a, &mut b, 0, 1);
                    let tag = (high * 257 + low * 17 + info * 31 + nonce) % MOD;
                    let tag2 = (high * 263 + low * 19 + info * 37 + nonce) % MOD2;
                    return format!(
                        "{{{},-1,2,{tag},{},{},{tag2}}}",
                        (high + a * 8 + b) % 134_217_728,
                        (low + b * 4 + a) % 67_108_864,
                        (info + a + b) % 32_768
                    );
                }
            }
            if kind == 0 {
                let mut tag = (nonce + seed + slot as u64 + 1 + bytes.len() as u64 * 31) % MOD;
                let mut tag2 =
                    (nonce + seed % MOD2 + slot as u64 + 1 + bytes.len() as u64 * 37) % MOD2;
                let mut words = Vec::new();
                let mut packed = String::new();
                for (index, chunk) in bytes.chunks(6).enumerate() {
                    let position = index as u64 + 1;
                    let word = chunk
                        .iter()
                        .enumerate()
                        .map(|(n, v)| u64::from(*v) << (n * 8))
                        .sum::<u64>();
                    // Exact 48-bit words, independently masked with a changing
                    // record nonce. No plaintext pool or preceding-word replay.
                    let mask = nonce * ((key + position * 157) % MOD + 1) + seed * position;
                    let encrypted = (word + mask) % (1u64 << (chunk.len()*8));
                    tag = (tag * 257 + word + position) % MOD;
                    tag2 = (tag2 * 263 + word + position) % MOD2;
                    words.push(encrypted.to_string());
                    if compact_strings && bytes.len() > 12 {
                        for shift in (0..(chunk.len() * 8).div_ceil(6)).rev() {
                            packed.push(STRING_WORD_ALPHABET.as_bytes()[((encrypted >> (shift * 6)) & 63) as usize] as char);
                        }
                    }
                }
                let mut ciphertext = format!("{{{}}}", words.join(","));
                if !packed.is_empty() && packed.len() + 2 < ciphertext.len() {
                    ciphertext = format!("\"{packed}\"");
                }
                return format!(
                    "{{{ciphertext},-1,4,{tag},{},{tag2}}}",
                    if bytes.len()%6==0 {bytes.len()as i64}else{-(bytes.len()as i64)}
                );
            }
            let (mut a, mut b) = ((key + nonce) % MOD, (seed + slot as u64 + 1) % MOD);
            let mut tag = (nonce + kind as u64) % MOD;
            let mut tag2 = (nonce + kind as u64) % MOD2;
            let mut luaris = String::from("\"");
            for (index, byte) in bytes.into_iter().enumerate() {
                let position = index as u64 + 1;
                advance(&mut a, &mut b, 0, position);
                let value = (u64::from(byte) + a / 256 + b + position) % 256;
                luaris.push_str(&format!("\\{value:03}"));
                tag = (tag * 257 + u64::from(byte) + position) % MOD;
                tag2 = (tag2 * 263 + u64::from(byte) + position) % MOD2;
                advance(&mut a, &mut b, value, position);
            }
            luaris.push('"');
            format!("{{{luaris},-1,{kind},{tag},{tag2}}}")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// The helper is outside customer lexical scopes. Captured host primitives are
/// passed once; frame tables are registered with the existing revocation owner.
pub(crate) fn register_runtime(name: &str, failure: &str, seed: u64, paged_bootstrap: bool) -> String {
    finish_runtime(codec_source(name, failure, seed, paged_bootstrap), seed)
}

#[cfg(test)]
pub(crate) fn runtime(name: &str, failure: &str, seed: u64) -> String {
    register_runtime(name, failure, seed, true)
}

/// Literal layers need no instruction decoder, micro-VM, or plaintext importer.
/// Remove those owned helpers before any later pass sees this AST.
pub(crate) fn literal_runtime(name: &str, failure: &str, seed: u64) -> String {
    literal_runtime_for_kind(name, failure, seed, None)
}

/// Admission kernels contain only compiler-owned compact integer literals.
/// Keep the exact authenticated numeric reader, generation tracking, churn and
/// resealing, without instantiating the unused 256-character string alphabet.
/// Other record kinds fail closed; callers must validate the complete pool.
pub(crate) fn compact_integer_runtime(name: &str, failure: &str, seed: u64) -> String {
    literal_runtime_for_kind(name, failure, seed, Some(LiteralCapabilities {
        kinds: [false, false, false, false, false, true],
        string_words: Default::default(),
    }))
}

#[derive(Default)]
struct LiteralCapabilities {
    kinds: [bool; 6],
    string_words: std::collections::BTreeSet<usize>,
}

/// Specialize only to the complete immutable pool union, including descendants.
/// Authentication, generation checks, churn and resealing stay identical. An
/// absent record kind/word width is a denial, never a plaintext fallback.
pub(crate) fn literal_runtime_for_pool<'a>(name: &str, failure: &str, seed: u64,
    literals: impl IntoIterator<Item = &'a String>) -> String {
    let mut capabilities = LiteralCapabilities::default();
    for source in literals {
        let (kind, bytes) = literal_bytes(source).expect("compiled literal");
        let kind = if kind == 0 {
            capabilities.string_words.insert(bytes.len().div_ceil(6));
            4
        } else if kind == 1 {
            numeric_literal(source).map_or(1, |value| {
                if (0.0..16_777_216.0).contains(&value) && value.fract() == 0.0 { 5 } else { 2 }
            })
        } else { usize::from(kind) };
        capabilities.kinds[kind] = true;
        // A spelling record may be converted to the exact mantissa format on
        // its first read on hosts without integer subtypes.
        if kind == 1 { capabilities.kinds[2] = true; }
    }
    literal_runtime_for_kind(name, failure, seed, Some(capabilities))
}

fn literal_runtime_for_kind(name: &str, failure: &str, seed: u64, capabilities: Option<LiteralCapabilities>) -> String {
    use full_moon::{
        ast::{Block, Stmt},
        visitors::VisitorMut,
    };
    struct Prune { numeric: bool, step: bool }
    impl VisitorMut for Prune {
        fn visit_block(&mut self, block: Block) -> Block {
            let stmts = block.stmts_with_semicolon().filter(|(stmt, _)| {
                !matches!(stmt, Stmt::LocalFunction(f) if matches!(f.name().token().to_string().as_str(), "decode" | "instructions" | "seal" | "decoy" | "unpack_instructions") || !self.numeric && f.name().token().to_string()=="numeric" || !self.step && f.name().token().to_string()=="step")
                    && !matches!(stmt, Stmt::LocalAssignment(a) if a.names().iter().any(|name| name.token().to_string()=="packed_digits"))
            }).cloned().collect();
            block.with_stmts(stmts)
        }
    }
    let mut source = codec_source(name, failure, seed, false).replace(
        "return {decode,constants,number,seal,decoy,raise,instructions,unpack_instructions}",
        "return {false,constants}",
    );
    let numeric = capabilities.as_ref().is_none_or(|caps| caps.kinds[1]);
    let step = capabilities.as_ref().is_none_or(|caps| caps.kinds[1] || caps.kinds[2] || caps.kinds[3]);
    if let Some(caps) = capabilities {
        // Each fast materializer is contiguous in the owned source. Drop only
        // branches that no valid record in this factory can ever select.
        for (kind, next) in [(5, "    if kind==4 then\n"), (4, "    if kind==2 then\n"), (2, "\n    local a,b=(key+nonce)%16777213,(seed+slot)%16777213\n")] {
            if !caps.kinds[kind] {
                let start = source.find(&format!("    if kind=={kind} then\n")).expect("owned kind branch");
                let finish = source[start..].find(next).expect("owned kind boundary") + start;
                source.replace_range(start..finish, "");
            }
        }
        if !caps.kinds[1] && !caps.kinds[3] {
            let start = source.find("\n    local a,b=(key+nonce)%16777213,(seed+slot)%16777213\n").expect("owned legacy reader") + 1;
            let finish = source[start..].find("   end\n   if capability then").expect("owned constant reader boundary") + start;
            source.replace_range(start..finish, "    fail(\"LUARIS_VM_CONSTANT\",0)\n");
            source = source.replace(" local alphabet={}\n for index=0,255 do alphabet[index]=char(index) end\n", "");
        } else {
            // Fast numeric/string branches return above. Validate only the
            // legacy fallback here, keeping no extra kind lookup on those hot
            // reads while denying every unsupported kind before byte decoding.
            let allowed = [1,3].into_iter().filter(|kind| caps.kinds[*kind]).map(|kind| format!("kind=={kind}")).collect::<Vec<_>>().join(" or ");
            let start = source.find("\n    local a,b=(key+nonce)%16777213,(seed+slot)%16777213\n").expect("owned legacy reader") + 1;
            source.insert_str(start, &format!("    if not ({allowed}) then fail(\"LUARIS_VM_CONSTANT\",0) end\n"));
            if !caps.kinds[3] {
                let start = source.find("    if kind==3 then\n").expect("owned boolean reader");
                let finish = source[start..].find("    if kind==1 then\n").expect("owned boolean boundary") + start;
                source.replace_range(start..finish, "");
            }
            if !caps.kinds[1] {
                let start = source.find("    if kind==1 then\n").expect("owned spelling reader");
                let finish = source[start..].find("    return value\n").expect("owned spelling boundary") + start;
                source.replace_range(start..finish, "");
            }
        }
        if caps.kinds[4] {
            let original = string_read_source();
            let mut specialized = original.clone();
            for count in 1..=4 {
                if !caps.string_words.contains(&count) {
                    let start = specialized.find(&format!("     if #encoded=={count} then\n")).expect("owned word materializer");
                    let next = if count == 4 { "     local plain=not resealOnly and {}".to_owned() } else { format!("     if #encoded=={} then\n", count+1) };
                    let finish = specialized[start..].find(&next).expect("owned materializer boundary") + start;
                    specialized.replace_range(start..finish, "");
                }
            }
            if caps.string_words.iter().all(|count| (1..=4).contains(count)) {
                let start = specialized.find("     local plain=not resealOnly and {}").expect("owned general materializer");
                specialized.replace_range(start.., "     fail(\"LUARIS_VM_CONSTANT\",0)\n");
            }
            source = source.replace(&original, &specialized);
        }
    }
    let source =
        luaris_ast::print(&Prune { numeric, step }.visit_ast(luaris_ast::parse(&source).expect("literal codec")));
    finish_runtime(source, seed)
}

pub(crate) fn string_runtime(name: &str, failure: &str, seed: u64) -> String {
    let read = string_read_source().replace(
        "generations[slot]=frame",
        "generations[slot]=frame if packed then record[1]=encoded end",
    );
    let nonce_setup=INITIAL_NONCE_SETUP;
    let epoch = seed % MOD;
    finish_runtime(
        format!(
            r#"
{name}=(function(fail,char,concat,meta,floor,sub,byte,tostr)
 local rt=0
 local rs=tostr({{}})
 for ri=1,#rs do rt=(rt*31+byte(rs,ri))%16777213 end
 local epoch=({epoch}+rt)%16777213
 local function step(a,b,v,p)
  a=(a*157+b+v+p)%16777213 b=(b*173+a+v*17+97)%16777213
  return a,b
 end
 local digits={{}}
 local alphabet="{alphabet}"
 for i=1,#alphabet do digits[byte(alphabet,i)]=i-1 end
 local function constants(records,key,seed,capability,relocate)
{nonce_setup}  epoch=(epoch*157+seed+key+1)%16777213
  local frame=epoch
  local generations={{}}
  local span=#records
  local locations=relocate and span>1 and {{}}
  local cursor=locations and frame%span or 0
  local churn=0
  local function open(slot,resealOnly)
   local physical=locations and locations[slot] or slot
   local record=records[physical]
   if not record or record[3]~=4 then fail("LUARIS_VM_CONSTANT",0) end
   local encoded,nonce=record[1],record[2]
   local expected=generations[slot]
   if expected and expected~=nonce then fail("LUARIS_VM_CONSTANT",0) end
   local initial=nonce==-1
   if initial then nonce=(nonceBase+slot*nonceStride)%16777212+1 end
   local packed=initial and type(encoded)=="string"
   if packed then
    local length=record[5]
    if type(length)~="number" or length%1~=0 or length==0 then fail("LUARIS_VM_CONSTANT",0) end
    local size=length<0 and -length or length
    local tail=size%6
    if (length<0)~=(tail~=0) or #encoded~=floor((size*8+5)/6) then fail("LUARIS_VM_CONSTANT",0) end
    local words={{}}
    local offset=1
    while offset<=#encoded do
     local last=offset+7 if last>#encoded then last=#encoded end
     local word=0
     for i=offset,last do
      local digit=digits[byte(encoded,i)]
      if digit==nil then fail("LUARIS_VM_CONSTANT",0) end
      word=word*64+digit
     end
     words[#words+1]=word
     offset=last+1
    end
    encoded=words
   end
   {read}
  end
  local function read(slot)
   if span>1 then
    churn=churn+1
    if churn==16 then
     churn=0 cursor=cursor%span+1
     if cursor~=slot then
      open(cursor,true)
      local value=open(slot)
      -- Keep authentication indexed by logical slot while moving ciphertext.
      if locations then
       local a,b=locations[cursor] or cursor,locations[slot] or slot
       records[a],records[b]=records[b],records[a]
       locations[cursor],locations[slot]=b,a
      end
      return value
     end
    end
   end
   return open(slot)
  end
  if capability then return read end
  return meta({{}},{{__index=function(_,slot) return read(slot) end,__metatable=false}})
 end
 return {{false,constants}}
end)({failure},string.char,table.concat,setmetatable,math.floor,string.sub,string.byte,tostring)
"#,
            alphabet = STRING_WORD_ALPHABET,
        ),
        seed,
    )
}

fn string_read_source() -> String {
    let source = r#"
     local length=record[5] local lastLimit=281474976710656
     if length%1~=0 then fail("LUARIS_VM_CONSTANT",0) end
     if length<0 then
      length=-length local tail=length%6 if tail==0 then fail("LUARIS_VM_CONSTANT",0) end
      lastLimit=256^tail local last=encoded[#encoded]
      if last%1~=0 or last<0 or last>=lastLimit then fail("LUARIS_VM_CONSTANT",0) end
     end
     local count=(length+5)/6 count=count-count%1
     if #encoded~=count then fail("LUARIS_VM_CONSTANT",0) end
     frame=(frame*173+nonce+slot+1)%16777213
     local tag,newtag=(nonce+seed+slot+length*31)%16777213,(frame+seed+slot+length*31)%16777213
     local tag2,newtag2=(nonce+seed%15485863+slot+length*37)%15485863,(frame+seed%15485863+slot+length*37)%15485863
     -- Most field names fit in one word. Keep authentication and resealing,
     -- but avoid allocating an array and calling concat for a single fragment.
     if #encoded==1 then
      local luaris=encoded[1]
      local coefficient=(key+157)%16777213+1
      local word=(luaris-nonce*coefficient-seed)%lastLimit
      tag=(tag*257+word+1)%16777213
      tag2=(tag2*263+word+1)%15485863
      if tag~=record[4] or tag2~=record[6] then fail("LUARIS_VM_CONSTANT",0) end
      encoded[1]=(luaris+(frame-nonce)*coefficient)%lastLimit
      record[2],record[4],record[6]=frame,(newtag*257+word+1)%16777213,(newtag2*263+word+1)%15485863
      generations[slot]=frame
      if resealOnly then return end
      -- Emit only authenticated bytes. Short field names and split-string
      -- fragments avoid padding, substring allocation and unused divisions.
      if length==1 then return char(word%256) end
      if length==2 then return char(word%256,floor(word/256)%256) end
      if length==3 then return char(word%256,floor(word/256)%256,floor(word/65536)%256) end
      if length==4 then return char(word%256,floor(word/256)%256,floor(word/65536)%256,floor(word/16777216)%256) end
      if length==5 then return char(word%256,floor(word/256)%256,floor(word/65536)%256,floor(word/16777216)%256,floor(word/4294967296)%256) end
      return char(word%256,floor(word/256)%256,floor(word/65536)%256,floor(word/16777216)%256,floor(word/4294967296)%256,floor(word/1099511627776))
     end
     if #encoded==2 then
      local c1,c2=encoded[1],encoded[2]
      local k1,k2=(key+157)%16777213+1,(key+314)%16777213+1
      local w1,w2=(c1-nonce*k1-seed)%281474976710656,(c2-nonce*k2-seed*2)%lastLimit
      tag=((tag*257+w1+1)%16777213*257+w2+2)%16777213
      tag2=((tag2*263+w1+1)%15485863*263+w2+2)%15485863
      if tag~=record[4] or tag2~=record[6] then fail("LUARIS_VM_CONSTANT",0) end
      encoded[1],encoded[2]=(c1+(frame-nonce)*k1)%281474976710656,(c2+(frame-nonce)*k2)%lastLimit
      record[2],record[4],record[6]=frame,((newtag*257+w1+1)%16777213*257+w2+2)%16777213,((newtag2*263+w1+1)%15485863*263+w2+2)%15485863
      generations[slot]=frame
      if resealOnly then return end
      return sub(char(w1%256,floor(w1/256)%256,floor(w1/65536)%256,floor(w1/16777216)%256,floor(w1/4294967296)%256,floor(w1/1099511627776),w2%256,floor(w2/256)%256,floor(w2/65536)%256,floor(w2/16777216)%256,floor(w2/4294967296)%256,floor(w2/1099511627776)),1,length)
     end
     local plain=not resealOnly and {}
     for p=1,#encoded do
      local luaris=encoded[p]
      local limit=p==#encoded and lastLimit or 281474976710656
      local coefficient=(key+p*157)%16777213+1
      local word=(luaris-nonce*coefficient-seed*p)%limit
      tag=(tag*257+word+p)%16777213
      newtag=(newtag*257+word+p)%16777213
      tag2=(tag2*263+word+p)%15485863
      newtag2=(newtag2*263+word+p)%15485863
      if plain then plain[p]=char(word%256,floor(word/256)%256,floor(word/65536)%256,floor(word/16777216)%256,floor(word/4294967296)%256,floor(word/1099511627776)) end
     end
     if tag~=record[4] or tag2~=record[6] then fail("LUARIS_VM_CONSTANT",0) end
     -- Commit only authenticated reads. A caught failure must not partially
     -- reseal this record and poison later branches/invocations using it.
     for p=1,#encoded do
      local limit=p==#encoded and lastLimit or 281474976710656
      local coefficient=(key+p*157)%16777213+1
      encoded[p]=(encoded[p]+(frame-nonce)*coefficient)%limit
     end
     record[2],record[4],record[6]=frame,newtag,newtag2
     generations[slot]=frame
     if resealOnly then return end
     return sub(concat(plain),1,length)
"#;
    // Common labels fit in 13-24 bytes. Authenticate all words before writing
    // the new seal, and materialize one string without a temporary word array.
    let mut fast = String::new();
    for count in [3, 4] {
        fast.push_str(&format!("     if #encoded=={count} then\n"));
        for p in 1..=count {
            let modulus=if p==count {"lastLimit"}else{"281474976710656"};
            fast.push_str(&format!("      local c{p}=encoded[{p}] local k{p}=(key+{})%16777213+1 local w{p}=(c{p}-nonce*k{p}-seed*{p})%{modulus}\n      tag=(tag*257+w{p}+{p})%16777213 tag2=(tag2*263+w{p}+{p})%15485863\n",p*157));
        }
        fast.push_str("      if tag~=record[4] or tag2~=record[6] then fail(\"LUARIS_VM_CONSTANT\",0) end\n");
        for p in 1..=count {
            let modulus=if p==count {"lastLimit"}else{"281474976710656"};
            fast.push_str(&format!("      encoded[{p}]=(c{p}+(frame-nonce)*k{p})%{modulus} newtag=(newtag*257+w{p}+{p})%16777213 newtag2=(newtag2*263+w{p}+{p})%15485863\n"));
        }
        fast.push_str("      record[2],record[4],record[6]=frame,newtag,newtag2 generations[slot]=frame\n      if resealOnly then return end\n");
        let bytes = (1..=count).flat_map(|p| (0..6).map(move |byte| if byte==0 {format!("w{p}%256")} else {format!("floor(w{p}/{})%256",1u64<<(byte*8))})).collect::<Vec<_>>().join(",");
        fast.push_str(&format!("      return sub(char({bytes}),1,length)\n     end\n"));
    }
    source.replace("     local plain=not resealOnly and {}", &format!("{fast}     local plain=not resealOnly and {{}}"))
}

fn codec_source(name: &str, failure: &str, seed: u64, paged_bootstrap: bool) -> String {
    let epoch = seed % MOD;
    let instruction_alphabet = String::from_utf8(instruction_alphabet(seed).to_vec()).unwrap();
    let instruction_fields = instruction_field_order(seed).map(|field| (field + 1).to_string()).join(",");
    let string_read = string_read_source();
    let nonce_setup=INITIAL_NONCE_SETUP;
    let packed_bootstrap = if paged_bootstrap {
        include_str!("vm_codec/packed_bootstrap.lua")
            .replace("__BOOTSTRAP__", &crate::cell_vm::record::bootstrap_factory())
    } else {
        // Retain the type observation and its owner gate. A table cannot be
        // interpreted as legacy wire data when this build has no paged reader.
        "local packedKind=type_of(packed)\nif allowed~=nil and not allowed() then return nil end\nif packedKind=='table' then fail('LUARIS_VM_WIRE',0) return nil end".to_owned()
    };
    let source = format!(
        r#"
{name}= (function(fail,byte,char,concat,number,meta,floor,frexp,ldexp,huge,raise,sub,tointeger,tostr,type_of,next0,rawset0)
 -- Per-run reseal nonce. The build-time seal and every first read authenticate
 -- against the baked record nonce, never this value, so folding it in changes
 -- only the ongoing reseal schedule. Fresh-table identity diversifies runs but
 -- is observable and stubbable; it does not authenticate a host or prevent
 -- copying the complete reader. Private generations reject old records within
 -- this live reader, independently of this diversification.
 local rt=0
 local rs=tostr({{}})
 for ri=1,#rs do rt=(rt*31+byte(rs,ri))%16777213 end
 local epoch=({epoch}+rt)%16777213
 local alphabet={{}}
 for index=0,255 do alphabet[index]=char(index) end
 local function step(a,b,v,p)
  a=(a*157+b+v+p)%16777213
  b=(b*173+a+v*17+97)%16777213
  return a,b
 end
 local function numeric(record,value,key,seed,slot,nonce)
  local fraction,exponent=frexp(value)
  local sign=0
  if fraction<0 or (fraction==0 and 1/fraction<0) then sign=8192 fraction=-fraction end
  local mantissa=fraction*9007199254740992
  local high=floor(mantissa/67108864)
  local low=mantissa%67108864
  local info=exponent+2048+sign
  local a,b=step((key+nonce)%16777213,(seed+slot)%16777213,0,1)
  record[1]=(high+a*8+b)%134217728
  record[2]=nonce record[3]=2
  record[4]=(high*257+low*17+info*31+nonce)%16777213
  record[5]=(low+b*4+a)%67108864
  record[6]=(info+a+b)%32768
  record[7]=(high*263+low*19+info*37+nonce)%15485863
 end
 local function decode(rows,key,seed,opfield)
   local a,b=key%16777213,seed%16777213
   for n=1,#rows do
    local row=rows[n]
    for p=1,6 do
     a,b=step(a,b,0,p)
     local v=row[p]
     local plain=(v-a-b)%16777213
     a,b=step(a,b,v,p)
     if p~=opfield and plain==16777212 then plain=-1 end
     row[p]=plain
    end
   end
 end
 local function constants(records,key,seed,owned,capability)
{nonce_setup}   epoch=(epoch*157+seed+key+1)%16777213
   local frame=epoch
   if owned then owned[records]=true for slot=1,#records do owned[records[slot]]=true if records[slot][3]==4 then owned[records[slot][1]]=true end end end
   -- Resealing alone accepts a complete older authenticated record. Track the
   -- latest generation independently, without retaining decoded constants.
   local generations={{}}
   -- Rolling re-key: every read also reseals one cold sibling round-robin, so
   -- constants that customer code rarely touches still drift while the script
   -- runs. A static capture of the pool is stale almost immediately, not only
   -- for hot values. Bounded (one extra reseal per 16 reads), reuses
   -- the audited read path, and guards record existence so a sparse seal() pool
   -- never faults a missing slot. ponytail: fixed period, no scheduler/teardown.
   local span=#records
   local cursor=0
   local churn=0
   local moving=false
   local function read(slot,resealOnly)
    if not moving and span>1 then
     churn=churn+1
     if churn>=16 then
      churn=0 moving=true cursor=cursor%span+1
      if cursor~=slot and records[cursor] then read(cursor,true) end
      moving=false
     end
    end
    local record=records[slot]
    if not record then fail("LUARIS_VM_CONSTANT",0) end
    local encoded,nonce,kind=record[1],record[2],record[3]
    local expected=generations[slot]
    if expected and expected~=nonce then fail("LUARIS_VM_CONSTANT",0) end
   if nonce==-1 then nonce=(nonceBase+slot*nonceStride)%16777212+1 end
    if kind==5 then
     local a,b=(key+nonce)%16777213,(seed+slot)%16777213
     a=(a*157+b+1)%16777213 b=(b*173+a+97)%16777213
     local value=(encoded-a-b)%16777216
     if record[4]~=(value*257+nonce*17+seed+slot+record[5])%16777213 then fail("LUARIS_VM_CONSTANT",0) end
     if record[6]~=(value*263+nonce*19+seed%15485863+slot+record[5])%15485863 then fail("LUARIS_VM_CONSTANT",0) end
     frame=(frame*173+nonce+slot+1)%16777213
     a=(key+frame)%16777213 b=(seed+slot)%16777213
     a=(a*157+b+1)%16777213 b=(b*173+a+97)%16777213
     record[1]=(value+a+b)%16777216 record[2]=frame
     record[4]=(value*257+frame*17+seed+slot+record[5])%16777213
     record[6]=(value*263+frame*19+seed%15485863+slot+record[5])%15485863
     generations[slot]=frame
     if record[5]==0 then return value+0.0 end
     if tointeger then return tointeger(value) or value end
     return value
    end
    if kind==4 then
     {string_read}
    end
    if kind==2 then
     local a,b=step((key+nonce)%16777213,(seed+slot)%16777213,0,1)
     local high=(encoded-a*8-b)%134217728
     local low=(record[5]-b*4-a)%67108864
     local info=(record[6]-a-b)%32768
     if record[4]~=(high*257+low*17+info*31+nonce)%16777213 then fail("LUARIS_VM_CONSTANT",0) end
     if record[7]~=(high*263+low*19+info*37+nonce)%15485863 then fail("LUARIS_VM_CONSTANT",0) end
     frame=(frame*173+nonce+slot+1)%16777213
     a,b=step((key+frame)%16777213,(seed+slot)%16777213,0,1)
     record[1]=(high+a*8+b)%134217728 record[2]=frame
     record[4]=(high*257+low*17+info*31+frame)%16777213
     record[5]=(low+b*4+a)%67108864 record[6]=(info+a+b)%32768
     record[7]=(high*263+low*19+info*37+frame)%15485863
     generations[slot]=frame
     local integer=info>=16384 if integer then info=info-16384 end
     local fraction=(high*67108864+low)/9007199254740992
     if info>=8192 then fraction=-fraction info=info-8192 end
     local exponent=info-2048
     local result
     if ldexp then result=ldexp(fraction,exponent)
     elseif exponent==1024 then result=(fraction*2^1023)*2
     else result=fraction*2^exponent end
     if integer and tointeger then return tointeger(result) or result end
     return result
    end
    local a,b=(key+nonce)%16777213,(seed+slot)%16777213
    frame=(frame*173+nonce+slot+1)%16777213
    local fresh=frame
    local x,y=(key+fresh)%16777213,(seed+slot)%16777213
    local plain,sealed={{}},{{}}
    local tag=(nonce+kind)%16777213
    local newtag=(fresh+kind)%16777213
    local tag2,newtag2=(nonce+kind)%15485863,(fresh+kind)%15485863
    for p=1,#encoded do
     a,b=step(a,b,0,p)
     local v=byte(encoded,p)
     local value=(v-floor(a/256)-b-p)%256
     a,b=step(a,b,v,p)
     tag=(tag*257+value+p)%16777213
     x,y=step(x,y,0,p)
     local nextbyte=(value+floor(x/256)+y+p)%256
     x,y=step(x,y,nextbyte,p)
     newtag=(newtag*257+value+p)%16777213
     tag2=(tag2*263+value+p)%15485863 newtag2=(newtag2*263+value+p)%15485863
     plain[p]=alphabet[value] sealed[p]=alphabet[nextbyte]
    end
    if tag~=record[4] or tag2~=record[5] then fail("LUARIS_VM_CONSTANT",0) end
    record[1],record[2],record[4],record[5]=concat(sealed),fresh,newtag,newtag2
    generations[slot]=fresh
    local value=concat(plain)
    if kind==3 then
     if value=="true" then return true end
     if value=="false" then return false end
     fail("LUARIS_VM_CONSTANT",0)
    end
    if kind==1 then
     value=number(value) if value==nil then fail("LUARIS_VM_CONSTANT",0) end
     if not tointeger and frexp and ldexp and value~=huge and value~=-huge then numeric(record,value,key,seed,slot,fresh) end
    end
    return value
   end
   if capability then return read end
   local proxy=meta({{}},{{__index=function(_,slot) return read(slot) end,__metatable=false}})
   if owned then owned[proxy]=true end
   return proxy
 end
 local admissions
 local function instructions(records,key,seed,opfield,owned,check,fields,map,weights,metadata,layout)
  local admitted=admissions and admissions[records]
  if admitted then
   admissions[records]=nil
   if admitted[1]~=key or admitted[2]~=seed or admitted[4]~=opfield then fail("LUARIS_VM_WIRE",0) end
  end
  if owned then owned[records]=true for column=1,8 do owned[records[column]]=true end end
  local first,second,third,fourth,fifth,sixth,tags,nonces=records[1],records[2],records[3],records[4],records[5],records[6],records[7],records[8]
  local coefficients={{}}
  for p=1,6 do coefficients[p]=(seed*(p*37+13)+key*(p*11+17))%251+1 end
  local epoch=(key+seed+rt)%65521
  local w1,w2,w3,w4,w5,w6=weights[fields[1]],weights[fields[2]],weights[fields[3]],weights[fields[4]],weights[fields[5]],weights[fields[6]]
  local c1,c2,c3,c4,c5,c6=coefficients[1],coefficients[2],coefficients[3],coefficients[4],coefficients[5],coefficients[6]
  local indexmul,tagadd=metadata[5],metadata[6]+metadata[7]
  local noncemul=(key+seed)%223+19
  local seal=layout and layout[2] or 0
  local raw={{}}
  local generations={{}}
  if owned then owned[generations]=true end
  local witnesses=metadata[18] and {{}}
  if witnesses and owned then owned[witnesses]=true end
  local function witness(slot,nonce)
   return (first[slot]*c6+second[slot]*c5+third[slot]*c4+fourth[slot]*c3+fifth[slot]*c2+sixth[slot]*c1+tags[slot]*noncemul+nonce*251+slot)%15485863
  end
  -- Decode, authenticate, accumulate the layout seal and normalize in one
  -- traversal. Only one transient plaintext row exists; each retained row is
  -- resealed before the next one opens. No handler runs before all checks pass.
  for slot=1,#first do
   local nonce=nonces[slot]
   local a,b=(key+nonce)%16777213,(seed+slot)%16777213
   local tag=slot*indexmul+tagadd
   local fp1,fp2=(key+slot*257)%16777213,(seed+slot*263)%15485863
   if layout then seal=seal+slot*layout[3] end
   for p=1,6 do
    a,b=step(a,b,0,p)
    local luaris=records[p][slot]
    local value=(luaris-a-b)%16777213
    a,b=step(a,b,luaris,p)
    if p~=opfield and value==16777212 then value=-1 end
    raw[p]=value
    if admitted then fp1=(fp1*131+value+p)%16777213 fp2=(fp2*137+value+p*17)%15485863 end
    if check then tag=tag+value*weights[p] end
    if layout then seal=seal+value*layout[p+3] end
   end
    if admitted then
     if admitted[3][slot]~=fp1*15485863+fp2 then fail("LUARIS_VM_INSTRUCTION",0) end admitted[3][slot]=nil
    elseif check and tags[slot]~=tag%16777213 then fail("LUARIS_VM_INSTRUCTION",0) end
    if layout then seal=seal%16777213 end
    local v1,v2,v3,v4,v5,v6=map[(raw[fields[1]]-slot*metadata[3]-metadata[4])%16777213],raw[fields[2]],raw[fields[3]],raw[fields[4]],raw[fields[5]],raw[fields[6]]
    if not v1 then fail("LUARIS_VM_OPCODE",0) end
    epoch=(epoch+slot+nonce)%65521
    nonce=(nonce+1+epoch)%16777213
    -- The transport nonce is consumed here. Only the private generation table
    -- retains the normalized nonce; exposed wire copies cannot change it.
    nonces[slot]=nil
    generations[slot]=nonce
    first[slot],second[slot],third[slot],fourth[slot],fifth[slot],sixth[slot]=v1+nonce*c1,v2+nonce*c2,v3+nonce*c3,v4+nonce*c4,v5+nonce*c5,v6+nonce*c6
    tags[slot]=(slot*indexmul+tagadd+v1*w1+v2*w2+v3*w3+v4*w4+v5*w5+v6*w6+nonce*noncemul)%16777213
    if witnesses then witnesses[slot]=witness(slot,nonce) end
   end
   for p=1,6 do raw[p]=nil end
   if layout and seal~=layout[1] then fail("LUARIS_VM_LAYOUT",0) end
   local function fetch(slot,context)
    local nonce=generations[slot]
    if nonce==nil then return nil end
    local v1,v2,v3,v4,v5,v6=first[slot]-nonce*c1,second[slot]-nonce*c2,third[slot]-nonce*c3,fourth[slot]-nonce*c4,fifth[slot]-nonce*c5,sixth[slot]-nonce*c6
    local tag=tags[slot]
    if check and tag~=(slot*indexmul+tagadd+v1*w1+v2*w2+v3*w3+v4*w4+v5*w5+v6*w6+nonce*noncemul)%16777213 then fail("LUARIS_VM_INSTRUCTION",0) end
    epoch=(epoch+slot+nonce+(context or 0))%65521
    -- Both sums are below twice the modulus; keep the exact reseal schedule
    -- without two general modulo operations on every authenticated fetch.
    local fresh=nonce+1+epoch
    if fresh>=16777213 then fresh=fresh-16777213 end
    first[slot],second[slot],third[slot],fourth[slot],fifth[slot],sixth[slot]=v1+fresh*c1,v2+fresh*c2,v3+fresh*c3,v4+fresh*c4,v5+fresh*c5,v6+fresh*c6
    local nexttag=tag+(fresh-nonce)*noncemul
    if fresh>=nonce then
     if nexttag>=16777213 then nexttag=nexttag-16777213 end
    else nexttag=nexttag%16777213 end
    tags[slot]=nexttag
    generations[slot]=fresh
    return v1,v2,v3,v4,v5,v6
   end
   if not witnesses then return fetch end
   return function(slot,context)
    local nonce=generations[slot]
    if nonce==nil then return nil end
    if witnesses[slot]~=witness(slot,nonce) then fail("LUARIS_VM_STRUCTURE",0) end
    local a,b,c,d,e,f=fetch(slot,context)
    witnesses[slot]=witness(slot,generations[slot])
    return (a),b,c,d,e,f
   end
 end
 local function seal(value,key,seed,spans)
  local records={{}}
  for index=1,#spans do
   local offset,length=spans[index][1],spans[index][2]
   epoch=(epoch*157+seed+offset+1)%16777213
   local nonce=epoch
   local slot=offset
   local tag=(nonce+seed+slot+length*31)%16777213
   local tag2=(nonce+seed%15485863+slot+length*37)%15485863
   local tail=length%6 local lastLimit=tail>0 and 256^tail or 281474976710656
   local encoded={{}}
   local position=0
   for p=1,length,6 do
    position=position+1
    local word=byte(value,offset+p-1)
    if p<length then word=word+byte(value,offset+p)*256 end
    if p+1<length then word=word+byte(value,offset+p+1)*65536 end
    if p+2<length then word=word+byte(value,offset+p+2)*16777216 end
    if p+3<length then word=word+byte(value,offset+p+3)*4294967296 end
    if p+4<length then word=word+byte(value,offset+p+4)*1099511627776 end
    local limit=p+5>=length and lastLimit or 281474976710656
    local luaris=(word+nonce*((key+position*157)%16777213+1)+seed*position)%limit
    tag=(tag*257+word+position)%16777213
    tag2=(tag2*263+word+position)%15485863
    encoded[position]=luaris
   end
   records[slot]={{encoded,nonce,4,tag,tail>0 and -length or length,tag2}}
  end
  return constants(records,key,seed,nil)
 end
 local function decoy(a,b,c,d,nonce)
  -- Private register addresses and self-modifying successor records are valid
  -- only in this micro-VM. The bounded tape never touches customer registers.
  local left=a%65521+1
  local right=b%65521+65523
  local bank={{[-1]=c,[-2]=d}}
  local tape={{[left]={{1,right,-1,a}},[right]={{2,left,-2,b}}}}
  local pc=left
  for tick=1,3+d%5 do
   local instruction=tape[pc]
   local address=instruction[3]
   if instruction[1]<2 then
    bank[address]=(bank[address]*157+instruction[4]+nonce)%16777213
   else
    bank[address]=(bank[address]*173-bank[-1]+instruction[4])%16777213
   end
   instruction[4]=(instruction[4]+bank[address]+tick)%16777213
   instruction[1]=3-instruction[1]
   nonce=(nonce+bank[address]+pc)%16777213
   pc=instruction[2]
  end
  return (nonce+bank[-1]+bank[-2])%16777213
 end
 -- Parse compact ciphertext only when its prototype is first invoked. A
 -- single string avoids thousands of numeric AST nodes in Luau's compiler.
 -- Eight columns replace one table per instruction. Readers capture the
 -- columns directly, avoiding both row allocation and per-field flat offsets.
 local packed_digits
 local function unpack_instructions(packed,key,seed,owned,allowed,opfield)
  if allowed~=nil and not allowed() then return nil end
  {packed_bootstrap}
  if #packed%32~=0 then fail("LUARIS_VM_WIRE",0) end
  if not packed_digits then
   packed_digits={{}}
   local alphabet="{instruction_alphabet}"
   for n=1,64 do packed_digits[byte(alphabet,n)]=n-1 end
  end
  local digits=packed_digits
  local records={{{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}}}}
  local wire_fields={{{instruction_fields}}}
  local slot=1
  for start=1,#packed,32 do
   for field=0,7 do
    local a,b,c,d=byte(packed,start+field*4,start+field*4+3)
    a,b,c,d=digits[a],digits[b],digits[c],digits[d]
    if not a or not b or not c or not d then fail("LUARIS_VM_WIRE",0) end
    records[wire_fields[field+1]][slot]=((a*64+b)*64+c)*64+d
   end
   slot=slot+1
  end
  return records
 end
 return {{decode,constants,number,seal,decoy,raise,instructions,unpack_instructions}}
end)({failure},string.byte,string.char,table.concat,tonumber,setmetatable,math.floor,math.frexp,math.ldexp,math.huge,error,string.sub,math.tointeger,tostring,type,next,rawset)
"#
    );
    source
}

fn finish_runtime(source: String, seed: u64) -> String {
    // These are emitter-owned arithmetic sequences, not customer function
    // calls. Inline their rounds before VM compilation so each word does not
    // allocate four extra closure frames. The operations still execute inside
    // the enclosing VM handler/body, with the same feedback and checks.
    let mut source = source;
    for (left, right, value, position) in [
        ("a", "b", "0", "p"),
        ("a", "b", "v", "p"),
        ("a", "b", "luaris", "p"),
        ("a", "b", "encrypted", "p"),
        ("x", "y", "0", "p"),
        ("x", "y", "nextword", "p"),
        ("x", "y", "nextbyte", "p"),
        ("a", "b", "0", "position"),
        ("a", "b", "luaris", "position"),
    ] {
        source = source.replace(
            &format!("{left},{right}=step({left},{right},{value},{position})"),
            &format!("{left}=({left}*157+{right}+{value}+{position})%16777213 {right}=({right}*173+{left}+{value}*17+97)%16777213"),
        );
    }
    let ast = bind_runtime_type_literals(
        bind_coefficients(luaris_ast::parse(&source).expect("private VM codec must parse")),
        seed ^ 0x434f_4445_4354_5950,
    );
    // Scope renaming indexes original byte offsets. The inserted declarations
    // and identifier nodes need a fresh, consistent coordinate space.
    let ast = luaris_ast::parse(&luaris_ast::print(&ast)).expect("bound VM codec must parse");
    let renamed = crate::rename::Rename {
        seed: seed ^ 0xDEC0_DE73,
    }
    .apply(ast);
    format!("local {}", luaris_ast::print(&renamed).trim_start())
}

#[cfg(test)]
mod research_regressions {
    use super::*;

    #[test]
    fn legacy_only_register_runtime_preserves_wire_and_denies_unexpected_tables() {
        use crate::onyx_vm::language::tests::execute;
        let codec = register_runtime("codec", "error", 73, false);
        assert!(codec.len() < runtime("codec", "error", 73).len());
        let packed = pack_instruction_words(&[[1, 2, 3, 4, 5, 6, 7, 8]], 73);
        let source = format!(r#"
local alive, observed = true, 0
local packet = setmetatable({{}}, {{__index=function()error('TABLE_WAS_READ',0)end}})
local original_type = type
type = function(value)
 if rawequal(value,packet) then observed=observed+1 alive=false end
 return original_type(value)
end
{codec}
type = original_type
local records=codec[8]('{packed}')
for column=1,8 do assert(records[column][1]==column) end
local ok,value=pcall(codec[8],packet,0,0,nil,function()return alive end,1)
assert(ok and value==nil and observed==1)
local ok,reason=pcall(codec[8],packet)
assert(not ok and reason=='LUARIS_VM_WIRE' and observed==2)
return true
"#);
        for lua51 in [false, true] {
            assert_eq!(execute(&source, lua51), execute("return true", lua51));
        }
    }

    #[test]
    fn compact_register_bootstrap_keeps_context_and_startup_tamper_checks() {
        let rows=(1..=257).map(|id|vec![17,id%11,0,-1,id*7,0]).collect::<Vec<_>>();
        let packet=crate::cell_vm::record::bootstrap_packet(&rows,73,17).unwrap().unwrap();
        let mut seal=3i64;
        for (index,row) in rows.iter().enumerate(){seal+=((index+1)*5)as i64;for (value,weight) in row.iter().zip([7,11,13,17,19,23]){seal+=value*weight;}seal=seal.rem_euclid(MOD as i64);}
        let source=format!(r#"{}
local owned={{}} local function create(key)
 local packet={packet} return codec[8](packet,key,29,owned,function()return true end,1)
end
local fields={{1,2,3,4,5,6}} local weights={{2,3,5,7,11,13}} local map={{[17]=9}}
local metadata={{0,0,0,0,7,11,13,0,0,0,0,0,0,0,0,0,0,true}}
local layout={{{seal},3,5,7,11,13,17,19,23}}
local function open(records,key) return codec[7](records,key,29,1,owned,true,fields,map,weights,metadata,layout) end
local records=create(17) local read=open(records,17)
assert(next(records[8])==nil)
for pass=1,3 do for id=1,257 do local a,b,c,d,e,f=read(id,pass) assert(a==9 and b==id%11 and c==0 and d==-1 and e==id*7 and f==0) end end
local ok,reason=pcall(create,18) assert(not ok and reason=='LUARIS_VM_RECORD',tostring(reason))
records=create(17) records[1][1]=records[1][1]+1
ok,reason=pcall(open,records,17) assert(not ok and reason=='LUARIS_VM_INSTRUCTION',tostring(reason))
ok,reason=pcall(open,records,17) assert(not ok,'consumed authentication was replayed')
records=create(17) ok,reason=pcall(open,records,18) assert(not ok and reason=='LUARIS_VM_WIRE',tostring(reason))
ok,reason=pcall(open,records,17) assert(not ok,'wrong-key attempt retained authentication')
for _,check in ipairs({{false,true}}) do for _,shape in ipairs({{false,true}}) do
 records=create(17) records[1][1]=records[1][1]+1
 ok,reason=pcall(codec[7],records,17,29,1,owned,check,fields,map,weights,metadata,shape and layout or nil)
 assert(not ok and reason=='LUARIS_VM_INSTRUCTION','startup binding depended on optional checks')
end end
return true"#,runtime("codec","error",73));
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&source,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));}
    }

    #[test]
    fn compact_register_bootstrap_preserves_legacy_modulo_and_opcode_fields() {
        for opfield in 1..=6 {
            let rows = (1..=129).map(|id| std::array::from_fn::<_, 6, _>(|p| {
                if p + 1 == opfield { 17 + (id % 3 - 1) * MOD as i64 }
                else { [-1, MOD as i64 - 1, -(MOD as i64) - 1, MOD as i64, -2, 2 * MOD as i64 + 3][(id as usize + p) % 6] }
            })).collect::<Vec<_>>();
            let normalized = rows.iter().map(|row| std::array::from_fn::<_, 6, _>(|p| {
                let value = row[p].rem_euclid(MOD as i64);
                if p + 1 != opfield && value == MOD as i64 - 1 { -1 } else { value }
            })).collect::<Vec<_>>();
            let plain = rows.iter().map(|row| row.to_vec()).collect::<Vec<_>>();
            let packet = crate::cell_vm::record::bootstrap_packet(&plain, 73, 17).unwrap().unwrap();
            let sealed = seal_instruction_rows(&rows, 17, 29);
            let wire = sealed.iter().enumerate().map(|(index, row)| {
                let mut result = [0; 8];
                for (p, value) in row.iter().enumerate() { result[p] = *value as u64; }
                result[6] = (index as i64 + 1 + normalized[index].iter().sum::<i64>()).rem_euclid(MOD as i64) as u64;
                result[7] = instruction_nonce(29, index + 1);
                result
            }).collect::<Vec<_>>();
            let legacy = pack_instruction_words(&wire, 73);
            let fields = std::iter::once(opfield).chain((1..=6).filter(|p| *p != opfield)).map(|p| p.to_string()).collect::<Vec<_>>().join(",");
            let source = format!(r#"{}
local owned={{}} local fields={{{fields}}} local weights={{1,1,1,1,1,1}}
local metadata={{0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,true}}
local function open(records,field) return codec[7](records,17,29,field,owned,true,fields,{{[17]=9}},weights,metadata,nil) end
local function create() return codec[8]({packet},17,29,owned,function()return true end,{opfield}) end
local old=open(codec[8]('{legacy}'),{opfield}) local new=open(create(),{opfield})
for pass=1,3 do for slot=1,129 do
 local a={{old(slot,pass)}} local b={{new(slot,pass)}} for p=1,6 do assert(a[p]==b[p],'modulo/field ABI') end
end end
local ok,reason=pcall(open,create(),{wrong}) assert(not ok and reason=='LUARIS_VM_WIRE',tostring(reason))
return true"#, runtime("codec", "error", 73), wrong=opfield % 6 + 1);
            for lua51 in [false, true] {
                assert_eq!(crate::onyx_vm::language::tests::execute(&source, lua51), crate::onyx_vm::language::tests::execute("return true", lua51));
            }
        }
    }

    #[test]
    fn compact_register_bootstrap_cancellation_purges_without_late_callbacks() {
        let rows=(1..=257).map(|id|vec![17,id%11,0,-1,id*7,0]).collect::<Vec<_>>();
        let packet=crate::cell_vm::record::bootstrap_packet(&rows,73,17).unwrap().unwrap();
        let source=format!(r#"local env=getfenv(0) local originalType,originalByte,originalString=type,string.byte,string
local alive=true local owned={{}} local calls={{byte=0,type=0,own=0}} local after=0 local stopKind,stopAt
local function purge() alive=false for object in pairs(owned) do for key in pairs(object) do object[key]=nil end end end
local function observe(kind)
 if not alive then after=after+1 error('CALLBACK_AFTER_DENIAL',0) end
 calls[kind]=calls[kind]+1 if stopKind==kind and calls[kind]==stopAt then purge() end
end
local function fresh()
 env.type=function(value) local actual=originalType(value) observe('type') return actual end
 local hooked={{}} for k,v in pairs(originalString) do hooked[k]=v end
 hooked.byte=function(...) local value=originalByte(...) observe('byte') return value end env.string=hooked
 {}
 env.type=originalType env.string=originalString return codec
end
local function prepare()
 alive=true after=0 stopKind=nil calls={{byte=0,type=0,own=0}}
 owned=setmetatable({{}},{{__newindex=function(t,object,value) rawset(t,object,value) observe('own') end}})
 local codec=fresh() calls={{byte=0,type=0,own=0}}
 local packet={packet} return codec,packet
end
local codec,packet=prepare() assert(codec[8](packet,17,29,owned,function()return alive end,1))
local maximum=calls
for _,kind in ipairs({{'byte','type','own'}}) do
 local cuts={{maximum[kind]-1,maximum[kind]}}
 for i=1,math.min(maximum[kind],32) do cuts[#cuts+1]=i end
 for i=1,16 do cuts[#cuts+1]=math.floor(maximum[kind]*i/17)+1 end
 for _,at in ipairs(cuts) do
  local codec,packet=prepare() stopKind,stopAt=kind,at
  local ok,result=pcall(codec[8],packet,17,29,owned,function()return alive end,1)
  assert(ok and result==nil,kind..'/'..at..': '..tostring(result)) assert(after==0,'late callback')
  for object in pairs(owned) do assert(next(object)==nil,'repopulated owned state '..kind..'/'..at) end
 end
end return true"#,runtime("codec","error",73));
        for lua51 in [false,true] {assert_eq!(crate::onyx_vm::language::tests::execute(&source,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));}
    }

    fn run_pool_fixture(source: &str, label: &str) {
        let luau=std::env::var("LUARIS_LUAU_BIN").or_else(|_|std::env::var("LUAU_BIN")).unwrap_or_else(|_|if cfg!(windows) {"luau.exe"} else {"luau"}.into());
        let lua51=std::env::var("LUARIS_LUA51").unwrap_or_else(|_|if cfg!(windows) {"lua5.1.exe"} else {"lua5.1"}.into());
        for (name,runtime) in [("luau",luau),("lua51",lua51)] {
            let path = std::env::temp_dir().join(format!("luaris-pool-{}-{label}-{name}.lua", std::process::id()));
            std::fs::write(&path, source).unwrap();
            let output = std::process::Command::new(&runtime).arg(&path).output().expect("real Lua runtime required");
            let _ = std::fs::remove_file(path);
            assert!(output.status.success(), "{label}/{runtime}: {}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        }
    }

    #[test]
    fn pool_specialization_preserves_all_literal_formats_and_rejects_absent_capabilities() {
        let pools = [
            vec!["0", "16777215", "3.0", "0x2A", "0b101", "1_234"],
            vec!["0.125", "1e200", "0x1p-20", "16777216"],
            vec!["true", "false"],
            vec!["''", "'x'", "'abcdefg'", "'thirteen bytes'", "'nineteen-byte-value!'", "'a string longer than four words and the fast reader maximum'"] ,
            vec!["9007199254740993", "0xffffffffffffffff"],
            vec!["7", "'key'", "false", "1e100"],
            vec![],
        ];
        for (case, pool) in pools.into_iter().enumerate() {
            let pool = pool.into_iter().map(str::to_owned).collect::<Vec<_>>();
            for seed in [40, 73] {
                let code = literal_runtime_for_pool("codec", "error", seed, &pool);
                let records = seal_constants(&pool, 17, 29);
                // Luau-only literal spellings are normalized to their source
                // values in the portable native comparison.
                let values = pool.iter().map(|value| match value.as_str() { "0b101" => "5", "1_234" => "1234", "0x1p-20" => "0.00000095367431640625", other => other }).collect::<Vec<_>>().join(",");
                let source = format!(r#"
{code}
local rows={{{records}}} local values={{{values}}}
local read=codec[2](rows,17,29,nil,true)
for sweep=1,40 do for slot=1,#rows do assert(read(slot)==values[slot], 'literal value/subtype') end end
assert(not pcall(read,0) and not pcall(read,#rows+1))
for slot=1,#rows do
 local row=rows[slot] local nonce,tag=row[2],row[4]
 row[4]=tag+1
 assert(not pcall(read,slot), 'first authentication limb') assert(row[2]==nonce)
 row[4]=tag assert(read(slot)==values[slot], 'failed read poisoned valid record')
 local limb=(row[3]==2 and 7) or ((row[3]==4 or row[3]==5) and 6) or 5
 local second=row[limb] local current=row[2]
 row[limb]=second+1
 assert(not pcall(read,slot), 'second authentication limb') assert(row[2]==current)
 row[limb]=second assert(read(slot)==values[slot], 'failed second limb poisoned valid record')
end
local unknown=codec[2]({{{{0,1,99,0,0}}}},17,29,nil,true)
assert(not pcall(unknown,1), 'unknown record kind accepted')
print('pool-ok')
"#);
                run_pool_fixture(&source, &format!("{case}-{seed}"));
            }
        }
    }

    #[test]
    fn compact_strings_relocate_without_retaining_plaintext_and_reject_old_records() {
        let values = [0_usize, 6, 12, 13, 17, 18, 25, 259, 1041].map(|length| {
            crate::string_encrypt::lua_bytes(&(0..length).map(|i| ((i * 37 + length) % 256) as u8).collect::<Vec<_>>())
        });
        let plain = values.join(",");
        let packed = seal_string_constants(&values, 711, 991);
        let decimal = seal_constants(&values, 711, 991);
        assert!(packed.len() * 3 < decimal.len() * 2, "packed={} decimal={}", packed.len(), decimal.len());
        println!("SEALED_STRING_POOL_BYTES decimal={} packed={}", decimal.len(), packed.len());
        let runtime = string_runtime("codec", "error", 73);
        let source = format!(r#"
{runtime}
local rows={{{packed}}} local values={{{plain}}}
local original={{}} for k,v in pairs(rows[4]) do original[k]=v end
local ciphertext=rows[4][1]
assert(type(ciphertext)=="string")
local function materializeFailure(r) assert(r=="LUARIS_VM_CONSTANT",tostring(r)) end
local changed=string.sub(ciphertext,1,1)=="A" and "B" or "A"
rows[4][1]=changed..string.sub(ciphertext,2)
local open=codec[2](rows,711,991,true,true)
local ok,why=pcall(open,4)
assert(not ok) materializeFailure(why)
assert(type(rows[4][1])=="string" and rows[4][2]==-1)
rows[4][1]=ciphertext assert(open(4)==values[4])
assert(type(rows[4][1])=="table" and rows[4][2]~=-1)
local last=rows[4] rows[4]=original
ok,why=pcall(open,4) assert(not ok) materializeFailure(why) rows[4]=last
local hot=rows[9]
for i=1,32 do assert(open(9)==values[9]) end
assert(rows[9]~=hot,'sealed records did not relocate')
for i=1,80 do for j=1,#values do assert(open(j)==values[j],j) end end
print('pool-ok')
"#);
        run_pool_fixture(&source, "packed-relocation");
    }

    #[test]
    fn partial_string_words_omit_only_padding_and_keep_legacy_tags_and_resealing() {
        let mut lengths=(0..=65).collect::<Vec<usize>>();lengths.extend([255,256,257,1023,1024,1030]);
        let values=lengths.iter().map(|&length|crate::string_encrypt::lua_bytes(&(0..length).map(|i|((i*37+length)%256)as u8).collect::<Vec<_>>())).collect::<Vec<_>>();
        let records=seal_constants(&values,711,991);
        for (label,runtime) in [("strings",string_runtime("codec","error",73)),("generic",literal_runtime("codec","error",73))] {
            let legacy_runtime=if label=="strings" {string_runtime("oldcodec","error",73)}else{literal_runtime("oldcodec","error",73)};
            let factory_arguments=if label=="strings" {"true"}else{"nil,true"};
            let source=format!(r#"local originalTostring=tostring tostring=function()return 'CONTROLLED_TABLE_IDENTITY' end
{runtime} {legacy_runtime} tostring=originalTostring
local key,seed=711,991 local stride=(991%8388606)*2+1
while true do local a,b=stride,16777212 while b~=0 do a,b=b,a%b end if a==1 then break end stride=(stride+2)%16777212 end
local base=((991%16777212)*173)%16777212 local short={{{records}}} local expected={{{}}} local legacy={{}}
for slot,record in ipairs(short) do
 local text=expected[slot] local length=#text local nonce=(base+slot*stride)%16777212+1 local encoded={{}} assert(record[2]==-1)
 assert(record[5]==(length%6==0 and length or -length),'unused cipher padding was retained')
 local tag=(nonce+seed+slot+length*31)%16777213 local tag2=(nonce+seed%15485863+slot+length*37)%15485863
 for offset=1,length,6 do
  local p=math.floor((offset-1)/6)+1 local word=0 local size=math.min(6,length-offset+1)
  for i=0,size-1 do word=word+string.byte(text,offset+i)*256^i end
  encoded[p]=(word+nonce*((key+p*157)%16777213+1)+seed*p)%281474976710656
  assert(record[1][p]==encoded[p]%256^size)
  tag=(tag*257+word+p)%16777213 tag2=(tag2*263+word+p)%15485863
 end
 assert(tag==record[4] and tag2==record[6]) legacy[slot]={{encoded,nonce,4,tag,length,tag2}}
end
local read=codec[2](short,key,seed,{factory_arguments}) local old=oldcodec[2](legacy,key,seed,{factory_arguments})
for round=1,20 do for slot,text in ipairs(expected) do
 assert(read(slot)==text and old(slot)==text)
 local a,b=short[slot],legacy[slot] assert(a[2]==b[2] and a[4]==b[4] and a[6]==b[6],'resealing mismatch '..slot)
 for p=1,#a[1] do local size=math.min(6,#text-(p-1)*6) assert(a[1][p]==b[1][p]%256^size) end
end end
local row=short[2] local cipher,nonce,tag,tag2=row[1][1],row[2],row[4],row[6]
row[2]=-1 local replayOk=pcall(read,2) assert(not replayOk,'initial nonce replay accepted') row[2]=nonce
row[1][1]=cipher+256 local ok,reason=pcall(read,2) assert(not ok and reason=='LUARIS_VM_CONSTANT')
assert(row[1][1]==cipher+256 and row[2]==nonce and row[4]==tag and row[6]==tag2)
row[1][1]=cipher row[5]=-6 ok,reason=pcall(read,2) assert(not ok and reason=='LUARIS_VM_CONSTANT')
row[5]=-1 assert(read(2)==expected[2]) return true"#,values.join(","));
            run_pool_fixture(&source,label);
        }
    }

    #[test]
    fn derived_initial_nonces_are_nonzero_unique_and_do_not_reuse_the_old_random_collision_pattern() {
        use std::collections::HashSet;
        for seed in [0,1,40,73,991,u64::MAX] {
            let stride=initial_nonce_stride(seed);let modulus=MOD-1;
            assert!(stride>0 && stride<modulus);
            let (mut a,mut b)=(stride,modulus);while b!=0 {let next=a%b;a=b;b=next;}assert_eq!(a,1);
            let base=((seed%modulus)*173)%modulus;
            let mut seen=HashSet::new();
            for slot in 1..=65536 {
                let nonce=1+(base+slot*stride)%modulus;
                assert!((1..=modulus).contains(&nonce) && seen.insert(nonce));
            }
        }
        let mut old=Rng::new(73^0xC057_A175);let mut seen=HashSet::new();let mut repeated=0;
        for _ in 0..65536 {if !seen.insert(1+old.next()%(MOD-1)) {repeated+=1;}}
        assert!(repeated>0,"fixed comparison must exercise the old nonce collisions");
    }

    #[test]
    fn small_pool_removes_unreachable_materializers_without_changing_reseal_authentication() {
        let pool = vec!["7".to_owned(), "'key'".to_owned()];
        let small = literal_runtime_for_pool("codec", "error", 73, &pool);
        let generic = literal_runtime("codec", "error", 73);
        assert!(small.len()*2 < generic.len(), "small={} generic={}", small.len(), generic.len());
        println!("ONYX_LITERAL_CODEC_BYTES generic={} pool={}",generic.len(),small.len());
        assert!(!small.contains("alphabet") && !small.contains("function numeric"));
        let records = seal_constants(&pool, 17, 29);
        let long = seal_constants(&["'this valid record requires more string words'".to_owned()],17,29);
        let boolean = seal_constants(&["true".to_owned()],17,29);
        run_pool_fixture(&format!(r#"
{small}
local rows={{{records}}} local read=codec[2](rows,17,29,nil,true)
local before={{}} for i,v in ipairs(rows[1]) do before[i]=v end
assert(read(1)==7 and read(2)=='key')
assert(rows[1][2]~=before[2], 'reseal nonce did not advance')
for i,v in ipairs(before) do rows[1][i]=v end
assert(not pcall(read,1), 'stale authenticated generation accepted')
local wrong_kind=codec[2]({{{boolean}}},17,29,nil,true)
assert(not pcall(wrong_kind,1), 'correctly authenticated absent kind accepted')
local wrong_width=codec[2]({{{long}}},17,29,nil,true)
assert(not pcall(wrong_width,1), 'correctly authenticated absent string width accepted')
print('small-pool-ok')
"#), "small");
    }

    #[test]
    fn instruction_transport_layout_roundtrips_and_rejects_invalid_words() {
        let rows = [[0, 1, 63, 64, 65_521, 16_777_212, 91, 17], [17, 91, 16_777_212, 65_521, 64, 63, 1, 0]];
        let mut layouts = std::collections::HashSet::new();
        for seed in 0..16 {
            layouts.insert(instruction_field_order(seed));
            let packed = pack_instruction_words(&rows, seed);
            let runtime = runtime("codec", "error", seed);
            let checks = rows.iter().enumerate().flat_map(|(slot, row)| row.iter().enumerate().map(move |(field, value)| format!("assert(columns[{}][{}]=={value})", field + 1, slot + 1))).collect::<Vec<_>>().join("\n");
            let source = format!("{runtime}\nlocal columns=codec[8]('{packed}')\n{checks}\nassert(not pcall(codec[8],'bad'))\nassert(not pcall(codec[8],string.rep('!',32)))\n");
            let path = std::env::temp_dir().join(format!("luaris-codec-layout-{}-{seed}.luau", std::process::id()));
            std::fs::write(&path, source).unwrap();
            let output = std::process::Command::new("luau.exe").arg(&path).output().expect("Luau required");
            let _ = std::fs::remove_file(path);
            assert!(output.status.success(), "seed={seed}: {}", String::from_utf8_lossy(&output.stderr));
        }
        assert!(layouts.len() >= 12, "instruction fields must change across builds");
    }

    #[test]
    fn intense_structure_rejects_a_record_with_a_recomputed_primary_tag() {
        let key = 919;
        let seed = 73;
        let rows = [[42, 2, 3, 4, 5, 0]];
        let encoded = seal_instruction_rows(&rows, key, seed)[0];
        let tag = 17 + 42 + rows[0].iter().zip([2,3,5,7,11,13]).map(|(value, weight)| value * weight).sum::<i64>();
        let fields = encoded.map(|word| word.to_string()).join(",");
        let nonce = instruction_nonce(seed, 1);
        for intense in [false, true] {
            let runtime = runtime("codec", "error", seed);
            let source = format!(r#"
{runtime}
local row={{{fields},{tag},{nonce}}} local records={{}}
for field=1,8 do records[field]={{row[field]}} end
local fetch=codec[7](records,{key},{seed},1,nil,true,{{1,2,3,4,5,6}},{{[42]=177}},{{2,3,5,7,11,13}},{{1,false,0,0,17,19,23,false,0,0,0,0,0,0,0,false,1,{intense}}})
records[2][1]+=1 records[7][1]=(records[7][1]+3)%16777213
local ok,op,value=pcall(fetch,1,0)
assert(ok=={allowed})
if ok then assert(op==177 and value==3) else assert(op=='LUARIS_VM_STRUCTURE') end
"#, allowed = !intense);
            let path = std::env::temp_dir().join(format!("luaris-codec-witness-{}-{intense}.luau", std::process::id()));
            std::fs::write(&path, source).unwrap();
            let output = std::process::Command::new("luau.exe").arg(&path).output().expect("Luau required");
            let _ = std::fs::remove_file(path);
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        }
    }

    #[test]
    fn path_context_rejects_a_commutative_join_record_transplant() {
        let rows = [[42, 1, 2, 3, 4, 2], [91, 5, 6, 7, 8, 3], [42, 9, 10, 11, 12, 0]];
        for seed in [1, 73, 334462] {
            let key = 919;
            let wire = seal_instruction_rows(&rows, key, seed);
            let records = wire.iter().enumerate().map(|(index, row)| {
                let tag = (index as i64 + 1) * 17 + 42 + rows[index].iter().zip([2,3,5,7,11,13]).map(|(value, weight)| value * weight).sum::<i64>();
                format!("{{{},{tag},{}}}", row.iter().map(ToString::to_string).collect::<Vec<_>>().join(","), instruction_nonce(seed,index+1))
            }).collect::<Vec<_>>().join(",");
            for baseline in [true, false] {
                let source = codec_source("codec", "error", seed, true);
                assert_eq!(source.matches("+(context or 0)").count(), 1);
                // A causal control: remove only the new context term, retaining
                // the previous reader's envelope, generations and resealing.
                let source = if baseline { source.replace("+(context or 0)", "") } else { source };
                let runtime = finish_runtime(source, seed);
                let probe = format!(r#"
{runtime}
local function make()
 local rows={{{records}}} local columns={{{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}}}}
 for slot,row in ipairs(rows) do for field=1,8 do columns[field][slot]=row[field] end end
 return codec[7](columns,{key},{seed},1,nil,true,{{1,2,3,4,5,6}},{{[42]=177,[91]=201}},{{2,3,5,7,11,13}},{{1,false,0,0,17,19,23}}),columns
end
local function walk(fetch,sequence)
 local context=71
 for _,pc in ipairs(sequence) do
  local op=fetch(pc,context)
  assert(op==(pc==2 and 201 or 177))
  context=(context*157+pc*17+op)%16777213
 end
 return context
end
local a,ar=make() local b,br=make()
local ca=walk(a,{{1,2,3}}) local cb=walk(b,{{2,1,3}})
assert(ca~=cb)
local current={{}} local identical=true
for field=1,7 do current[field]=br[field][3] if ar[field][3]~=br[field][3] then identical=false end br[field][3]=ar[field][3] end
assert(identical=={baseline},'path join did not change as expected')
local writes=0
local ok,reason=pcall(function() assert(b(3,cb)==177) writes+=1 end)
assert(ok=={baseline} and writes==({baseline} and 1 or 0),'join transplant result')
if not ok then
 assert(string.find(tostring(reason),'LUARIS_VM_INSTRUCTION',1,true))
 for field=1,7 do br[field][3]=current[field] end
 assert(b(3,cb)==177,'failed authentication changed the valid generation')
end
local fresh=make() assert(fresh(1,71)==177)
print('PATH_JOIN_TRANSFER='..tostring(ok)..',WRITES='..writes..',CLEAN=true')
"#);
                if let Ok(directory) = std::env::var("LUARIS_ATTACK_OUT") {
                    std::fs::create_dir_all(&directory).unwrap();
                    std::fs::write(std::path::Path::new(&directory).join(format!("opal-path-{seed}-{}.luau", if baseline { "baseline-control" } else { "candidate" })), &probe).unwrap();
                }
                let path = std::env::temp_dir().join(format!("luaris-path-{}-{seed}-{baseline}.luau",std::process::id()));
                std::fs::write(&path, probe).unwrap();
                let output=std::process::Command::new("luau.exe").arg(&path).output().expect("Luau required");
                let _=std::fs::remove_file(path);
                assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
            }
        }
    }

    #[test]
    fn failed_long_string_decode_does_not_poison_record_or_sibling_reader() {
        // More than four words selects the general decoder, not its fast paths.
        let value="a long literal that exercises more than four encrypted words";
        let records=seal_constants(&[format!("\"{value}\"")],17,29);
        for specialized in [false,true] {
            let runtime=if specialized {string_runtime("codec","error",41)} else {runtime("codec","error",41)};
            let source=format!(r#"
{runtime}
local records={{{records}}}
local other={{{records}}}
local read=codec[2](records,17,29,{args})
local sibling=codec[2](other,17,29,{args})
local r=records[1]
local original=table.clone(r[1])
local tag,nonce=r[4],r[2]
r[4]=tag+1
local ok,err=pcall(read,1)
assert(not ok and err=='LUARIS_VM_CONSTANT')
assert(r[2]==nonce)
for i,v in ipairs(original) do assert(r[1][i]==v,'failed decode mutated ciphertext') end
assert(sibling(1)=='{value}')
r[4]=tag
for i=1,40 do assert(read(1)=='{value}' and sibling(1)=='{value}') end
assert(not pcall(read,2),'missing record cannot become nil success')
print('decoder-ok')
"#,args=if specialized {"true"} else {"nil,true"});
            let path=std::env::temp_dir().join(format!("luaris-codec-research-{}-{specialized}.luau",std::process::id()));
            std::fs::write(&path,source).unwrap();
            let output=std::process::Command::new("luau.exe").arg(&path).output().expect("Luau required");
            let _=std::fs::remove_file(path);
            assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
        }
    }
}
