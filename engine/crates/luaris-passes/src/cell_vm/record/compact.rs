use crate::payload_pack::{huffman_codes as codes, huffman_lengths};
use std::cmp::Reverse;
use std::collections::HashMap;

pub(super) const PAGE: usize = 64;
pub(super) const PAGE_WORDS: usize = 65536;
pub(super) const WIDE_WORDS: usize = 1_048_576;
const SHORT_DICTIONARY: usize = 125;

pub(super) fn hash_factory() -> String {
    // Share the already-tested SHA implementation without changing its decoder API.
    let hash = include_str!("../../macros/keyed_crypto.lua").split("    local function keybytes").next().unwrap()
        .replace("return (function()", "(function(ctx)")
        .replace("local type_, error_, rawget_, next_ = type, error, rawget, next", r#"local error_,rawget_,next_=error,rawget,next
        local function type_(value)
            local kind=ctx.type(value)
            if not ctx.check() then return nil end
            return kind
        end"#)
        .replace("local function sha256(message)", r#"local function sha256(message,ctx,wordInput)
        local nativeBuffer,nativeRead,totalLength
        local inputBytes=wordInput
        local function bufferWords(text)
            local B=buffer local kind=ctx.type(B)
            if not ctx.check() then return nil end
            if kind~='table' then return nil end
            local from=B.fromstring if not ctx.check() then return nil end
            local read=B.readu32 if not ctx.check() then return nil end
            kind=ctx.type(from) if not ctx.check() then return nil end
            if kind~='function' then return nil end
            kind=ctx.type(read) if not ctx.check() then return nil end
            if kind~='function' then return nil end
            local value=from(text) if not ctx.check() then return nil end
            return value,read
        end
        local function checked(value)
            local kind=ctx.type(value)
            if not ctx.check() then return nil end
            if kind~='number' or value%1~=0 or value<0 or value>255 then ctx.fail('LUARIS_VM_RECORD',0) end
            return value
        end
        local function byte(text,index)
            local value=ctx.byte(text,index)
            if not ctx.check() then return nil end
            return checked(value)
        end
        local function word(text,index)
            if inputBytes then
                local at=(index-1)/4+1
                local full=floor(inputBytes/4)
                if at<=full+1 then
                    local value=text[at] or 0
                    if at==full+1 then value=value+128*256^(inputBytes%4) end
                    local a=value%256 value=(value-a)/256
                    local b=value%256 value=(value-b)/256
                    local c=value%256
                    return a*16777216+b*65536+c*256+(value-c)/256
                end
                if at==totalLength/4 then return (inputBytes*8)%4294967296 end
                if at==totalLength/4-1 then return floor(inputBytes/536870912) end
                return 0
            end
            if nativeRead then
                local value=nativeRead(nativeBuffer,index-1)
                if not ctx.check() then return nil end
                local kind=ctx.type(value) if not ctx.check() then return nil end
                if kind~='number' or value%1~=0 or value<0 or value>4294967295 then ctx.fail('LUARIS_VM_RECORD',0) end
                return (value%256)*16777216+(floor(value/256)%256)*65536+(floor(value/65536)%256)*256+floor(value/16777216)
            end
            local a,b,c,d=ctx.byte(text,index,index+3)
            if not ctx.check() then return nil end
            a=checked(a) if a==nil then return nil end
            if b==nil or c==nil or d==nil then
                b=byte(text,index+1) if b==nil then return nil end
                c=byte(text,index+2) if c==nil then return nil end
                d=byte(text,index+3) if d==nil then return nil end
            else
                b=checked(b) if b==nil then return nil end
                c=checked(c) if c==nil then return nil end
                d=checked(d) if d==nil then return nil end
            end
            return a*16777216+b*65536+c*256+d
        end"#)
        // Canonical page words are already validated private numbers. Hash the
        // identical little-endian bytes without strings or observable byte reads.
        .replace("local length=#message", "local length=#message\n        if inputBytes then totalLength=(floor((inputBytes+8)/64)+1)*64 else")
        .replace("message=concat(pad)", "message=concat(pad)\n        if not ctx.check() then return nil end\n        nativeBuffer,nativeRead=bufferWords(message)\n        if not ctx.check() then return nil end\n        totalLength=#message end")
        .replace("for start=1,#message,64 do", "for start=1,totalLength,64 do")
        // Arithmetic stops a denied word read before the next byte callback.
        .replace("byte(message,p)*16777216+byte(message,p+1)*65536+byte(message,p+2)*256+byte(message,p+3)", "word(message,p)+0");
    // Identical digest with fewer calls: exact arithmetic rotations of 32-bit
    // words feed one xor3 call, and a^b=a+b-2(a&b) reuses the majority's a&b.
    // Powers stay folded 2^n constants so hosts never bind new scalar upvalues.
    let mut hash = hash;
    for (from, to) in [
        ("local a=xor3(rotate(x,7),rotate(x,18),floor(x/8))",
            "local x7,x18=x%2^7,x%2^18 local a=xor3((x-x7)/2^7+x7*2^25,(x-x18)/2^18+x18*2^14,(x-x%2^3)/2^3)"),
        ("local b=xor3(rotate(y,17),rotate(y,19),floor(y/1024))",
            "local y17,y19=y%2^17,y%2^19 local b=xor3((y-y17)/2^17+y17*2^15,(y-y19)/2^19+y19*2^13,(y-y%2^10)/2^10)"),
        ("local s1=xor3(rotate(e,6),rotate(e,11),rotate(e,25))",
            "local e6,e11,e25=e%2^6,e%2^11,e%2^25 local s1=xor3((e-e6)/2^6+e6*2^26,(e-e11)/2^11+e11*2^21,(e-e25)/2^25+e25*2^7)"),
        ("local s0=xor3(rotate(a,2),rotate(a,13),rotate(a,22))",
            "local a2,a13,a22=a%2^2,a%2^13,a%2^22 local s0=xor3((a-a2)/2^2+a2*2^30,(a-a13)/2^13+a13*2^19,(a-a22)/2^22+a22*2^10)"),
        ("local majority=band(a,b)+band(xor(a,b),c)", "local ab=band(a,b) local majority=ab+band(a+b-ab-ab,c)"),
    ] {
        assert_eq!(hash.matches(from).count(), 1, "SHA-256 round template changed");
        hash = hash.replace(from, to);
    }
    // Initialization's observer closure must not keep its activation alive;
    // the returned hash uses its own explicit per-call context parameter.
    format!("{hash} ctx=nil return sha256 end)")
}

pub(super) fn bytes85(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoded = Vec::with_capacity(bytes.len().div_ceil(4) * 5);
    for chunk in bytes.chunks(4) {
        let mut value = 0;
        for (i, &byte) in chunk.iter().enumerate() {
            value += u64::from(byte) << (i * 8);
        }
        super::append_radix85(value, 5, &mut encoded)?;
    }
    Ok(encoded)
}

pub(super) fn lua_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for byte in bytes {
        out.push_str(&format!("\\{byte:03}"));
    }
    out.push('"');
    out
}

pub(super) struct Plan {
    pub order:Option<super::order::Order>,
    pub starts: Vec<usize>,
    pub dictionary: Vec<u32>,
    pub bytes: Vec<u8>,
    pub offsets: Vec<usize>,
    pub lengths: Option<[u8; 256]>,
    pub integers: Option<[u8; 32]>,
    pub lz: Vec<bool>,
    pub lzma: Vec<bool>,
    pub grouped:bool,
    pub decoded_lengths: Vec<usize>,
}

pub(super) fn cost(plan:&Plan)->usize {
    plan.offsets.windows(2).map(|range|(range[1]-range[0]).div_ceil(4)*5+11).sum::<usize>()+plan.dictionary.len()*5
        +usize::from(plan.lengths.is_some())*320+usize::from(plan.integers.is_some())*40
        +plan.order.as_ref().map_or(0,|order|order.bytes.len().div_ceil(4)*5+5)
}

fn unsigned(word: i64) -> Result<u32, String> {
    let value = (i128::from(word) << 1) ^ (i128::from(word) >> 63);
    if !(0..i128::from(super::MOD)).contains(&value) {
        return Err("instruction word exceeds sealed range".into());
    }
    Ok(value as u32)
}

pub(super) fn varint(mut word: u32, bytes: &mut Vec<u8>) {
    while word >= 128 {
        bytes.push((word as u8 & 127) | 128);
        word >>= 7;
    }
    bytes.push(word as u8);
}

#[cfg(test)]
fn plan(records: &[Vec<i64>], seed: u64) -> Result<Plan, String> {
    plan_group(records, seed, (0..records.len()).collect(), false, false, true)
}

pub(super) fn page_plan(records: &[Vec<i64>], seed: u64) -> Result<Plan, String> {
    let mut best=ordered_plan(records,seed)?;
    if records.len()<128 {return Ok(best);}
    // Only the transport order changes; all machine addresses stay physical.
    // Instruction-value classes would expose cross-page semantic equality.
    let (mut labels,count)=labels_for_width(records);
    if count<2 || count>256 {return Ok(best);}
    let mut codes=(0..count as u32).collect::<Vec<_>>();
    crate::rng::Rng::new(seed^0x5741_5645_4f52_4445).shuffle(&mut codes);
    for label in &mut labels {*label=codes[*label as usize];}
    let order=super::order::build(&labels)?;
    if order.rows.iter().enumerate().all(|(index,&row)|index==row) {return Ok(best);}
    let sorted=order.rows.iter().map(|&row|records[row].clone()).collect::<Vec<_>>();
    let mut candidate=ordered_plan(&sorted,seed)?;candidate.order=Some(order);
    if cost(&candidate)+256<cost(&best) {best=candidate;}
    Ok(best)
}

fn labels_for_width(records:&[Vec<i64>])->(Vec<u32>,usize) {
    let mut groups=HashMap::new();
    let labels=records.iter().map(|row| {
        let next=groups.len()as u32;*groups.entry(row.len()).or_insert(next)
    }).collect();
    (labels,groups.len())
}

pub(super) fn page_starts(records:&[Vec<i64>])->Vec<usize> {
    let mut starts = Vec::new();
    let mut words = 0;
    for (index, row) in records.iter().enumerate() {
        if starts.last().is_none_or(|&start| index - start >= PAGE)
            || words + row.len() > PAGE_WORDS
        {
            starts.push(index);
            words = 0;
        }
        words += row.len();
    }
    starts
}

fn ordered_plan(records:&[Vec<i64>],seed:u64)->Result<Plan,String> {
    let starts=page_starts(records);
    let mut best=plan_group(records,seed,starts.clone(),true,true,true)?;
    // Shorter individual tokens can destroy longer LZ matches. Compare complete
    // lossless streams before sealing, rather than choosing local byte savings.
    for dictionary in [true,false] {
        let candidate=plan_group(records,seed,starts.clone(),true,false,dictionary)?;
        if cost(&candidate)<cost(&best) {best=candidate;}
    }
    let columns=super::grouped::plan(records,starts.clone())?;
    if cost(&columns)<cost(&best) {best=columns;}
    let mut dictionaries=vec![Vec::new()];dictionaries.extend(super::grouped::dictionaries(records,seed)?);
    for dictionary in dictionaries {
        if !dictionary.is_empty() {
            let candidate=super::grouped::plan_with_dictionary(records,starts.clone(),dictionary.clone())?;
            if cost(&candidate)<cost(&best) {best=candidate;}
        }
        for candidate in super::grouped::bit_plans(records,starts.clone(),dictionary)? {
            if cost(&candidate)<cost(&best) {best=candidate;}
        }
    }
    Ok(best)
}

pub(super) fn plan_group(
    records: &[Vec<i64>],
    seed: u64,
    starts: Vec<usize>,
    compress: bool,
    predict: bool,
    use_dictionary: bool,
) -> Result<Plan, String> {
    let mut frequencies = HashMap::<u32, usize>::new();
    for row in records {
        if row.is_empty() {
            return Err("empty machine record".into());
        }
        for &word in row {
            let word = unsigned(word)?;
            if word >= 128 {
                *frequencies.entry(word).or_default() += 1;
            }
        }
    }
    let mut values = frequencies
        .into_iter()
        .filter(|&(value, count)| {
            let width = (32 - value.leading_zeros()).div_ceil(7) as usize;
            count * width > 5
        })
        .collect::<Vec<_>>();
    values.sort_unstable_by_key(|&(value, count)| {
        (
            Reverse(count * (32 - value.leading_zeros()).div_ceil(7) as usize),
            value,
        )
    });
    values = values
        .into_iter()
        .enumerate()
        .filter(|&(index, (value, count))| {
            index < SHORT_DICTIONARY
                || count * (32 - value.leading_zeros()).div_ceil(7) as usize > 5 + count * 2
        })
        .map(|(_, item)| item)
        .collect();
    values.truncate(4096);
    if !use_dictionary {values.clear();}
    let mut dictionary = values.into_iter().map(|(word, _)| word).collect::<Vec<_>>();
    let mut rng = crate::rng::Rng::new(seed ^ 0x434f_4445_424f_4f4b);
    // Preserve the one-byte hot bucket while changing its labels per build.
    for chunk in dictionary.chunks_mut(SHORT_DICTIONARY) {
        for i in (1..chunk.len()).rev() {
            let j = (rng.next() as usize) % (i + 1);
            chunk.swap(i, j);
        }
    }
    let lookup = dictionary
        .iter()
        .enumerate()
        .map(|(i, &word)| (word, i))
        .collect::<HashMap<_, _>>();
    let mut bytes = Vec::new();
    let mut offsets = Vec::with_capacity(records.len() + 1);
    let mut page = 0;
    let mut recent=HashMap::<u32,usize>::new();
    let mut ring=[None;128];
    let mut word_position=0usize;
    for (row_index, row) in records.iter().enumerate() {
        if page + 1 < starts.len() && row_index == starts[page + 1] {
            page += 1;
            recent.clear();ring.fill(None);word_position=0;
        }
        offsets.push(bytes.len());
        varint(
            u32::try_from(row.len()).map_err(|_| "machine record too wide")?,
            &mut bytes,
        );
        for (column, &word) in row.iter().enumerate() {
            let word = unsigned(word)?;
            let index = lookup.get(&word).copied();
            let varint_width =
                |value: u32| ((32 - value.leading_zeros()).max(1)).div_ceil(7) as usize;
            let mut cost = if word < 128 {
                1
            } else if let Some(index) = index {
                if index < SHORT_DICTIONARY {
                    1
                } else {
                    1 + varint_width((index - SHORT_DICTIONARY) as u32)
                }
            } else {
                1 + varint_width(word)
            };
            let reference=if predict {
                recent.get(&word).map(|&position|word_position-position-1)
                    .filter(|&distance|distance<128 && 1+varint_width(distance as u32)<cost)
            } else {None};
            if let Some(distance)=reference {cost=1+varint_width(distance as u32);}
            if predict {
                if let Some((old,position))=ring[word_position%128] {
                    if recent.get(&old)==Some(&position) {recent.remove(&old);}
                }
                recent.insert(word,word_position);
                ring[word_position%128]=Some((word,word_position));word_position+=1;
            }
            if predict && row_index != starts[page] {
                let previous = records[row_index - 1]
                    .get(column)
                    .copied()
                    .map(unsigned)
                    .transpose()?
                    .unwrap_or(0);
                let delta = i64::from(word) - i64::from(previous);
                let encoded = ((delta << 1) ^ (delta >> 63)) as u64;
                if encoded < super::MOD && 1 + varint_width(encoded as u32) < cost {
                    bytes.push(253);
                    varint(encoded as u32, &mut bytes);
                    continue;
                }
            }
            if let Some(distance)=reference {
                bytes.push(255);varint(distance as u32,&mut bytes);
            } else if word < 128 {
                bytes.push(word as u8);
            } else if let Some(index) = index {
                if index < SHORT_DICTIONARY {
                    bytes.push(128 + index as u8);
                } else {
                    bytes.push(254);
                    varint((index - SHORT_DICTIONARY) as u32, &mut bytes);
                }
            } else {
                bytes.push(255);
                varint(word, &mut bytes);
            }
        }
    }
    offsets.push(bytes.len());
    offsets = starts
        .iter()
        .map(|&index| offsets[index])
        .chain(std::iter::once(bytes.len()))
        .collect();
    let decoded_lengths = offsets
        .windows(2)
        .map(|range| range[1] - range[0])
        .collect::<Vec<_>>();
    let mut lz = Vec::with_capacity(decoded_lengths.len());
    let mut lzma=Vec::with_capacity(decoded_lengths.len());
    let bitpacked=compress.then(||super::bitpack::plan(&bytes,&offsets)).flatten();
    if compress {
        let mut packed = Vec::new();
        let mut packed_offsets = Vec::with_capacity(offsets.len());
        for range in offsets.windows(2) {
            packed_offsets.push(packed.len());
            let raw=&bytes[range[0]..range[1]];
            let compressed=crate::payload_pack::compress_record_bytes_lz(raw);
            let best_length=compressed.as_ref().map_or(raw.len(),Vec::len);
            let strong=(raw.len()>=2048).then(||crate::lzma::compress_record(raw)).flatten()
                .filter(|encoded|encoded.len()+4+32<best_length-best_length/16);
            if let Some(encoded)=strong {
                packed.extend_from_slice(&(encoded.len()as u32).to_le_bytes());packed.extend(encoded);
                lz.push(false);lzma.push(true);
            } else if let Some(compressed)=compressed {
                packed.extend(compressed);
                lz.push(true);lzma.push(false);
            } else {
                packed.extend_from_slice(&bytes[range[0]..range[1]]);
                lz.push(false);lzma.push(false);
            }
        }
        packed_offsets.push(packed.len());
        bytes = packed;
        offsets = packed_offsets;
    } else {
        lz.resize(decoded_lengths.len(), false);
        lzma.resize(decoded_lengths.len(),false);
    }
    let mut frequency = [0u64; 256];
    for &byte in &bytes {
        frequency[byte as usize] += 1;
    }
    let mut selected_lengths=None;
    if let Some(lengths) = huffman_lengths(&frequency) {
        let codes = codes(&lengths);
        let mut encoded = Vec::new();
        let mut encoded_offsets = Vec::with_capacity(offsets.len());
        for range in offsets.windows(2) {
            encoded_offsets.push(encoded.len());
            let (mut accumulator, mut bits) = (0u64, 0u32);
            for &byte in &bytes[range[0]..range[1]] {
                let width = lengths[byte as usize] as u32;
                accumulator = (accumulator << width) | codes[byte as usize] as u64;
                bits += width;
                while bits >= 8 {
                    bits -= 8;
                    encoded.push((accumulator >> bits) as u8);
                }
                accumulator &= (1u64 << bits) - 1;
            }
            if bits != 0 {
                encoded.push((accumulator << (8 - bits)) as u8);
            }
        }
        encoded_offsets.push(encoded.len());
        if encoded.len() + 256 < bytes.len() {
            bytes=encoded;
            offsets=encoded_offsets;
            selected_lengths=Some(lengths);
        }
    }
    if let Some(packed)=bitpacked.filter(|plan| plan.bytes.len()+360 < bytes.len().saturating_sub(bytes.len()/50)) {
        return Ok(Plan {order:None,starts,dictionary,bytes:packed.bytes,offsets:packed.offsets,
            lengths:Some(packed.tokens),integers:Some(packed.integers),
            lz:vec![false;decoded_lengths.len()],lzma:vec![false;decoded_lengths.len()],grouped:false,decoded_lengths:packed.bits});
    }
    Ok(Plan {
        order:None,
        starts,
        dictionary,
        bytes,
        offsets,
        lengths: selected_lengths,
        integers: None,
        lz,
        lzma,
        grouped:false,
        decoded_lengths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn decode(plan: &Plan, record: usize) -> Vec<i64> {
        let bytes = &plan.bytes[plan.offsets[record]..plan.offsets[record + 1]];
        let mut position = 0;
        let codes = plan.lengths.as_ref().map(codes);
        let mut bit = 0;
        let mut next = || -> u8 {
            if let Some(lengths) = &plan.lengths {
                let mut value = 0;
                for width in 1..=24 {
                    value = value * 2 + ((bytes[bit / 8] >> (7 - bit % 8)) & 1) as u32;
                    bit += 1;
                    for symbol in 0..256 {
                        if lengths[symbol] == width && codes.as_ref().unwrap()[symbol] == value {
                            return symbol as u8;
                        }
                    }
                }
                panic!("invalid prefix");
            }
            let value = bytes[position];
            position += 1;
            value
        };
        fn read(next: &mut impl FnMut() -> u8) -> u32 {
            let (mut value, mut shift) = (0, 0);
            loop {
                let byte = next();
                value |= ((byte & 127) as u32) << shift;
                if byte < 128 {
                    return value;
                }
                shift += 7;
                assert!(shift < 35);
            }
        }
        let count = read(&mut next);
        (0..count)
            .map(|_| {
                let code = next();
                let value = match code {
                    0..=127 => code as u32,
                    128..=252 => plan.dictionary[code as usize - 128],
                    254 => plan.dictionary[SHORT_DICTIONARY + read(&mut next) as usize],
                    _ => read(&mut next),
                };
                if value % 2 == 0 {
                    (value / 2) as i64
                } else {
                    -((value + 1) as i64 / 2)
                }
            })
            .collect()
    }
    #[test]
    fn compact_records_roundtrip_edges_and_seeded_codebooks() {
        let mut rng = crate::rng::Rng::new(991);
        for count in [1, 2, 255, 257, 1024] {
            let rows = (0..count)
                .map(|i| {
                    (0..i % 17 + 1)
                        .map(|j| match j % 5 {
                            0 => (rng.next() % 2_147_483_647) as i64 / 2,
                            1 => -1_000_000_000,
                            2 => 12345,
                            3 => -17,
                            _ => 0,
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            for seed in [73, 991] {
                let plan = plan(&rows, seed).unwrap();
                assert_eq!(plan.offsets.len(), rows.len() + 1);
                for (i, row) in rows.iter().enumerate() {
                    assert_eq!(&decode(&plan, i), row);
                }
            }
        }
        for bad in [i64::MIN, i64::MAX, 1_073_741_824] {
            assert!(plan(&[vec![bad]], 73).is_err());
        }
        assert!(plan(&[vec![]], 73).is_err());
    }
}
