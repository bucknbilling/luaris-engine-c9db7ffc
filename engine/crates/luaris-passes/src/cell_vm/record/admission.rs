use super::{compact, MOD};
use sha2::{Digest, Sha256};

pub(super) fn packet(
    records: &[Vec<i64>],
    seed: u64,
    intense: bool,
) -> Result<Option<String>, String> {
    packet_with_key_offset(records, seed, intense, None, "")
}

pub(super) fn packet_with_key_offset(
    records: &[Vec<i64>],
    seed: u64,
    intense: bool,
    key_offset: Option<u64>,
    binding: &str,
) -> Result<Option<String>, String> {
    let old_size: usize = records.iter().map(|row| row.len() * 5 + 33).sum();
    if old_size < 1024 || records.iter().any(|row| row.len() > compact::WIDE_WORDS) {
        return Ok(None);
    }
    let plan = compact::page_plan(records, seed)?;
    if compact::cost(&plan) + records.len() + 1024
        >= old_size * 4 / 5
    {
        return Ok(None);
    }
    Ok(Some(packet_from_plan(records,seed,intense,key_offset,binding,&plan)?))
}

pub(super) fn packet_from_plan(records:&[Vec<i64>],seed:u64,intense:bool,key_offset:Option<u64>,binding:&str,plan:&compact::Plan)->Result<String,String> {
    let mut rng = crate::rng::Rng::new(seed ^ 0x574f_5244_5345_414c);
    let salt1 = 1 + rng.next() % (super::HASH1 - 1);
    let salt2 = 1 + rng.next() % (super::HASH2 - 1);
    let coeff = 17 + rng.next() % 223;
    let key = 1 + rng.next() % (MOD - 1);
    let mut dictionary = Vec::new();
    for (i, &word) in plan.dictionary.iter().enumerate() {
        let mask = (key * 48271 + (i as u64 + 1) * 263 + salt1) % MOD;
        super::append_radix85((u64::from(word) + mask) % MOD, 5, &mut dictionary)?;
    }
    let lengths = plan
        .lengths
        .as_ref()
        .map_or(Ok(Vec::new()), |lengths| compact::bytes85(lengths))?;
    let integers=plan.integers.as_ref().map_or(Ok(Vec::new()),|lengths|compact::bytes85(lengths))?;
    let mut order_index=Vec::new();
    if let Some(order)=&plan.order {
        super::append_radix85(order.bytes.len()as u64,5,&mut order_index)?;
        for (group,chunk) in order.bytes.chunks(4).enumerate() {
            let word=chunk.iter().enumerate().map(|(i,&value)|u64::from(value)<<(i*8)).sum::<u64>();
            let mask=(key*271+(group as u64+1)*263+salt1*277+salt2*281)%MOD;
            super::append_radix85((word+mask)%4_294_967_296,5,&mut order_index)?;
        }
    }
    let (mut pages, mut digests) = (Vec::new(), Vec::new());
    let mut digest_bytes = Vec::new();
    let mut directory = Vec::new();
    for (page, &start) in plan.starts.iter().enumerate() {
        let end = plan.starts.get(page + 1).copied().unwrap_or(records.len());
        let physical=(start..end).map(|row|plan.order.as_ref().map_or(row,|order|order.rows[row])).collect::<Vec<_>>();
        let rows=physical.iter().map(|&row|&records[row]).collect::<Vec<_>>();
        super::append_radix85((start + 1) as u64, 5, &mut directory)?;
        super::append_radix85(
            rows.iter().map(|row|row.len()).sum::<usize>() as u64,
            5,
            &mut directory,
        )?;
        let mut hasher = Sha256::new();
        // Canonical LEB128 is injective and hashes fewer bytes than padded u32s.
        let mut canonical = |mut value:u32| {
            let mut bytes=[0u8;5]; let mut count=0;
            while value>=128 {bytes[count]=(value as u8&127)|128;count+=1;value>>=7;}
            bytes[count]=value as u8;hasher.update(&bytes[..count+1]);
        };
        for (index,row) in rows.iter().enumerate() {
            if plan.order.is_some() {canonical((physical[index]+1)as u32);}
            canonical(row.len() as u32);
            for &word in row.iter() {
                let unsigned = ((i128::from(word) << 1) ^ (i128::from(word) >> 63)) as u32;
                canonical(unsigned);
            }
        }
        let digest = compact::bytes85(&hasher.finalize())?;
        digest_bytes.extend_from_slice(&digest);
        digests.push(super::ascii_literal(&digest));
        let id = page as u64 + 1;
        let mut mask = (key + id * 269) % (MOD - 1) + 1;
        let salt = (key * 257 + id * 263) % (MOD - 1) + 1;
        let raw = &plan.bytes[plan.offsets[page]..plan.offsets[page + 1]];
        let mut encrypted = Vec::with_capacity(raw.len());
        for (j, &byte) in raw.iter().enumerate() {
            mask = (mask * 48271 + (j as u64 + 1) * 31 + salt) % MOD;
            encrypted.push(byte.wrapping_add((mask % 256) as u8));
        }
        let mut blob = Vec::new();
        super::append_radix85(raw.len() as u64, 5, &mut blob)?;
        super::append_radix85(plan.decoded_lengths[page] as u64, 5, &mut blob)?;
        blob.push(33 + if plan.grouped {if plan.lengths.is_some() {6}else if plan.lzma[page] {4}else{5}} else if plan.integers.is_some() {2} else if plan.lzma[page] {3} else {u8::from(plan.lz[page])});
        blob.extend(compact::bytes85(&encrypted)?);
        pages.push(super::ascii_literal(&blob));
    }
    let version=if plan.order.is_some() {format!("{}:v2:",order_index.len())}else{"v1:".into()};
    let prefix = format!("{}:{coeff}:{salt1}:{salt2}:{intense}:{key}:{binding}:{}:{}:{}:{}:{version}", records.len(), dictionary.len(), lengths.len(), directory.len(), integers.len());
    let mut hasher = Sha256::new();
    hasher.update(prefix);
    hasher.update(&dictionary);
    hasher.update(&lengths);
    hasher.update(&directory);
    hasher.update(&integers);
    hasher.update(&order_index);
    hasher.update(&digest_bytes);
    let digest = compact::lua_bytes(&hasher.finalize());
    let stored_key = key_offset.map_or(key, |offset| (key + MOD - offset % MOD) % MOD);
    let marker = luaris_ast::provenance::generated_data_table_marker();
    let order_field=if plan.order.is_some() {format!(",{}",super::ascii_literal(&order_index))}else{String::new()};
    let source=format!("{{{marker}{{{}}},{{{}}},{},{coeff},{salt1},{salt2},{intense},'',true,3,{stored_key},{},{},{digest},{},{}{order_field}}}",pages.join(","),digests.join(","),records.len(),super::ascii_literal(&dictionary),super::ascii_literal(&lengths),super::ascii_literal(&directory),super::ascii_literal(&integers));
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        eprintln!(
            "[profile] authenticated pages: {} records, {} words, {} bytes",
            records.len(),
            records.iter().map(Vec::len).sum::<usize>(),
            source.len()
        );
    }
    Ok(source)
}

pub(super) fn factory() -> String {
    use luaris_ast::Transform;
    static SOURCE:std::sync::LazyLock<String>=std::sync::LazyLock::new(|| {
        let source=include_str!("admission.lua").replace("__HASH__", &compact::hash_factory())
            .replace("__LZMA__",crate::lzma::record_decoder())
            .replace("__ORDER__",super::order::factory());
        let ast=luaris_ast::parse(&format!("return {source}")).expect("owned admission factory must parse");
        let ast=crate::rename::Rename {seed:0x4144_4d49_5353_494f}.apply(ast);
        luaris_ast::print(&crate::minify::Minify.apply(ast)).strip_prefix("return ").expect("admission return").to_owned()
    });
    SOURCE.clone()
}
