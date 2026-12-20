//! Reorder transport columns only; admission restores and hashes original rows.
use super::compact::{varint,Plan};
use std::collections::HashMap;

fn unsigned(value:i64)->Result<u32,String> {
    let word=(i128::from(value)<<1)^(i128::from(value)>>63);
    u32::try_from(word).ok().filter(|&word|u64::from(word)<super::MOD)
        .ok_or_else(||"instruction word exceeds sealed range".to_owned())
}

fn permutation(dictionary:&[u32])->Result<HashMap<u32,u32>,String> {
    let count=dictionary.len()as u32;
    let mut forward=HashMap::new();
    for (rank,&word) in dictionary.iter().enumerate() {
        if u64::from(word)>=super::MOD || forward.insert(word,rank as u32).is_some() {
            return Err("invalid grouped rank dictionary".into());
        }
    }
    let holes=(0..count).filter(|word|!forward.contains_key(word)).collect::<Vec<_>>();
    let freed=dictionary.iter().copied().filter(|&word|word>=count);
    for (word,code) in holes.into_iter().zip(freed) {forward.insert(word,code);}
    forward.retain(|word,code|word!=code);
    Ok(forward)
}

pub(super) fn dictionaries(records:&[Vec<i64>],seed:u64)->Result<Vec<Vec<u32>>,String> {
    let mut frequency=HashMap::<u32,usize>::new();
    for row in records {for &value in row {*frequency.entry(unsigned(value)?).or_default()+=1;}}
    let mut ranked=frequency.into_iter().filter(|&(_,count)|count>1).collect::<Vec<_>>();
    ranked.sort_unstable_by_key(|&(word,count)|(std::cmp::Reverse(count),word));
    let mut choices=Vec::new();
    for limit in [125,4096] {
        let mut dictionary=ranked.iter().take(limit).map(|&(word,_)|word).collect::<Vec<_>>();
        let mut rng=crate::rng::Rng::new(seed^0x4752_4f55_5052_414e);
        let mut start=0;let mut end=2;
        while start<dictionary.len() {
            let finish=end.min(dictionary.len());rng.shuffle(&mut dictionary[start..finish]);
            start=end;end*=2;
        }
        while dictionary.last().is_some_and(|&word|word as usize==dictionary.len()-1) {dictionary.pop();}
        if !dictionary.is_empty() && !choices.contains(&dictionary) {choices.push(dictionary);}
    }
    Ok(choices)
}

fn partition(rows:&[Vec<i64>],column:Option<usize>)->Vec<Vec<usize>> {
        let mut lookup=HashMap::new();let mut groups=Vec::<Vec<usize>>::new();
        for (id,row) in rows.iter().enumerate() {
            let key=(row.len(),column.and_then(|index|row.get(index)).copied());
            let next=groups.len();let group=*lookup.entry(key).or_insert(next);
            if group==next {groups.push(Vec::new());} groups[group].push(id);
        }
        groups
}

fn partitions(rows:&[Vec<i64>])->Vec<Vec<Vec<usize>>> {
    let mut choices=Vec::new();
    for column in [Some(0),None,Some(1)] {
        let groups=partition(rows,column);
        if !choices.contains(&groups) {choices.push(groups);}
    }
    choices
}

fn raw_page(rows:&[Vec<i64>],groups:&[Vec<usize>],rank:Option<&HashMap<u32,u32>>)->Result<Vec<u8>,String> {
    let mut raw=Vec::new();varint(groups.len()as u32,&mut raw);
    for ids in groups {
        varint(ids.len()as u32,&mut raw);varint(rows[ids[0]].len()as u32,&mut raw);
        let mut previous=0;
        for &id in ids {varint((id-previous)as u32,&mut raw);previous=id;}
    }
    for ids in groups {for column in 0..rows[ids[0]].len() {
        let mut previous=0;
        for &id in ids {
            let value=rows[id][column];
            let value=if let Some(rank)=rank {
                let word=unsigned(value)?;let word=rank.get(&word).copied().unwrap_or(word);
                if word%2==0 {i64::from(word/2)}else{-(i64::from(word)+1)/2}
            }else{value};
            let delta=value.checked_sub(previous).ok_or("column delta exceeds u32")?;previous=value;
            let unsigned=((delta<<1)^(delta>>63))as u64;
            varint(u32::try_from(unsigned).map_err(|_|"column delta exceeds u32")?,&mut raw);
        }
    }}
    Ok(raw)
}

fn encode_page(rows:&[Vec<i64>],groups:&[Vec<usize>],rank:Option<&HashMap<u32,u32>>)->Result<(Vec<u8>,usize,bool),String> {
    let raw=raw_page(rows,groups,rank)?;
    let decoded=raw.len();let compressed=crate::lzma::compress_record(&raw).ok_or("column compression failed")?;
    let packed=compressed.len()+4<decoded;
    if packed {
        let mut bytes=(compressed.len()as u32).to_le_bytes().to_vec();bytes.extend(compressed);
        Ok((bytes,decoded,true))
    } else {Ok((raw,decoded,false))}
}

pub(super) fn plan(records:&[Vec<i64>],starts:Vec<usize>)->Result<Plan,String> {
    plan_with_dictionary(records,starts,Vec::new())
}

pub(super) fn plan_with_dictionary(records:&[Vec<i64>],starts:Vec<usize>,dictionary:Vec<u32>)->Result<Plan,String> {
    let rank=permutation(&dictionary)?;
    let rank=(!rank.is_empty()).then_some(&rank);
    let (mut bytes,mut offsets,mut lengths,mut lzma)=(Vec::new(),Vec::new(),Vec::new(),Vec::new());
    for (page,&start) in starts.iter().enumerate() {
        let end=starts.get(page+1).copied().unwrap_or(records.len());
        let rows=&records[start..end];
        let mut best:Option<(Vec<u8>,usize,bool)>=None;
        for groups in partitions(rows) {
            let candidate=encode_page(rows,&groups,rank)?;
            if best.as_ref().is_none_or(|best|candidate.0.len()<best.0.len()) {best=Some(candidate);}
        }
        let (encoded,decoded,packed)=best.expect("page has a grouping");
        offsets.push(bytes.len());lengths.push(decoded);lzma.push(packed);bytes.extend(encoded);
    }
    offsets.push(bytes.len());let pages=starts.len();
    Ok(Plan {order:None,starts,dictionary,bytes,offsets,lengths:None,integers:None,
        lz:vec![false;pages],lzma,grouped:true,decoded_lengths:lengths})
}

pub(super) fn bit_plans(records:&[Vec<i64>],starts:Vec<usize>,dictionary:Vec<u32>)->Result<Vec<Plan>,String> {
    use sha2::{Digest,Sha256};
    let rank=permutation(&dictionary)?;let rank=(!rank.is_empty()).then_some(&rank);
    let mut choices=Vec::new();let mut seen=Vec::new();
    for column in [Some(0),None,Some(1)] {
        let mut bytes=Vec::new();let mut offsets=Vec::new();
        for (page,&start) in starts.iter().enumerate() {
            let end=starts.get(page+1).copied().unwrap_or(records.len());let rows=&records[start..end];
            offsets.push(bytes.len());bytes.extend(raw_page(rows,&partition(rows,column),rank)?);
        }
        offsets.push(bytes.len());
        let mut hash=Sha256::new();hash.update(&bytes);
        for &offset in &offsets {hash.update((offset as u64).to_le_bytes());}
        let signature:[u8;32]=hash.finalize().into();
        if seen.contains(&signature) {continue;}seen.push(signature);
        let packed=super::bitpack::integer_plan(&bytes,&offsets).ok_or("invalid grouped integer stream")?;
        let pages=starts.len();
        choices.push(Plan {order:None,starts:starts.clone(),dictionary:dictionary.clone(),bytes:packed.bytes,offsets:packed.offsets,
            lengths:Some(packed.tokens),integers:None,lz:vec![false;pages],lzma:vec![false;pages],grouped:true,decoded_lengths:packed.bits});
    }
    Ok(choices)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_roundtrip(rows:&[Vec<i64>],plan:&Plan) {
        use crate::onyx_vm::language::tests::execute;
        let packet=super::super::admission::packet_from_plan(rows,73,true,None,"",plan).unwrap();
        let expected=rows.iter().map(|row|format!("{{{}}}",row.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",");
        for layout in [super::super::Layout::Rows,super::super::Layout::Columns] {
            let factory=super::super::factory(layout);
            let source=format!(r#"local ctx={{check=function()return true end,type=type,byte=string.byte,fail=error,own=function(t)return t end}}
local packet={packet} local expected={{{expected}}} local read=({factory})(packet) local scratch={{}}
for id=#expected,1,-1 do
 assert(read(ctx,id,scratch,id) and scratch.n==#expected[id])
 for column,value in ipairs(expected[id]) do assert(scratch[column]==value,id..'/'..column) end
end assert(next(packet[1])==nil) return true"#);
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }

    fn assert_rejected(rows:&[Vec<i64>],plan:&Plan) {
        use crate::onyx_vm::language::tests::execute;
        let packet=super::super::admission::packet_from_plan(rows,73,true,None,"",plan).unwrap();
        for layout in [super::super::Layout::Rows,super::super::Layout::Columns] {
            let factory=super::super::factory(layout);
            let source=format!(r#"local owned={{}} local ctx={{check=function()return true end,type=type,byte=string.byte,fail=error,own=function(t)owned[#owned+1]=t return t end}}
local read=({factory})({packet}) local ok,reason=pcall(read,ctx,1,{{}},7)
assert(not ok and reason=='LUARIS_VM_RECORD')
for i=1,3 do assert(owned[i]==nil or next(owned[i])==nil,'published unauthenticated rows') end return true"#);
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }

    #[test]
    fn rank_permutation_is_bijective_at_low_holes_zero_and_signed_extremes() {
        let dictionary=vec![2_147_483_646,0,2_147_483_645,17];
        let forward=permutation(&dictionary).unwrap();
        let inverse=forward.iter().map(|(&word,&code)|(code,word)).collect::<HashMap<_,_>>();
        assert_eq!(forward.len(),inverse.len());
        for word in (0..256).chain(dictionary).chain([2_147_483_644]) {
            let code=forward.get(&word).copied().unwrap_or(word);
            assert_eq!(inverse.get(&code).copied().unwrap_or(code),word);
        }
        assert!(permutation(&[0,0]).is_err() && permutation(&[2_147_483_647]).is_err());
        assert!(dictionaries(&vec![vec![0];64],73).unwrap().is_empty());
        assert_eq!(dictionaries(&vec![vec![17,31,0];64],73).unwrap().len(),1);
    }

    #[test]
    fn grouped_rank_labels_are_seeded_within_width_buckets_and_remain_bijective() {
        let rows=(0..256).map(|i|vec![10_000+i%64*977,-10_000-i%64*977,0]).collect::<Vec<_>>();
        let first=dictionaries(&rows,73).unwrap();assert_eq!(first,dictionaries(&rows,73).unwrap());
        assert_ne!(first,dictionaries(&rows,991).unwrap());
        for seed in [1,73,991] {for dictionary in dictionaries(&rows,seed).unwrap() {
            let forward=permutation(&dictionary).unwrap();
            let inverse=forward.iter().map(|(&word,&code)|(code,word)).collect::<HashMap<_,_>>();
            assert_eq!(forward.len(),inverse.len());
            for word in (0..dictionary.len()as u32).chain(rows.iter().flatten().map(|&value|unsigned(value).unwrap())) {
                let code=forward.get(&word).copied().unwrap_or(word);
                assert_eq!(inverse.get(&code).copied().unwrap_or(code),word);
            }
        }}
    }

    #[test]
    fn ranked_and_global_width_pages_restore_original_signed_rows_and_canonical_hashes() {
        let rows=(0..129).map(|i|vec![7,i%7-3,if i%2==0 {1}else{-1},
            if i%2==0 {-1_073_741_823}else{1_073_741_823},0,1,-1,17]).collect::<Vec<_>>();
        let starts=(0..rows.len()).step_by(super::super::compact::PAGE).collect::<Vec<_>>();
        let dictionary=vec![2_147_483_646,0,2_147_483_645,17];
        let mut choices=vec![vec![],dictionary];
        for seed in [73,991] {choices.extend(dictionaries(&rows,seed).unwrap());}
        for dictionary in choices {
            if !dictionary.is_empty() {assert_roundtrip(&rows,&plan_with_dictionary(&rows,starts.clone(),dictionary.clone()).unwrap());}
            for candidate in bit_plans(&rows,starts.clone(),dictionary).unwrap() {assert_roundtrip(&rows,&candidate);}
        }
    }

    #[test]
    fn grouped_rank_duplicates_invalid_width_symbols_and_nonzero_bit_padding_fail_before_publication() {
        let rows=vec![vec![7,8,9];65];let starts=vec![0,64];
        let mut ranked=plan_with_dictionary(&rows,starts.clone(),vec![14,16,18]).unwrap();
        ranked.dictionary[1]=ranked.dictionary[0];assert_rejected(&rows,&ranked);
        let mut candidates=bit_plans(&rows,starts,vec![14,16,18]).unwrap();
        let mut duplicate=candidates.remove(0);duplicate.dictionary[1]=duplicate.dictionary[0];assert_rejected(&rows,&duplicate);
        let rows=vec![vec![7,8,9]];
        let mut book=[0u8;256];book[33]=1;
        let invalid=Plan {order:None,starts:vec![0],dictionary:vec![],bytes:vec![0],offsets:vec![0,1],lengths:Some(book),integers:None,
            lz:vec![false],lzma:vec![false],grouped:true,decoded_lengths:vec![1]};
        assert_rejected(&rows,&invalid);
        let mut padded=bit_plans(&rows,vec![0],vec![]).unwrap().remove(0);
        if padded.decoded_lengths[0]%8==0 {
            padded.decoded_lengths[0]-=1;
        }else{let end=padded.offsets[1];padded.bytes[end-1]|=1;}
        assert_rejected(&rows,&padded);
    }

    #[test]
    fn frequent_word_ranks_reduce_many_small_page_transport_including_dictionary_cost() {
        let mut rng=crate::rng::Rng::new(771);
        let rows=(0..4096).map(|id|vec![id+1,101+id%17,
            100_000_003+(rng.next()%192)as i64*977,
            100_000_003+(rng.next()%192)as i64*977,
            -100_000_003-(rng.next()%192)as i64*977,0,1,7]).collect::<Vec<_>>();
        let starts=(0..rows.len()).step_by(super::super::compact::PAGE).collect::<Vec<_>>();
        let plain=plan(&rows,starts.clone()).unwrap();let plain_size=super::super::compact::cost(&plain);
        let mut ranked_size=usize::MAX;let mut bit_size=usize::MAX;
        for dictionary in dictionaries(&rows,73).unwrap() {
            let ranked=plan_with_dictionary(&rows,starts.clone(),dictionary.clone()).unwrap();
            ranked_size=ranked_size.min(super::super::compact::cost(&ranked));
            for bits in bit_plans(&rows,starts.clone(),dictionary).unwrap() {bit_size=bit_size.min(super::super::compact::cost(&bits));}
        }
        let selected=super::super::compact::page_plan(&rows,73).unwrap();
        println!("GROUPED_RANK_BYTES plain={plain_size} ranked={ranked_size} bits={bit_size} selected={}",super::super::compact::cost(&selected));
        assert!(ranked_size<plain_size,"ranked transport must pay for its dictionary");
        assert!(super::super::compact::cost(&selected)<=ranked_size.min(bit_size).min(plain_size));
    }

    #[test]
    fn equivalent_group_partitions_are_compressed_only_once() {
        assert_eq!(partitions(&[vec![7],vec![7]]).len(),1);
        assert_eq!(partitions(&[vec![1],vec![2]]).len(),2);
        assert_eq!(partitions(&[vec![1,11],vec![2,22]]).len(),2);
        assert_eq!(partitions(&[vec![7,11],vec![7,12]]).len(),2);
        assert_eq!(partitions(&[vec![1],vec![2,9],vec![3]]).len(),2);
    }

    #[test]
    fn iolite_shaped_unique_row_ids_choose_smaller_transport_and_restore_exact_rows() {
        use crate::onyx_vm::language::tests::execute;
        let count=4096;let mut rng=crate::rng::Rng::new(771);
        let mut graph_order=(0..count).collect::<Vec<_>>();rng.shuffle(&mut graph_order);
        let mut physical=vec![0;count];for (id,&graph) in graph_order.iter().enumerate() {physical[graph]=id+1;}
        let rows=graph_order.iter().enumerate().map(|(id,&graph)|vec![
            id as i64+1,101+(graph%23)as i64,(graph/4)as i64,graph as i64+1,
            physical[graph.saturating_sub(1)]as i64,2,2,graph as i64,graph.saturating_sub(2)as i64,
            (graph%997)as i64,(graph%89)as i64,1,physical[(graph+1)%count]as i64,0,0,0,
        ]).collect::<Vec<_>>();
        assert_eq!(rows.iter().map(Vec::len).sum::<usize>(),super::super::compact::PAGE_WORDS);
        let page_rows=super::super::compact::PAGE.min(super::super::compact::PAGE_WORDS/16);
        let starts=(0..count).step_by(page_rows).collect::<Vec<_>>();
        let started=std::time::Instant::now();
        let mut candidates=[0;3];let mut optimum=0;
        for page in rows.chunks(page_rows) {
            let choices=partitions(page);assert_eq!(choices.len(),3);
            let sizes=choices.iter().map(|groups|encode_page(page,groups,None).unwrap().0.len()).collect::<Vec<_>>();
            for (total,size) in candidates.iter_mut().zip(&sizes) {*total+=size;}
            optimum+=sizes.iter().min().unwrap();
        }
        let selected=plan(&rows,starts).unwrap();
        assert_eq!(selected.bytes.len(),optimum);
        println!("GROUPED_IOLITE_BYTES first={} width={} second={} selected={} elapsed_ms={}",candidates[0],candidates[1],candidates[2],selected.bytes.len(),started.elapsed().as_millis());
        assert!(selected.bytes.len()*10<candidates[0]*9,"unique row identifiers must not force singleton column groups: {candidates:?}");
        let packet=super::super::admission::packet_from_plan(&rows,73,true,None,"",&selected).unwrap();
        let expected=rows.iter().map(|row|format!("{{{}}}",row.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",");
        for layout in [super::super::Layout::Rows,super::super::Layout::Columns] {
            let factory=super::super::factory(layout);
            let source=format!(r#"local owned={{}} local ctx={{check=function()return true end,type=type,byte=string.byte,fail=error,own=function(t)owned[#owned+1]=t return t end}}
local packet={packet} local expected={{{expected}}} local read=({factory})(packet) local scratch={{}}
for id=#expected,1,-1 do
 assert(read(ctx,id,scratch,id) and scratch.n==#expected[id])
 for column,value in ipairs(expected[id]) do assert(scratch[column]==value,id..'/'..column) end
end
assert(next(packet[1])==nil) return true"#);
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }
}
