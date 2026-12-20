//! Bidirectional stable grouping index; serialized planes stay behind the checked reader.
pub(super) struct Order {
    pub bytes:Vec<u8>,
    pub rows:Vec<usize>,
}

pub(super) fn build(labels:&[u32])->Result<Order,String> {
    let count=u32::try_from(labels.len()).ok().filter(|&n|n<=2_147_483_646).ok_or("group index exceeds row bound")?;
    let classes=labels.iter().copied().max().map_or(Ok(0),|value|value.checked_add(1).ok_or("group label overflow"))?;
    if classes>count {return Err("group labels must be dense".into());}
    let mut seen=vec![false;classes as usize];for &label in labels {seen[label as usize]=true;}
    if seen.iter().any(|&present|!present) {return Err("group labels must be dense".into());}
    let levels=if classes==0 {0}else{32-(classes-1).leading_zeros()};
    let mut bytes=Vec::new();bytes.extend_from_slice(&count.to_le_bytes());bytes.extend_from_slice(&classes.to_le_bytes());bytes.push(levels as u8);
    let mut rows=(0..labels.len()).collect::<Vec<_>>();let mut next=vec![0;rows.len()];
    for shift in (0..levels).rev() {
        let mut plane=vec![0u8;rows.len().div_ceil(8)];let mut checkpoints=Vec::<u32>::new();let mut ones=0;
        for (position,&row) in rows.iter().enumerate() {
            if position%256==0 {checkpoints.push(ones);}
            if (labels[row]>>shift)&1!=0 {plane[position/8]|=1<<(position%8);ones+=1;}
        }
        if rows.len()%256==0 {checkpoints.push(ones);}
        let zeros=count-ones;bytes.extend_from_slice(&zeros.to_le_bytes());bytes.extend(plane);
        for checkpoint in checkpoints {bytes.extend_from_slice(&checkpoint.to_le_bytes());}
        let (mut zero,mut one)=(0,zeros as usize);
        for &row in &rows {
            if (labels[row]>>shift)&1==0 {next[zero]=row;zero+=1;}else{next[one]=row;one+=1;}
        }
        std::mem::swap(&mut rows,&mut next);
    }
    Ok(Order {bytes,rows})
}

pub(super) fn factory()->&'static str {include_str!("order.lua")}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{onyx_vm::language::tests::execute,string_encrypt::lua_bytes};

    fn cases()->Vec<Vec<u32>> {
        let mut cases=vec![vec![],vec![0],vec![0;257],(0..513).collect()];
        let mut rng=crate::rng::Rng::new(771);
        for count in [7,8,9,31,32,33,255,256,257,511,512,513,1025] {for classes in [2,3,5,17] {
            let classes=classes.min(count);let mut labels=(0..classes).collect::<Vec<_>>();
            labels.extend((classes..count).map(|_|(rng.next()%u64::from(classes))as u32));rng.shuffle(&mut labels);cases.push(labels);
        }}cases
    }

    #[test]
    fn one_index_restores_both_directions_and_stable_seeded_class_groups() {
        let mut fixture=format!("local make=(function() {} end)()\n",factory());
        for labels in cases() {
            let index=build(&labels).unwrap();let levels=if labels.is_empty(){0}else{32-labels.iter().copied().max().unwrap().leading_zeros()};
            let mut expected=(0..labels.len()).collect::<Vec<_>>();
            expected.sort_by_key(|&id|if levels==0 {0}else{labels[id].reverse_bits()>>(32-levels)});
            assert_eq!(index.rows,expected);
            assert_eq!(index.bytes,build(&labels).unwrap().bytes);
            let rows=index.rows.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
            fixture.push_str(&format!(r#"do local raw={} local n={} local expected={{{rows}}}
local f,g=make(function(at)assert(at>=1 and at<=#raw)return string.byte(raw,at)end,n,#raw,error)
for ordinal=0,n-1 do local physical=expected[ordinal+1] assert(f(physical)==ordinal and g(ordinal)==physical and f(g(physical))==physical) end
assert(not pcall(f,-1) and not pcall(g,n)) end
"#,lua_bytes(&index.bytes),labels.len()));
        }
        fixture.push_str("return true");
        for lua51 in [false,true] {assert_eq!(execute(&fixture,lua51),execute("return true",lua51));}
        assert!(build(&[1]).is_err() && build(&[0,2,0]).is_err() && build(&[u32::MAX]).is_err());
    }

    #[test]
    fn malformed_headers_checkpoints_padding_and_truncation_are_rejected() {
        let labels=(0..257).map(|i|i%3).collect::<Vec<_>>();let valid=build(&labels).unwrap().bytes;
        let mut invalid=(0..valid.len()).map(|last|valid[..last].to_vec()).collect::<Vec<_>>();
        let mut extra=valid.clone();extra.push(0);invalid.push(extra);
        for at in [0,4,8,9,13+32,13+33] {let mut bytes=valid.clone();bytes[at]^=255;invalid.push(bytes);}
        let mut source=format!("local make=(function() {} end)()\n",factory());
        for raw in invalid {source.push_str(&format!("do local raw={} assert(not pcall(make,function(at)assert(at>=1 and at<=#raw)return string.byte(raw,at)end,257,#raw,error)) end\n",lua_bytes(&raw)));}
        source.push_str("return true");
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn byte_denial_stops_factory_rank_and_select_without_fail_or_another_read() {
        let index=build(&(0..257).map(|i|i%3).collect::<Vec<_>>()).unwrap();
        let source=format!(r#"local make=(function() {} end)() local raw={}
local calls,stop,alive=0,nil,true
local function read(at)
 assert(alive,'READ_AFTER_DENIAL') calls=calls+1
 if calls==stop then alive=false return nil end return string.byte(raw,at)
end
local function fail(reason) assert(alive,'FAIL_AFTER_DENIAL') error(reason,0) end
local f,g=make(read,257,#raw,fail) assert(f and g) local construction=calls
for cut=1,construction do calls=0 stop=cut alive=true local a,b=make(read,257,#raw,fail) assert(a==nil and b==nil and calls==cut and not alive) end
for _,direction in ipairs({{'forward','inverse'}}) do
 for _,id in ipairs({{0,1,31,127,255,256}}) do
  calls=0 stop=nil alive=true local a,b=make(read,257,#raw,fail) calls=0
  local query=direction=='forward' and a or b local expected=query(id) local maximum=calls assert(expected~=nil)
  for cut=1,maximum do
   calls=0 stop=nil alive=true local a,b=make(read,257,#raw,fail) calls=0 stop=cut
   local query=direction=='forward' and a or b assert(query(id)==nil and calls==cut and not alive)
  end
 end
end return true"#,factory(),lua_bytes(&index.bytes));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn adjacent_select_cache_keeps_live_byte_gates_and_avoids_sparse_gap_scans() {
        let index=build(&(0..4097).map(|i|i%3).collect::<Vec<_>>()).unwrap();
        let expected=index.rows.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
        let rare=build(&(0..4096).map(|i|u32::from(i%1024==0)).collect::<Vec<_>>()).unwrap();
        let source=format!(r#"local make=(function() {} end)() local raw={} local expected={{{expected}}}
local calls,stop,alive=0,nil,true
local function read(at)
 assert(alive,'READ_AFTER_DENIAL') calls=calls+1
 if calls==stop then alive=false return nil end return string.byte(raw,at)
end
local function fail(reason) assert(alive,'FAIL_AFTER_DENIAL') error(reason,0) end
local function fresh() calls=0 stop=nil alive=true return make(read,4097,#raw,fail) end
local _,cold=fresh() calls=0 assert(cold(1)==expected[2]) local uncached=calls
local _,warm=fresh() assert(warm(0)==expected[1]) calls=0 assert(warm(1)==expected[2])
assert(calls>0 and calls<uncached,'adjacent path must retain byte observations')
for _,prior in ipairs({{0,31,63,255,1366,2731}}) do
 local _,query=fresh() assert(query(prior)==expected[prior+1]) calls=0
 assert(query(prior+1)==expected[prior+2]) local maximum=calls assert(maximum>0)
 for cut=1,maximum do
  local _,query=fresh() assert(query(prior)==expected[prior+1]) calls=0 stop=cut
  assert(query(prior+1)==nil and calls==cut and not alive)
 end
end
local _,query=fresh() assert(query(1)==expected[2]) calls=0 stop=1
assert(query(1)==nil and calls==1 and not alive,'repeated lookup bypassed the owner byte gate')
raw={} local function rareFresh() calls=0 stop=nil alive=true return make(read,4096,#raw,fail) end
local _,cold=rareFresh() calls=0 assert(cold(4093)==1024) local sparse=calls
local _,warm=rareFresh() assert(warm(4092)==0) calls=0 assert(warm(4093)==1024)
assert(calls==sparse,'sparse selections must keep the existing prefix search')
return true"#,factory(),lua_bytes(&index.bytes),lua_bytes(&rare.bytes));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

}
