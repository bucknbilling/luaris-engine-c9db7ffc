use super::*;
use crate::onyx_vm::language::tests::execute;

// Keep regression coverage of the original packet format as well as compaction.
fn packet_configured(records: &[Vec<i64>], seed: u64, intense: bool) -> Result<String, String> {
    super::packet_legacy_configured(records, seed, intense)
}
fn packet(records: &[Vec<i64>], seed: u64) -> Result<String, String> {
    packet_configured(records, seed, false)
}

fn context() -> &'static str {
    r#"
local owned={} local alive=true
local ctx={check=function() return alive end,type=type,byte=string.byte,fail=function(message) error(message,0) end,own=function(t) owned[#owned+1]=t return t end}
local function copy(t) local out={} for k,v in pairs(t) do out[k]=v end return out end
"#
}

fn ordinary_integer_plan(records:&[Vec<i64>],seed:u64)->super::compact::Plan {
    let starts=super::compact::page_starts(records);
    for (predict,dictionary) in [(true,true),(false,true),(false,false)] {
        let plan=super::compact::plan_group(records,seed,starts.clone(),true,predict,dictionary).unwrap();
        if plan.integers.is_some() {return plan;}
    }
    panic!("fixture must exercise the original integer-bit decoder");
}

#[test]
fn cached_hash_releases_initial_context_and_observes_each_current_owner() {
    use sha2::{Digest,Sha256};
    let wanted=super::compact::lua_bytes(&Sha256::digest(b"abc"));
    let source=format!(r#"local weak=setmetatable({{}},{{__mode='v'}})
local make=({})
local function create()
 local ctx={{type=type,check=function()return true end}} weak[1]=ctx return make(ctx)
end
local hash=create() collectgarbage('collect') collectgarbage('collect')
assert(weak[1]==nil,'cached hash retained its initialization owner')
local alive,calls=true,0
local ctx={{type=function(value)calls=calls+1 return type(value)end,check=function()return alive end,byte=string.byte,fail=error}}
assert(hash('abc',ctx)=={wanted} and calls>0,'hash lost the current owner observers')
alive=false assert(hash('abc',ctx)==nil,'cached hash ignored current owner denial') return true"#,super::compact::hash_factory());
    assert_eq!(execute(&source,true),execute("return true",true));
}

#[test]
fn canonical_word_hash_matches_rustcrypto_without_exporting_a_byte_view() {
    use sha2::{Digest,Sha256};
    for count in [0,1,13,14,15,16,17,31,32,33,1024,65537] {
        let mut hash=Sha256::new();
        for i in 1..=count {hash.update(((i as u64*171717+123)%4_294_967_296) .to_le_bytes()[..4].as_ref());}
        let wanted=super::compact::lua_bytes(&hash.finalize());
        let source=format!(r#"{} local buffer=setmetatable({{}},{{__index=function() error('exported native view') end}})
local hash=({})(ctx)
ctx.byte=function() error('exported byte view') end
local words={{}} for i=1,{count} do words[i]=(i*171717+123)%4294967296 end
assert(hash(words,ctx,{})=={wanted}) return true"#,context(),super::compact::hash_factory(),count*4);
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{count}/{lua51}");}
    }
}

#[test]
fn canonical_byte_hash_preserves_every_partial_word_and_padding_boundary() {
    use sha2::{Digest,Sha256};
    for length in 0..=129 {
        let bytes=(0..length).map(|i|(i*71+length*11)as u8).collect::<Vec<_>>();
        let wanted=super::compact::lua_bytes(&Sha256::digest(&bytes));
        let words=bytes.chunks(4).map(|chunk|chunk.iter().enumerate().map(|(i,&b)|u32::from(b)<<(i*8)).sum::<u32>().to_string()).collect::<Vec<_>>().join(",");
        let source=format!(r#"{} local hash=({})(ctx)
ctx.byte=function() error('exported byte view') end
assert(hash({{{words}}},ctx,{length})=={wanted}) return true"#,context(),super::compact::hash_factory());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{length}/{lua51}");}
    }
}

#[test]
fn authenticated_pages_split_wide_records_without_packet_wide_fallback() {
    let words = (1..=64).map(|id| vec![id; 1025]).collect::<Vec<_>>();
    let packet = super::admission::packet(&words, 73, true).unwrap().expect("split wide pages instead of rejecting the complete packet");
    for layout in [Layout::Rows, Layout::Columns] {
        let source = format!(r#"{} local packet={packet} assert(packet[10]==3 and type(packet[15])=='string' and #packet[15]==20)
local read=({})(packet) local scratch={{}}
assert(read(ctx,1,scratch,7) and scratch.n==1025 and scratch[1025]==1)
assert(owned[2][63]~=nil and owned[2][64]==nil and packet[1][1]==nil and packet[1][2]~=nil)
assert(read(ctx,64,scratch,9) and scratch.n==1025 and scratch[1025]==64)
assert(next(packet[1])==nil)
for _,id in ipairs({{1,32,33,64}}) do assert(read(ctx,id,scratch,11) and scratch.n==1025) for j=1,scratch.n do assert(scratch[j]==id) end end
return true"#, context(), factory(layout));
        for lua51 in [false, true] { assert_eq!(execute(&source, lua51), execute("return true", lua51)); }
    }
}

#[test]
fn authenticated_cold_pages_reuse_only_cleared_caller_workspaces() {
    let mut rng=crate::rng::Rng::new(901);
    let random=(0..193).map(|_|(0..4).flat_map(|_|{
        let n=(rng.next()%1_073_741_823) as i64; [n,n,-n,n]
    }).collect::<Vec<_>>()).collect::<Vec<_>>();
    for words in [vec![vec![7,-8,9];257],random] {
        let packet=super::admission::packet(&words,73,true).unwrap().unwrap();
        let source=format!(r#"{} local packet={packet} local read=({})(packet)
local workspace,start,tables=nil,1,nil
local function seal(words,widths,finish)
 local sealed,sizes=copy(words),copy(widths)
 for i=1,#words do words[i]=nil end for i=1,#widths do widths[i]=nil end
 assert(finish(function(row,column)
  if column==0 then return sizes[row] end
  local offset=column for i=1,row-1 do offset=offset+sizes[i] end return sealed[offset]
 end))
end
while start<=packet[3] do
 local words,widths,first,page,nextWorkspace,finish=read(ctx,start,workspace)
 assert(words and widths and (workspace==nil or workspace==nextWorkspace))
 workspace=nextWorkspace start=first+#widths
 seal(words,widths,finish) packet[1][page]=nil
 for i=1,7 do if workspace[i] then assert(next(workspace[i])==nil,'retained decoded data') end end
 if tables then assert(#owned==tables,'allocated another cold-page workspace') else tables=#owned end
end
local p={packet} local other=({})(p)
local a,aw,af,ap,as,finishA=other(ctx,1) seal(a,aw,finishA)
local b,bw,bf,bp,bs,finishB=other(ctx,65)
assert(a~=b and aw~=bw and as~=bs and next(a)==nil and b[1]~=nil) seal(b,bw,finishB)
return true"#,context(),super::bootstrap_factory(),super::bootstrap_factory());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn final_page_proof_never_exports_its_owned_plaintext_getter_to_type_callbacks() {
    let packet=super::admission::packet(&vec![vec![700_000_001,-800_000_003,9];129],73,true).unwrap().unwrap();
    let source=format!(r#"{} local make=({})
local function open()
 local read=make({packet}) local words,widths,first,page,workspace,finish=read(ctx,1)
 local sealed,sizes=copy(words),copy(widths)
 for i=1,#words do words[i]=nil end for i=1,#widths do widths[i]=nil end
 return finish,sealed,sizes
end
local finish,sealed,sizes=open() local calls=0
local function get(row,column)
 calls=calls+1 if column==0 then return sizes[row] end return sealed[(row-1)*3+column]
end
local originalType=ctx.type local exposed=false
ctx.type=function(value)
 if rawequal(value,get) or value==1400000002 or value==1600000005 then exposed=true end return originalType(value)
end
assert(finish(get) and calls==#sizes*4 and not exposed,'plaintext getter or canonical word escaped through type callback')
ctx.type=originalType
for case=1,4 do
 local finish=open() local invalid
 if case==1 then invalid=false elseif case==2 then invalid=17 elseif case==3 then invalid='not a function' end
 local ok,reason=pcall(finish,invalid)
 assert(not ok and reason=='LUARIS_VM_RECORD' and alive,'invalid internal getter bypassed proof')
end return true"#,context(),super::bootstrap_factory());
    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}");}
}

#[test]
fn ranked_instruction_vocabulary_keeps_owned_keys_values_and_seen_membership_masked() {
    for seed in [1,73] {
        let mut rng=crate::rng::Rng::new(seed^0x574f_5244_5345_414c);
        let salt1=1+rng.next()%(super::HASH1-1);let salt2=1+rng.next()%(super::HASH2-1);
        let _coefficient=17+rng.next()%223;let key=1+rng.next()%(super::MOD-1);
        let offset=(key*48271+salt1*263+salt2)%(super::MOD-1)+1;
        let zero_word=(super::MOD-offset)as u32;assert!(zero_word>17 && zero_word!=1_400_000_002);
        let signed_zero=if zero_word%2==0 {i64::from(zero_word/2)}else{-(i64::from(zero_word)+1)/2};
        let records=vec![vec![700_000_001,-9,signed_zero,0];129];
        let dictionary=vec![1_400_000_002,17,zero_word,0];
        let starts=(0..records.len()).step_by(super::compact::PAGE).collect::<Vec<_>>();
        let mut plans=vec![super::grouped::plan_with_dictionary(&records,starts.clone(),dictionary.clone()).unwrap()];
        plans.extend(super::grouped::bit_plans(&records,starts,dictionary).unwrap());
        for plan in plans {
            let packet=super::admission::packet_from_plan(&records,seed,true,None,"",&plan).unwrap();
            let source=format!(r#"{} local packet={packet} local offset={offset}
local raw={{[0]=1400000002,[1]=17,[2]={zero_word},[3]=0,[1400000002]=1,[17]=2,[{zero_word}]=3}}
local expected,allowedSeen={{}},{{}}
for code,word in pairs(raw) do expected[(code+offset)%2147483647]=(word+offset)%2147483647 end
for _,word in ipairs({{1400000002,17,{zero_word},0}}) do allowedSeen[(word+offset)%2147483647]=true end
local mapping,seen,remaining local observations=0
local function inspect()
 observations=observations+1
 if mapping then for code,word in pairs(mapping) do assert(expected[code]==word,'raw or changed vocabulary map entry') end end
 if seen then for code,value in pairs(seen) do assert(value==true and allowedSeen[code],'raw vocabulary membership key') end end
end
local originalByte,originalType,originalOwn=ctx.byte,ctx.type,ctx.own
ctx.byte=function(text,at,...)
 inspect() local a,b,c,d,e=originalByte(text,at,...)
 if text==packet[1][1] and at==11 then remaining=2 end return a,b,c,d,e
end
ctx.type=function(value) inspect() return originalType(value) end
ctx.own=function(value)
 local result=originalOwn(value)
 if remaining==2 then mapping=value remaining=1 elseif remaining==1 then seen=value remaining=0 end
 inspect() return result
end
local read=({})(packet) local scratch={{}}
for _,id in ipairs({{1,65}}) do
 assert(read(ctx,id,scratch,7)) assert(scratch.n==4 and scratch[1]==700000001 and scratch[2]==-9 and scratch[3]=={signed_zero} and scratch[4]==0)
end
inspect() assert(observations>0 and mapping and seen and next(seen)==nil)
local entries=0 for code,word in pairs(expected) do assert(mapping[code]==word) entries=entries+1 end
local actual=0 for _ in pairs(mapping) do actual=actual+1 end assert(entries==7 and actual==entries)
assert(mapping[(2+offset)%2147483647]==0,'masked zero was mistaken for a missing entry')
local rawKey for code in pairs(raw) do if expected[code]==nil then rawKey=code break end end assert(rawKey~=nil)
mapping[rawKey]=17 local ok=pcall(inspect) assert(not ok,'observer missed a raw extension key') mapping[rawKey]=nil
local ranked=offset%2147483647 local saved=mapping[ranked]
mapping[ranked]=1400000002 ok=pcall(inspect) assert(not ok,'observer missed a raw value') mapping[ranked]=saved
local seenKey for _,word in ipairs({{1400000002,17,{zero_word},0}}) do if not allowedSeen[word] then seenKey=word break end end assert(seenKey~=nil)
seen[seenKey]=true ok=pcall(inspect) assert(not ok,'observer missed a raw membership key') seen[seenKey]=nil
inspect() ctx.byte=originalByte ctx.type=originalType ctx.own=originalOwn
mapping[(2+offset)%2147483647]=1
local valid,reason=pcall(read,ctx,129,{{}},11) assert(not valid and reason=='LUARIS_VM_RECORD' and packet[1][3]~=nil,'changed rank map passed page authentication')
return true"#,context(),factory(Layout::Rows));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{seed}/{lua51}/bits={}",plan.lengths.is_some());}
        }
    }
}

#[test]
fn authenticated_admission_preserves_signed_records_and_independent_live_state() {
    let words=(0..257).map(|i| vec![0,-1,17,12345,-1_000_000_000,i*13-1000,12345]).collect::<Vec<_>>();
    for seed in [73,991] { for intense in [false,true] { for layout in [Layout::Rows,Layout::Columns] {
        let packet=super::admission::packet(&words,seed,intense).unwrap().expect("profitable authenticated packet");
        let source=format!(r#"{} local packet={packet} assert(packet[10]==3) local read=({})(packet) local scratch=ctx.own({{}})
for id=257,1,-1 do
 assert(read(ctx,id,scratch,id*31)) assert(scratch.n==7 and scratch[1]==0 and scratch[2]==-1 and scratch[3]==17 and scratch[4]==12345 and scratch[5]==-1000000000 and scratch[6]==(id-1)*13-1000 and scratch[7]==12345)
end
assert(next(packet[1])==nil) local tables=#owned
for pass=1,3 do for id=1,257 do assert(read(ctx,id,scratch,pass)) assert(scratch.n==7 and scratch[6]==(id-1)*13-1000) end end assert(#owned==tables) return true"#,context(),factory(layout));
        for lua51 in [false,true] { assert_eq!(execute(&source,lua51),execute("return true",lua51),"{seed}/{intense}/{lua51}"); }
    }}}
}

#[test]
fn lzma_admission_preserves_words_and_stops_revoked_callbacks_before_publication() {
    let words=(0..2049).map(|i|(0..24).map(|j| ((i*19+j*73)%10007)as i64-5000).collect::<Vec<_>>()).collect::<Vec<_>>();
    let ordinary=super::compact::page_plan(&words,73).unwrap();
    let grouped=super::grouped::plan(&words,ordinary.starts.clone()).unwrap();
    for plan in [ordinary,grouped] {
    let page=plan.lzma.iter().position(|&selected|selected).expect("exercise LZMA admission");
    let id=plan.starts[page]+1;
    let codec=if plan.grouped {37}else{36};
    let packet=super::admission::packet_from_plan(&words,73,true,None,"",&plan).unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{} local originalByte,originalType=ctx.byte,ctx.type local calls,after,stop=0,0,nil local watched='byte'
local function observe(kind)
 if watched==kind then calls=calls+1
  if calls==stop then alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end end
 end
end
ctx.byte=function(...)
 if not alive then after=after+1 end assert(alive,'BYTE_AFTER_DENIAL')
 local a,b,c,d,e=originalByte(...)
 observe('byte')
 return a,b,c,d,e
end
ctx.type=function(value)
 if not alive then after=after+1 end assert(alive,'TYPE_AFTER_DENIAL')
 local kind=originalType(value) observe('type') return kind
end
local function run(cut)
 alive=true owned={{}} calls=0 stop=cut
 local packet={packet} assert(string.byte(packet[1][{}],11)=={codec})
 local read=({})(packet) local scratch={{}} local ok,value=pcall(read,ctx,{id},scratch,7)
 if cut then
  assert(not alive and calls==cut and after==0)
  for _,t in ipairs(owned) do assert(next(t)==nil,'REPOPULATED_AFTER_DENIAL') end
 else
  assert(ok and value and scratch.n==24)
  for j=1,24 do assert(scratch[j]==((({id}-1)*19+(j-1)*73)%10007)-5000) end
 end return calls
end
for _,kind in ipairs({{'byte','type'}}) do watched=kind
 local count=run(nil)
 for cut=1,count do if cut<9 or cut>count-8 or cut%math.max(1,math.floor(count/64))==0 then run(cut) end end
end
alive=true owned={{}} stop=nil local packet={packet}
local blob=packet[1][{}] packet[1][{}]=string.sub(blob,1,#blob-1)..(string.sub(blob,-1)=='!' and '#' or '!')
local read=({})(packet) local ok,reason=pcall(read,ctx,{id},{{}},7)
assert(not ok and reason=='LUARIS_VM_RECORD')
for i=1,3 do assert(owned[i]==nil or next(owned[i])==nil,'published unauthenticated rows') end
return true"#,context(),page+1,factory(layout),page+1,page+1,factory(layout));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{codec}/{lua51}");}
    }
    }
}

#[test]
fn grouped_columns_restore_original_order_widths_and_full_signed_delta_range() {
    let words=(0..1025).map(|i|(0..i%19+1).map(|j|match j {
        0=>(i%4)as i64*17-13,
        1=>if (i/76)%2==0 {-1_073_741_823}else{1_073_741_823},
        _=>i as i64*13-j as i64*31,
    }).collect::<Vec<_>>()).collect::<Vec<_>>();
    for seed in [1,73,991] {
        let starts=(0..words.len()).step_by(super::compact::PAGE).collect();
        let plan=super::grouped::plan(&words,starts).unwrap();
        let packet=super::admission::packet_from_plan(&words,seed,true,None,"",&plan).unwrap();
        for layout in [Layout::Rows,Layout::Columns] {
            let source=format!(r#"{} local packet={packet} assert(string.byte(packet[1][1],11)==37)
local read=({})(packet) local scratch={{}}
for id=1025,1,-1 do
 assert(read(ctx,id,scratch,id)) local i=id-1 assert(scratch.n==i%19+1)
 for j=1,scratch.n do
  local value=i*13-(j-1)*31
  if j==1 then value=i%4*17-13 elseif j==2 then value=math.floor(i/76)%2==0 and -1073741823 or 1073741823 end
  assert(scratch[j]==value,id..'/'..j)
 end
end
assert(next(packet[1])==nil)
return true"#,context(),factory(layout));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{seed}/{lua51}");}
        }
    }
}

#[test]
fn grouped_headers_duplicates_word_limits_and_trailing_tokens_fail_before_publication() {
    let records=vec![vec![7,8],vec![7,9],vec![8,10]];
    let valid=vec![2,2,2,0,1,1,2,2,14,0,16,2,16,20];
    let mut cases=Vec::new();
    for (index,value) in [(0,0),(0,4),(1,0),(1,4),(2,0),(2,7),(4,0),(7,0),(6,1)] {
        let mut raw=valid.clone();raw[index]=value;cases.push(raw);
    }
    let mut trailing=valid.clone();trailing.push(0);cases.push(trailing);
    let mut overflow=valid.clone();overflow.splice(8..9,[255,255,255,255,15]);cases.push(overflow);
    for raw in cases {for compressed in [false,true] {
        let bytes=if compressed {let encoded=crate::lzma::compress(&raw).unwrap();let mut bytes=(encoded.len()as u32).to_le_bytes().to_vec();bytes.extend(encoded);bytes}else{raw.clone()};
        let plan=super::compact::Plan {order:None,starts:vec![0],dictionary:vec![],offsets:vec![0,bytes.len()],bytes,
            lengths:None,integers:None,lz:vec![false],lzma:vec![compressed],grouped:true,decoded_lengths:vec![raw.len()]};
        let packet=super::admission::packet_from_plan(&records,73,true,None,"",&plan).unwrap();
        for layout in [Layout::Rows,Layout::Columns] {
            let source=format!(r#"{} local read=({})({packet}) local ok,reason=pcall(read,ctx,1,{{}},7)
assert(not ok and reason=='LUARIS_VM_RECORD')
for i=1,3 do assert(owned[i]==nil or next(owned[i])==nil,'published unauthenticated rows') end
return true"#,context(),factory(layout));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }
}}

#[test]
fn bounded_pages_preserve_every_word_at_row_and_word_boundaries() {
    let mut rng=crate::rng::Rng::new(771);
    for words in [
        (0..8193).map(|i|vec![i%17,i*13-4000,0,-1,123456789,123456789]).collect::<Vec<_>>(),
        (0..515).map(|i|(0..if i%3==0 {257}else{127}).map(|j|{
            if j%7==0 {(rng.next()%2_147_483_647) as i64/2}else{(i+j)as i64%19-9}
        }).collect()).collect(),
    ] {
        let packet=super::admission::packet(&words,73,true).unwrap().unwrap();
        let expected=words.iter().map(|row|format!("{{{}}}",row.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",");
        for layout in [Layout::Rows,Layout::Columns] {
            let source=format!(r#"{} local expected={{{expected}}} local packet={packet}
local read=({})(packet) local scratch={{}}
for id=#expected,1,-1 do
 assert(read(ctx,id,scratch,id)) assert(scratch.n==#expected[id])
 for j=1,scratch.n do assert(scratch[j]==expected[id][j],id..'/'..j) end
end
assert(next(packet[1])==nil)
local tables=#owned
for _,id in ipairs({{1,63,64,65,511,512,513,4095,4096,4097,#expected}}) do if id<=#expected then assert(read(ctx,id,scratch,id+1)) end end
assert(#owned==tables) return true"#,context(),factory(layout));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }
}

#[test]
fn authenticated_transport_cannot_expand_the_decoded_row_window() {
    assert_eq!(super::compact::PAGE,64);
    let records=vec![vec![7,8,9];65];
    // A correctly authenticated oversized page must still fail the admission bound.
    let plan=super::grouped::plan(&records,vec![0]).unwrap();
    let packet=super::admission::packet_from_plan(&records,73,true,None,"",&plan).unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{} local read=({})({packet}) local scratch={{}}
local ok,reason=pcall(read,ctx,1,scratch,7)
assert(not ok and reason=='LUARIS_VM_RECORD' and next(scratch)==nil)
return true"#,context(),factory(layout));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn authenticated_admission_rejects_tampering_before_publishing_instructions() {
    let packet=super::admission::packet(&vec![vec![0,17,-19,12345,12345];257],73,true).unwrap().unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{}
local function corrupt(text) return (string.sub(text,1,1)=='!' and '#' or '!')..string.sub(text,2) end
local edits={{
 function(p) p[1][1]=corrupt(p[1][1]) end,
 function(p) p[2][1]=corrupt(p[2][1]) end,
 function(p) p[12]=corrupt(p[12]) end,
 function(p) p[13]=corrupt(p[13]) end,
 function(p) p[14]=corrupt(p[14]) end,
 function(p) p[11]=p[11]+1 end,
 function(p) p[4]=p[4]+1 end,
 function(p) p[3]=false end,
 function(p) p[5]='1' end,
 function(p) p[6]=0/0 end,
 function(p) p[7]=0 end,
 function(p) p[15]=corrupt(p[15]) end,
 function(p) p[15]=3 end,
 function(p) p[15]=false end
}}
for at,edit in ipairs(edits) do
 alive=true owned={{}} local packet={packet} edit(packet) local read=({})(packet)
 local ok,reason=pcall(read,ctx,1,{{}},7) assert(not ok and reason=='LUARIS_VM_RECORD',at..': '..tostring(reason))
 for i=1,3 do assert(owned[i]==nil or next(owned[i])==nil,'published unauthenticated instructions') end
end return true"#,context(),factory(layout));
        for lua51 in [false,true] { assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}"); }
    }
}

#[test]
fn authenticated_admission_callback_revocation_never_repopulates_owned_state() {
    let mut rng=crate::rng::Rng::new(901);
    let random=(0..193).map(|_|(0..16).map(|_|(rng.next()%1_073_741_823) as i64).collect::<Vec<_>>()).collect::<Vec<_>>();
    for range in [false,true] { for words in [vec![vec![0,17,-19,12345,12345];257],random.clone()] {
    let packet=if words==random {
        let plan=ordinary_integer_plan(&words,73);
        super::admission::packet_from_plan(&words,73,true,None,"",&plan).unwrap()
    }else{super::admission::packet(&words,73,true).unwrap().unwrap()};
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{}
local originalByte,originalType=ctx.byte,ctx.type
local byteCalls,typeCalls,afterDenial=0,0,0 local stopKind,stopAt local stages={{}}
local function purge() alive=false for _,value in ipairs(owned) do for key in pairs(value) do value[key]=nil end end end
ctx.byte=function(text,index,finish)
 if not alive then afterDenial=afterDenial+1 end
 assert(alive,'BYTE_AFTER_DENIAL') byteCalls=byteCalls+1
 local key=#text if not stages[key] then stages[key]=byteCalls end
 local a,b,c,d,e=originalByte(text,index,finish) if stopKind=='byte' and byteCalls==stopAt then purge() end
 if {range} then return a,b,c,d,e end return a
end
ctx.type=function(value)
 if not alive then afterDenial=afterDenial+1 end
 assert(alive,'TYPE_AFTER_DENIAL') typeCalls=typeCalls+1 local result=originalType(value)
 if stopKind=='type' and typeCalls==stopAt then purge() end return result
end
local function prepare()
 alive=true owned={{}} byteCalls,typeCalls,afterDenial=0,0,0 stopKind=nil
 local packet={packet} local read=({})(packet) local scratch=ctx.own({{}}) return read,scratch
end
local read,scratch=prepare() assert(read(ctx,1,scratch,7))
local maxima={{byteCalls,typeCalls}}
for index,kind in ipairs({{'byte','type'}}) do
 local cuts={{1,2,5,10,maxima[index]-1,maxima[index]}}
 for at=1,32 do cuts[#cuts+1]=at end
 for part=1,16 do cuts[#cuts+1]=math.floor(maxima[index]*part/17)+1 end
 if kind=='byte' then for _,at in pairs(stages) do cuts[#cuts+1]=at cuts[#cuts+1]=at+1 end end
 for _,at in ipairs(cuts) do
  local read,scratch=prepare() stopKind,stopAt=kind,at
  local ok,allowed=pcall(read,ctx,1,scratch,7) assert(ok and allowed==false,kind..' cutoff '..at..': '..tostring(allowed))
  assert(afterDenial==0,'callback after denial')
  for _,value in ipairs(owned) do assert(next(value)==nil,'republished owned state') end
 end
end return true"#,context(),factory(layout));
        for lua51 in [false,true] { assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}"); }
    }
    }}
}

#[test]
fn authenticated_page_prefetch_keeps_unused_rows_independently_authenticated() {
    let packet=super::admission::packet(&vec![vec![7,-8,9];257],73,true).unwrap().unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let edit=match layout {Layout::Rows=>"owned[1][2][2]=owned[1][2][2]+1",Layout::Columns=>"owned[1][2][2]=owned[1][2][2]+1"};
        let source=format!(r#"{} local packet={packet} local read=({})(packet) local scratch={{}}
assert(read(ctx,1,scratch,7)) assert(packet[1][1]==nil and owned[2][2]~=nil)
local nonce,tag=owned[2][2],owned[3][2] {edit}
local ok,reason=pcall(read,ctx,2,scratch,9) assert(not ok and reason=='LUARIS_VM_RECORD',tostring(reason))
assert(owned[2][2]==nonce and owned[3][2]==tag) return true"#,context(),factory(layout));
        for lua51 in [false,true] { assert_eq!(execute(&source,lua51),execute("return true",lua51)); }
    }
}

#[test]
fn final_sealed_page_proof_rejects_retained_words_at_digest_and_row_allocation_callbacks() {
    let packet=super::admission::packet(&vec![vec![7,-8,9];257],73,true).unwrap().unwrap();
    for layout in [Layout::Rows,Layout::Columns] {for callback in ["byte","type","own"] {for checked in [false,true] {
        let mut make=factory(layout);
        if !checked {
            let original="if not finish(finalWord) then return false end";
            assert!(make.contains(original));
            make=make.replace(original,"if false then return false end");
        }
        let source=format!(r#"{} local packet={packet} local callback='{callback}'
local originalByte,originalType,originalOwn=ctx.byte,ctx.type,ctx.own
local changed,canonical,held=false,false,nil
local function decoded()
 for _,value in ipairs(owned) do
  if #value==192 and value[1]==14 and value[2]==15 and value[3]==18 and value[7]==14 then return value end
 end
end
local function mutate()
 if changed then return end local words=decoded()
 if words then words[7]=16 held=words changed=true end
end
ctx.byte=function(text,...)
 local a,b,c,d,e=originalByte(text,...)
 if text==packet[2][1] and decoded() then canonical=true if callback=='byte' then mutate() end end
 return a,b,c,d,e
end
ctx.type=function(value)
 local kind=originalType(value)
 if callback=='type' and canonical then mutate() end return kind
end
ctx.own=function(value)
 local result=originalOwn(value)
 if callback=='own' and owned[2] and owned[2][1] and not owned[2][3] then mutate() end
 return result
end
local read=({make})(packet) local scratch={{}}
local ok,result=pcall(read,ctx,1,scratch,7)
assert(changed and alive and held and next(held)==nil,'did not exercise retained decoded words')
if {checked} then
 assert(not ok and result=='LUARIS_VM_RECORD',tostring(result))
 assert(packet[1][1]~=nil and next(scratch)==nil,'unverified page was published')
 for _,id in ipairs({{1,3,65}}) do
  local success,reason=pcall(read,ctx,id,{{}},9)
  assert(not success and reason=='LUARIS_VM_RECORD','caught proof failure unlocked partially sealed rows')
 end
else
 assert(ok and result and read(ctx,3,scratch,9) and scratch[1]==8,'negative control missed stale canonical proof')
end return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"columns={}/{callback}/{checked}/{lua51}",matches!(layout,Layout::Columns));}
    }}}
}

#[test]
fn caught_page_reentry_poisoning_stops_partial_rows_without_revoking_the_outer_context() {
    let packet=super::admission::packet(&vec![vec![7,-8,9];257],73,true).unwrap().unwrap();
    for layout in [Layout::Rows,Layout::Columns] {for callback in ["byte","type","own"] {
        let source=format!(r#"{} local packet={packet} local callback='{callback}' local read
local originalByte,originalType,originalOwn=ctx.byte,ctx.type,ctx.own
local entered,canonical,after=false,false,0 local held
local function decoded()
 for _,value in ipairs(owned) do
  if #value==192 and value[1]==14 and value[2]==15 and value[3]==18 then return value end
 end
end
local function enter()
 if entered then return end local words=decoded() if not words then return end
 entered=true held=words
 local ok,reason=pcall(read,ctx,1,{{}},9)
 assert(not ok and reason=='LUARIS_VM_RECORD' and alive,'reentry did not fail independently')
end
ctx.byte=function(text,...)
 if entered then after=after+1 end
 local a,b,c,d,e=originalByte(text,...)
 if text==packet[2][1] and decoded() then canonical=true if callback=='byte' then enter() end end
 return a,b,c,d,e
end
ctx.type=function(value)
 if entered then after=after+1 end local kind=originalType(value)
 if callback=='type' and canonical then enter() end return kind
end
ctx.own=function(value)
 if entered then after=after+1 end local result=originalOwn(value)
 if callback=='own' and owned[2] and owned[2][1] then enter() end return result
end
read=({})(packet) local scratch={{}}
local ok,result=pcall(read,ctx,1,scratch,7)
assert(ok and result==false and entered and alive and after==0 and next(scratch)==nil)
if callback=='own' then assert(next(held)==nil,'retained words after caught sealing reentry') end
for _,id in ipairs({{1,3,65}}) do
 local success,reason=pcall(read,ctx,id,{{}},11)
 assert(not success and reason=='LUARIS_VM_RECORD' and after==0,'partially admitted reader recovered after reentry')
end return true"#,context(),factory(layout));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"columns={}/{callback}/{lua51}",matches!(layout,Layout::Columns));}
    }}
}

#[test]
fn register_bootstrap_final_proof_rejects_retained_words_and_clears_representative_lifts() {
    let rows=vec![vec![17,-1,9,5,0,3];129];
    let packet=super::bootstrap_packet(&rows,73,17).unwrap().unwrap();
    for callback in ["byte","type"] {
        let source=format!(r#"local owned={{}} local packet={packet} local callback='{callback}'
local string=setmetatable({{}},{{__index=string}}) local type=type
local originalByte,originalType=string.byte,type
local canonical,changed,heldWords,heldQuotients=false,false,nil,nil
local function decoded()
 for value in next,owned do
  if #value==384 and value[1]==34 and value[2]==1 and value[3]==18 and value[13]==34 then return value end
 end
end
local function mutate()
 if changed then return end local words=decoded()
 if words then words[13]=36 heldWords=words changed=true end
end
string.byte=function(text,...)
 local a,b,c,d,e=originalByte(text,...)
 if text==packet[2][1] and decoded() then canonical=true if callback=='byte' then mutate() end end
 return a,b,c,d,e
end
type=function(value)
 local kind=originalType(value)
 if callback=='type' and canonical then mutate() end
 if changed and not heldQuotients then
  for candidate in next,owned do
   if #candidate==384 and candidate[1]==0 and candidate[2]==-1 and candidate[3]==0 then heldQuotients=candidate break end
  end
 end return kind
end
{}
local ok,reason=pcall(codec[8],packet,17,29,owned,function()return true end,1)
string.byte=originalByte type=originalType
assert(changed and heldWords and next(heldWords)==nil,'missing retained-word mutation')
assert(heldQuotients and next(heldQuotients)==nil,'retained original representatives after proof failure')
assert(not ok and reason=='LUARIS_VM_RECORD' and packet[1][1]~=nil,tostring(reason))
return true"#,crate::vm_codec::runtime("codec","error",73));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{callback}/{lua51}");}
    }
}

#[test]
fn register_bootstrap_reuses_one_cleared_representative_bank_across_pages() {
    let rows=vec![vec![17,-1,9,5,0,3];129];
    let packet=super::bootstrap_packet(&rows,73,17).unwrap().unwrap();
    let source=format!(r#"local allocations={{}}
local owned=setmetatable({{}},{{__newindex=function(t,object,value)
 rawset(t,object,value) allocations[#allocations+1]=object
end}})
local packet={packet} local pageCount=#packet[1] assert(pageCount==3)
local string=setmetatable({{}},{{__index=string}}) local type=type
local originalByte,originalType=string.byte,type
local heldBank,observedPage,verifiedPage,pages=nil,0,0,0
string.byte=function(text,...)
 for page=1,pageCount do
  if text==packet[1][page] then
   observedPage=page
   if heldBank then assert(next(heldBank)==nil,'representatives retained between pages') end
  end
 end
 return originalByte(text,...)
end
type=function(value)
 local kind=originalType(value)
 if observedPage~=verifiedPage then
  for candidate in next,owned do
   if (#candidate==384 or #candidate==6) and candidate[1]==0 and candidate[2]==-1 and candidate[3]==0 then
    assert(heldBank==nil or heldBank==candidate,'allocated another representative bank')
    heldBank=candidate verifiedPage=observedPage pages=pages+1 break
   end
  end
 end return kind
end
{}
local records=codec[8](packet,17,29,owned,function()return true end,1)
assert(records and pages==pageCount and heldBank and next(heldBank)==nil)
local registrations=0 for _,object in ipairs(allocations) do if object==heldBank then registrations=registrations+1 end end
assert(registrations==1,'representative bank ownership grew with page count') return true"#,crate::vm_codec::runtime("codec","error",73));
    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}");}
}

#[test]
fn authenticated_buffer_word_callbacks_stop_before_another_observation() {
    let packet=super::admission::packet(&vec![vec![7,-8,9,12345];257],73,true).unwrap().unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{} local env=getfenv(0) local originalBuffer=buffer
local calls,after,stopKind,stopAt,invalid local originalByte=string.byte
local function purge() alive=false for _,t in ipairs(owned) do for k in pairs(t) do t[k]=nil end end end
local function observe(kind)
 if not alive then after=after+1 error('BUFFER_AFTER_DENIAL',0) end
 calls[kind]=calls[kind]+1 if stopKind==kind and calls[kind]==stopAt then purge() end
end
local from=function(text) observe('from') return text end
local readWord=function(text,offset)
 observe('read') if invalid~=nil then return invalid end
 local a,b,c,d=originalByte(text,offset+1,offset+4) return a+b*256+c*65536+d*16777216
end
env.buffer=setmetatable({{}},{{__index=function(_,key) observe('lookup') if key=='fromstring' then return from elseif key=='readu32' then return readWord end end}})
local function prepare()
 alive=true owned={{}} calls={{lookup=0,from=0,read=0}} after=0 stopKind=nil invalid=nil
 return ({})({packet}),{{}}
end
local read,scratch=prepare() assert(read(ctx,1,scratch,7)) local maxima=calls
for _,kind in ipairs({{'lookup','from','read'}}) do
 assert(maxima[kind]>0,'native word path was not exercised')
 for _,at in ipairs({{1,2,math.max(1,math.floor(maxima[kind]/2)),maxima[kind]}}) do
  if at<=maxima[kind] then
   local read,scratch=prepare() stopKind,stopAt=kind,at
   local ok,result=pcall(read,ctx,1,scratch,7) assert(ok and result==false and after==0,kind..'/'..at..': '..tostring(result))
   assert(next(scratch)==nil) for _,t in ipairs(owned) do assert(next(t)==nil,'republished after buffer denial') end
  end
 end
end
for _,bad in ipairs({{false,'1',-1,0.5,4294967296,0/0}}) do
 local read,scratch=prepare() invalid=bad
 local ok,e=pcall(read,ctx,1,scratch,7) assert(not ok and e=='LUARIS_VM_RECORD')
 for i=1,4 do assert(owned[i]==nil or next(owned[i])==nil) end
end
env.buffer=originalBuffer return true"#,context(),factory(layout));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn authenticated_pages_preserve_wide_random_words_without_lz_matches() {
    for seed in [73,991] {
        let mut rng=crate::rng::Rng::new(seed);
        let words=(0..257).map(|i|(0..1+i%32).map(|_|(rng.next()%65536)as i64-32768).collect::<Vec<_>>()).collect::<Vec<_>>();
        let plan=super::compact::page_plan(&words,seed).unwrap();
        assert!(plan.lz.contains(&false) && plan.lengths.is_some());
        let packet=super::admission::packet(&words,seed,true).unwrap().unwrap();
        let expected=words.iter().map(|row|format!("{{{}}}",row.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",");
        for layout in [Layout::Rows,Layout::Columns] {
            let source=format!("{} local expected={{{expected}}} local read=({})({packet}) local scratch={{}} for pass=1,2 do for id=#expected,1,-1 do assert(read(ctx,id,scratch,pass)) assert(scratch.n==#expected[id]) for j=1,scratch.n do assert(scratch[j]==expected[id][j],id..'/'..j) end end end return true",context(),factory(layout));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }
    assert!(super::admission::packet(&[vec![0;super::compact::WIDE_WORDS+1]],73,false).unwrap().is_none());
}

#[test]
fn authenticated_integer_bits_and_recent_references_keep_exact_physical_words() {
    let mut rng=crate::rng::Rng::new(901);
    let words=(0..193).map(|_|{
        let n=(rng.next()%1_073_741_823) as i64;
        (0..160).map(|j|match j {0|1|3=>n,2=>-n,_ if j%3==0=>0,_=>(rng.next()%1_073_741_823) as i64}).collect::<Vec<_>>()
    }).collect::<Vec<_>>();
    let plan=ordinary_integer_plan(&words,73);
    assert!(plan.integers.is_some(),"exercise the bit decoder, not a favorable legacy fallback");
    let packet=super::admission::packet_from_plan(&words,73,true,None,"",&plan).unwrap();
    let expected=words.iter().map(|row|format!("{{{}}}",row.iter().map(i64::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",");
    for layout in [Layout::Rows,Layout::Columns] {
        let source=format!(r#"{} local expected={{{expected}}} local packet={packet}
assert(#packet[16]==40 and string.byte(packet[1][1],11)==35)
local read=({})(packet) local scratch={{}}
for id=#expected,1,-1 do assert(read(ctx,id,scratch,id)) for j=1,#expected[id] do assert(scratch[j]==expected[id][j]) end end
local tables=#owned for id=1,#expected do assert(read(ctx,id,scratch,id+1)) end assert(#owned==tables)
for field=13,16 do
 alive=true owned={{}} local p={packet}
 local text=p[field] p[field]=(string.sub(text,1,1)=='!' and '#' or '!')..string.sub(text,2)
 local r=({})(p) local ok,e=pcall(r,ctx,1,{{}},7) assert(not ok and e=='LUARIS_VM_RECORD')
 for i=1,3 do assert(owned[i]==nil or next(owned[i])==nil) end
end return true"#,context(),factory(layout),factory(layout));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn authenticated_single_wide_record_does_not_disable_other_page_compression() {
    let words = vec![vec![7], vec![-17; 95224], vec![19]];
    let packet = super::admission::packet(&words, 73, true).unwrap().expect("a wide logical record has its own bounded page");
    for layout in [Layout::Rows, Layout::Columns] {
        let source = format!(r#"{} local packet={packet} assert(#packet[1]==3)
local read=({})(packet) local scratch={{}}
assert(read(ctx,2,scratch,7) and scratch.n==95224 and scratch[1]==-17 and scratch[95224]==-17)
assert(packet[1][1]~=nil and packet[1][2]==nil and packet[1][3]~=nil)
assert(read(ctx,1,scratch,9) and scratch.n==1 and scratch[1]==7 and scratch[95224]==nil)
assert(read(ctx,3,scratch,11) and scratch.n==1 and scratch[1]==19)
assert(read(ctx,2,scratch,13) and scratch.n==95224 and scratch[95224]==-17)
assert(next(packet[1])==nil) return true"#, context(), factory(layout));
        for lua51 in [false, true] {assert_eq!(execute(&source, lua51), execute("return true", lua51));}
    }
}

#[test]
fn every_byte_and_type_callback_cutoff_stops_before_another_callback_or_publication() {
    for layout in [Layout::Rows,Layout::Columns] {for packed in [false,true] {for intense in [false,true] {for warmed in [false,true] {
        let words=vec![vec![7,-8,9];if packed {257}else{1}];
        let packet=packet_configured(&words,73,intense).unwrap();let make=factory(layout);
        let source=format!(r#"{}
local function create() return ({make})({packet}) end
local originalByte,originalType=ctx.byte,ctx.type
local byteCalls,typeCalls=0,0 local stopKind,stopAt
local function purge()
 alive=false for _,object in ipairs(owned) do for key in pairs(object) do object[key]=nil end end
end
ctx.byte=function(...)
 assert(alive,'BYTE_AFTER_DENIAL') local value=originalByte(...) byteCalls=byteCalls+1
 if stopKind=='byte' and byteCalls==stopAt then purge() end return value
end
ctx.type=function(value)
 assert(alive,'TYPE_AFTER_DENIAL') local kind=originalType(value) typeCalls=typeCalls+1
 if stopKind=='type' and typeCalls==stopAt then purge() end return kind
end
local function prepare()
 alive=true owned={{}} byteCalls,typeCalls=0,0 stopKind=nil
 local read=create() local scratch=ctx.own({{}})
 if {warmed} then assert(read(ctx,1,scratch,1)) byteCalls,typeCalls=0,0 end
 return read,scratch
end
local read,scratch=prepare() assert(read(ctx,1,scratch,7))
local byteMaximum,typeMaximum=byteCalls,typeCalls
for _,kind in ipairs({{'byte','type'}}) do
 local maximum=kind=='byte' and byteMaximum or typeMaximum
 for at=1,maximum do
  local read,scratch=prepare() stopKind,stopAt=kind,at
  local ok,allowed=pcall(read,ctx,1,scratch,7)
  assert(ok and allowed==false,kind..' cutoff '..at..': '..tostring(allowed))
  assert(next(scratch)==nil)
  for _,object in ipairs(owned) do assert(next(object)==nil,'republished state') end
 end
end return true"#,context());
        for lua51 in [false,true] {
            assert_eq!(execute(&source,lua51),execute("return true",lua51),"{packed}/{intense}/{warmed}/{lua51}");
        }
    }}}}
}

#[test]
fn bootstrap_bytes_are_typed_integral_and_bounded_before_arithmetic() {
    let reader=reader(&[vec![7,-8,9]],73,Layout::Rows).unwrap();
    for value in ["'60'","false","80.5","0/0","math.huge","setmetatable({},{__lt=trap,__add=trap,__sub=trap,__mul=trap,__mod=trap})"] {
        let source=format!(r#"{}
local arithmetic=0 local function trap() arithmetic=arithmetic+1 error('BYTE_ARITHMETIC',0) end
local original=ctx.byte local invalid={value}
local maximum=0 ctx.byte=function(...) maximum=maximum+1 return original(...) end
local healthy={reader} assert(healthy(ctx,1,{{}},7))
for at=1,maximum do
 local calls=0 ctx.byte=function(...) calls=calls+1 if calls==at then return invalid end return original(...) end
 local read={reader} local ok,reason=pcall(read,ctx,1,{{}},7)
 assert(not ok and reason=='LUARIS_VM_RECORD',tostring(reason)) assert(arithmetic==0)
end return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{value}/{lua51}");}
    }
}

#[test]
fn batched_bootstrap_digits_validate_each_return_before_arithmetic() {
    for value in ["'60'","false","80.5","0/0","math.huge","setmetatable({},{__lt=trap,__add=trap,__sub=trap,__mul=trap,__mod=trap})"] {
        let source=format!(r#"{} {FIELD_SOURCE}
local arithmetic=0 local function trap() arithmetic=arithmetic+1 error('BYTE_ARITHMETIC',0) end
local invalid={value}
for at=1,5 do
 ctx.byte=function() local a,b,c,d,e=65,66,67,68,69
  if at==1 then a=invalid elseif at==2 then b=invalid elseif at==3 then c=invalid elseif at==4 then d=invalid else e=invalid end
  return a,b,c,d,e
 end
 local ok,e=pcall(field,ctx,'ABCDE',1,5)
 assert(not ok and e=='LUARIS_VM_RECORD',tostring(e)) assert(arithmetic==0)
end return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn large_straight_line_programs_roundtrip_every_vm_with_paged_records() {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
    use luaris_ast::Transform;
    let mut source="local n=7 local values={} ".to_owned();
    for index in 1..=128 {source.push_str(&format!("values[{index}]=n+{index} "));}
    source.push_str("return values[1],values[127],values[128]");
    for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl,VmImplementation::Mixed] {
        for lua51 in [false,true] {
            let output=luaris_ast::print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(luaris_ast::parse(&source).unwrap()));
            assert_eq!(execute(&output,lua51),execute(&source,lua51),"{implementation:?}/{lua51}");
        }
    }
}

#[test]
fn paged_bootstrap_preserves_words_rekeys_and_retires_complete_pages() {
    for count in [255,256,257,512] {
        let words=(1..=count).map(|id| (1..=if id==127 {257}else{id%7+1}).map(|j|id as i64*13-j as i64*37).collect::<Vec<_>>()).collect::<Vec<_>>();
        for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {
            let packet=packet_configured(&words,73,intense).unwrap();let make=factory(layout);
            let source=format!(r#"{} local packet={packet} local read=({make})(packet) local scratch={{}}
assert((packet[9]==true)==({count}>=256))
if packet[9] then assert(type(packet[2])=='string' and #packet[2]=={count}*5 and #packet[1]==math.ceil({count}/256)) end
for id={count},1,-1 do
 assert(read(ctx,id,scratch,id*31)) local width=id==127 and 257 or id%7+1 assert(scratch.n==width)
 for j=1,width do assert(scratch[j]==id*13-j*37) end
end
assert(next(packet[1])==nil) local tables=#owned
for pass=1,4 do for id=1,{count} do
 assert(read(ctx,id,scratch,pass*17)) local width=id==127 and 257 or id%7+1
 assert(scratch.n==width and scratch[1]==id*13-37 and scratch[width]==id*13-width*37 and scratch[width+1]==nil)
end end assert(#owned==tables) return true"#,context());
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{count}/{lua51}/{intense}");}
        }}
    }
}

#[test]
fn malformed_paged_headers_payloads_and_first_read_bindings_are_rejected() {
    let words=vec![vec![7,-8,9];257];
    let packet=packet(&words,73).unwrap();let replacement=packet_configured(&vec![vec![41,42,43];257],991,false).unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let make=factory(layout);
        for mutation in [
            "packet[2]=string.sub(packet[2],2)",
            "packet[2]='!!!!!'..string.sub(packet[2],6)",
            "packet[2]=string.sub(packet[2],1,5)..'!!!!!'..string.sub(packet[2],11)",
            "packet[2]=string.sub(packet[2],1,5)..string.sub(packet[2],1,5)..string.sub(packet[2],11)",
            "packet[1][1]=string.sub(packet[1][1],1,12)",
            "packet[1][1]=' '..string.sub(packet[1][1],2)",
            "packet[1][1]=replacement[1][1]",
            "packet[8]=string.rep('!',#packet[8])",
        ] {
            let source=format!("{} local packet={packet} local replacement={replacement} {mutation} local read=({make})(packet) local scratch={{}} local ok,reason=pcall(read,ctx,1,scratch,7) assert(not ok and reason=='LUARIS_VM_RECORD') assert(owned[2][1]==nil and owned[3][1]==nil and owned[4][1]==nil) return true",context());
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{mutation}/{lua51}");}
        }
    }
}

#[test]
fn compact_record_index_saves_space_without_changing_packet_words() {
    let count = 512;
    let mut rng = crate::rng::Rng::new(117);
    let words = (0..count)
        .map(|i| (0..1 + i % 17).map(|_| (rng.next() % 1_000_000_000) as i64).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let compact = packet_legacy_configured(&words, 73, true).unwrap();
    let mut old_index = Vec::new();
    let mut offset = 1;
    for (id, row) in words.iter().enumerate() {
        if id % BOOT_PAGE_RECORDS == 0 {
            offset = 1;
        }
        append_radix85(offset, 5, &mut old_index).unwrap();
        append_radix85(row.len() as u64, 5, &mut old_index).unwrap();
        offset += (row.len() as u64 + 3) * 5;
    }
    let mut new_index = Vec::new();
    for fields in old_index.chunks_exact(10) {
        new_index.extend_from_slice(&fields[..5]);
    }
    let legacy = compact.replacen(&ascii_literal(&new_index), &ascii_literal(&old_index), 1);
    assert!(legacy.len() >= compact.len() + count * 5);
    println!(
        "512-record fallback: {} -> {} bytes with offsets only",
        legacy.len(),
        compact.len()
    );
    let source = format!(
        r#"{context}
local make={make}
for _, packet in ipairs({{{compact},{legacy}}}) do
 local read=make(packet) local scratch={{}}
 for id=1,{count} do assert(read(ctx,id,scratch,7)) assert(scratch.n==1+(id-1)%17) end
 assert(next(packet[1])==nil)
end return true"#,
        context = context(),
        make = factory(Layout::Rows)
    );
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return true", lua51));
    }
}

#[test]
fn reader_identity_diversifies_resident_cipher_without_changing_first_read() {
    let words = vec![7, -8, 9];
    let legacy = packet(std::slice::from_ref(&words), 73).unwrap();
    let paged = super::admission::packet(&vec![words; 70], 73, true).unwrap().unwrap();
    for (packet, layout) in [(legacy, Layout::Rows), (paged, Layout::Columns)] {
        let source = format!(
            r#"{context}
local nextIdentity=0
local function tostring(_)
 nextIdentity=nextIdentity+1
 if nextIdentity==3 then error('identity unavailable') end
 return nextIdentity==1 and 'reader a' or 'reader b'
end
local make={make}
local left,right=make({packet}),make({packet}) assert(nextIdentity==2)
local scratch={{}}
assert(left(ctx,1,scratch,7)) assert(scratch[1]==7 and scratch[2]==-8 and scratch[3]==9)
local old=owned[1][1][1] local generation=owned[2][1] local tag=owned[3][1]
owned={{}}
assert(right(ctx,1,scratch,7)) assert(scratch[1]==7 and scratch[2]==-8 and scratch[3]==9)
assert(owned[1][1][1]~=old and owned[2][1]~=generation and owned[3][1]~=tag)
owned[1][1][1]=old
local ok,reason=pcall(right,ctx,1,scratch,7)
assert(not ok and reason=='LUARIS_VM_RECORD')
assert(nextIdentity==2)
local fallback=make({packet})
assert(fallback(ctx,1,scratch,7)) assert(scratch[1]==7 and scratch[2]==-8 and scratch[3]==9)
assert(nextIdentity==3) return true"#,
            context = context(),
            make = factory(layout)
        );
        for lua51 in [false, true] {
            assert_eq!(execute(&source, lua51), execute("return true", lua51));
        }
    }
}

#[test]
fn paged_header_and_payload_denial_cannot_repopulate_owned_storage() {
    let packet=packet(&vec![vec![7,-8,9];257],73).unwrap();
    for layout in [Layout::Rows,Layout::Columns] {
        let make=factory(layout);
        let source=format!(r#"{}
local packet={packet} local original=ctx.byte
for _,at in ipairs({{1,5,6,10,11,15,16,20,21,30}}) do
 alive=true owned={{}} local scratch={{}} local calls=0
 ctx.byte=function(text,index)
  calls=calls+1 if calls==at then alive=false for _,value in ipairs(owned) do for key in pairs(value) do value[key]=nil end end for key in pairs(scratch) do scratch[key]=nil end end
  return original(text,index)
 end
 local read=({make})(packet) assert(read(ctx,1,scratch,7)==false)
 assert(next(scratch)==nil) for _,value in ipairs(owned) do assert(next(value)==nil) end
 assert(read(ctx,1,scratch,9)==false)
end
alive=true ctx.byte=original local scratch={{}} local read=({make})(packet)
assert(read(ctx,1,scratch,11) and scratch.n==3 and scratch[1]==7 and scratch[2]==-8 and scratch[3]==9) return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}

#[test]
fn issued_packet_data_avoids_repooling_while_customer_strings_stay_protected() {
    use luaris_ast::Transform;
    let customer="local customer='CUSTOMER_SECRET_0123456789' return customer";
    let _scope=luaris_ast::provenance::build_scope(customer);
    let packet=packet(&[vec![7;128]],73).unwrap();
    let source=format!("{} local packet={packet} local read={}(packet) local scratch={{}} assert(read(ctx,1,scratch,7)) assert(scratch.n==128 and scratch[128]==7) {customer}",context(),factory(Layout::Rows));
    let protected=crate::constant_array::ConstantArray::with_config(73,crate::constant_array::ConstantArrayConfig {
        strings_only:true,threshold:1.0,..Default::default()
    }).unwrap().apply(luaris_ast::parse(&source).unwrap());
    let output=luaris_ast::print(&protected);
    assert!(output.contains(&format!("local packet={packet}")),"sealed data must not acquire another constant reader");
    assert!(!output.contains("CUSTOMER_SECRET_0123456789"));
    for lua51 in [false,true] {
        assert_eq!(execute(&output,lua51),execute(&source,lua51));
    }
}

#[test]
fn lazy_records_preserve_signed_words_rekey_and_use_bounded_scratch() {
    let words = vec![
        vec![0, -1, 1, 1_000_000_000, -1_000_000_000, 77],
        vec![3, 4],
    ];
    for layout in [Layout::Rows, Layout::Columns] {
        for seed in [73, 991] {
            let reader = reader(&words, seed, layout).unwrap();
            let snapshot=match layout{Layout::Rows=>"copy(owned[1][1])" ,Layout::Columns=>"(function() local t={} for j,c in pairs(owned[1]) do t[j]=c[1] end return t end)()"};
            let changed = match layout {
                Layout::Rows => "owned[1][1][j]~=old[j]",
                Layout::Columns => "owned[1][j][1]~=old[j]",
            };
            let source=format!("{} local read={reader} local scratch={{}} assert(read(ctx,1,scratch,7)) assert(scratch.n==6 and scratch[1]==0 and scratch[2]==-1 and scratch[3]==1 and scratch[4]==1000000000 and scratch[5]==-1000000000 and scratch[6]==77) local old={snapshot} local before=#owned for i=1,50 do assert(read(ctx,1,scratch,i)) end assert(#owned==before) local changed=false for j=1,6 do if {changed} then changed=true end end assert(changed) assert(read(ctx,2,scratch,3)) assert(scratch.n==2 and scratch[1]==3 and scratch[2]==4 and scratch[3]==nil) return true",context());
            for lua51 in [false, true] {
                assert_eq!(execute(&source, lua51), execute("return true", lua51));
            }
        }
    }
}

#[test]
fn authenticated_width_growth_keeps_hot_storage_bounded() {
    let records=vec![vec![7],vec![-3,0,9],(0..257).map(|i|i*13-1000).collect(),vec![1,-1]];
    for layout in [Layout::Rows,Layout::Columns] {
        let reader=reader_configured(&records,73,layout,true).unwrap();
        let source=format!("{} local read={reader} local scratch={{}} for id=1,4 do assert(read(ctx,id,scratch,id)) end local tables=#owned for iteration=1,100 do assert(read(ctx,3,scratch,iteration)) assert(scratch.n==257 and scratch[1]==-1000 and scratch[257]==2328) assert(read(ctx,1,scratch,iteration)) assert(scratch.n==1 and scratch[1]==7 and scratch[2]==nil) end assert(#owned==tables) return true",context());
        for lua51 in [false,true] {
            assert_eq!(execute(&source,lua51),execute("return true",lua51));
        }
    }
}

#[test]
fn invalid_hot_authentication_never_mutates_retained_cipher_or_generation() {
    for layout in [Layout::Rows,Layout::Columns] {
        let reader=reader(&[vec![7,-8,9]],73,layout).unwrap();
        let modify=match layout {Layout::Rows=>"owned[1][1][2]=owned[1][1][2]+1",Layout::Columns=>"owned[1][2][1]=owned[1][2][1]+1"};
        let snapshot=match layout {Layout::Rows=>"copy(owned[1][1])",Layout::Columns=>"(function() local out={} for j,row in pairs(owned[1]) do out[j]=row[1] end return out end)()"};
        let unchanged=match layout {Layout::Rows=>"for j,value in pairs(before) do assert(owned[1][1][j]==value) end",Layout::Columns=>"for j,value in pairs(before) do assert(owned[1][j][1]==value) end"};
        let source=format!("{} local read={reader} local scratch={{}} assert(read(ctx,1,scratch,1)) {modify} local before={snapshot} local generation=owned[2][1] local tag=owned[3][1] local ok,reason=pcall(read,ctx,1,scratch,2) assert(not ok and reason=='LUARIS_VM_RECORD') {unchanged} assert(owned[2][1]==generation and owned[3][1]==tag) return true",context());
        for lua51 in [false,true] {
            assert_eq!(execute(&source,lua51),execute("return true",lua51));
        }
    }
}

#[test]
fn stale_and_transplanted_cipher_records_fail_without_private_generation_copy() {
    for layout in [Layout::Rows, Layout::Columns] {
        let reader = reader(&[vec![7, 8, 9], vec![7, 8, 9]], 73, layout).unwrap();
        let snapshot = match layout {
            Layout::Rows => "copy(owned[1][1])",
            Layout::Columns => {
                "(function() local t={} for j,c in pairs(owned[1]) do t[j]=c[1] end return t end)()"
            }
        };
        let restore = match layout {
            Layout::Rows => "owned[1][target]=copy(old)",
            Layout::Columns => "for j,value in pairs(old) do owned[1][j][target]=value end",
        };
        for target in [1, 2] {
            let source=format!("{} local read={reader} local scratch={{}} assert(read(ctx,1,scratch,1)) local old={snapshot} local oldtag=owned[3][1] assert(read(ctx,1,scratch,2)) assert(read(ctx,2,scratch,3)) local target={target} {restore} owned[3][target]=oldtag local ok,reason=pcall(read,ctx,target,scratch,4) assert(not ok and reason=='LUARIS_VM_RECORD') local fresh={reader} assert(fresh(ctx,1,scratch,5)) return scratch[1],scratch[2],scratch[3]",context());
            for lua51 in [false, true] {
                assert_eq!(execute(&source, lua51), execute("return 7,8,9", lua51));
            }
        }
    }
}

#[test]
fn stopped_reader_makes_no_cache_or_scratch_writes() {
    let reader = reader(&[vec![1, 2, 3]], 991, Layout::Rows).unwrap();
    let source=format!("{} local read={reader} local scratch={{17}} alive=false assert(read(ctx,1,scratch,1)==false and #owned==0 and scratch[1]==17) return true",context());
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return true", lua51));
    }
}

#[test]
fn overflowing_record_words_are_rejected_before_emission() {
    assert!(reader(&[vec![i64::MIN]], 1, Layout::Rows).is_err());
    assert!(reader(&[vec![i64::MAX]], 1, Layout::Rows).is_err());
    assert!(reader(&[], 1, Layout::Rows).is_err());
}

#[test]
fn printable_ciphertext_keeps_exact_bytes_without_decimal_escape_bloat() {
    let alphabet = (33..=117).collect::<Vec<u8>>();
    let compact = ascii_literal(&alphabet);
    let prior = crate::string_encrypt::lua_bytes(&alphabet);
    assert!(compact.len() * 3 < prior.len());
    for lua51 in [false, true] {
        assert_eq!(
            execute(&format!("return {compact}"), lua51),
            execute(&format!("return {prior}"), lua51)
        );
        let mut bytes = alphabet.repeat(128);
        bytes.extend_from_slice(b"]]===]=]tail]");
        let ciphertext = std::str::from_utf8(&bytes).unwrap();
        let quoted = crate::payload_pack::lua_string(ciphertext);
        let compact = ascii_literal(&bytes);
        assert!(compact.len() + 200 < quoted.len());
        assert_eq!(
            execute(&format!("return {compact}"), lua51),
            execute(&format!("return {quoted}"), lua51)
        );
    }
    let words = (0..200).map(|i| i * 177 - 73).collect::<Vec<i64>>();
    for lua51 in [false, true] {
        let packet = packet(&[words.clone()], 73).unwrap();
        let factory = factory(Layout::Columns);
        let source=format!("{} local make={factory} local a=make({packet}) local b=make({packet}) local scratch={{}} assert(a(ctx,1,scratch,1)) local first=scratch[200] assert(b(ctx,1,scratch,7)) return first,scratch[200],scratch.n",context());
        assert_eq!(
            execute(&source, lua51),
            execute("return 35150,35150,200", lua51)
        );
    }
}

#[test]
fn intense_read_witness_rejects_cipher_generation_and_tag_replay_together() {
    for layout in [Layout::Rows, Layout::Columns] {
        let reader = reader_configured(&[vec![7, 8, 9]], 73, layout, true).unwrap();
        let save=match layout{Layout::Rows=>"copy(owned[1][1])",Layout::Columns=>"(function() local out={} for j,c in pairs(owned[1]) do out[j]=c[1] end return out end)()"};
        let restore = match layout {
            Layout::Rows => "owned[1][1]=old",
            Layout::Columns => "for j,v in pairs(old) do owned[1][j][1]=v end",
        };
        let source=format!("{} local read={reader} local scratch={{}} assert(read(ctx,1,scratch,1)) local old={save} local generation=owned[2][1] local tag=owned[3][1] assert(read(ctx,1,scratch,2)) {restore} owned[2][1]=generation owned[3][1]=tag local ok,reason=pcall(read,ctx,1,scratch,3) return ok,reason",context());
        for lua51 in [false, true] {
            assert_eq!(
                execute(&source, lua51),
                execute("return false,'LUARIS_VM_WITNESS'", lua51)
            );
        }
    }
}

#[test]
fn bootstrap_byte_revocation_cannot_repopulate_purged_decoder_scratch() {
    let reader = reader(&[vec![7, 8, 9]], 73, Layout::Columns).unwrap();
    for stop_at in [1, 7] {
        let source=format!("{} local read={reader} local scratch=ctx.own({{}}) local calls=0 local byte=ctx.byte ctx.byte=function(...) local value=byte(...) calls=calls+1 if calls=={stop_at} then alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end end return value end local ok,allowed=pcall(read,ctx,1,scratch,7) assert(ok and allowed==false and next(scratch)==nil) return true",context());
        for lua51 in [false, true] {
            assert_eq!(execute(&source, lua51), execute("return true", lua51));
        }
    }
}

#[test]
fn cached_type_revocation_stops_before_cipher_lookup_or_plaintext_commit() {
    for layout in [Layout::Rows, Layout::Columns] {
        let reader = reader(&[vec![7, 8, 9]], 73, layout).unwrap();
        // Type calls validate record ID, flow, cached count and encoded word.
        for stop_at in [1, 2, 3, 4] {
            let source=format!("{} local read={reader} local scratch=ctx.own({{}}) assert(read(ctx,1,scratch,1)) local calls=0 local kind=ctx.type ctx.type=function(value) local result=kind(value) calls=calls+1 if calls=={stop_at} then alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end end return result end local ok,allowed=pcall(read,ctx,1,scratch,7) assert(ok and allowed==false and next(scratch)==nil) return true",context());
            for lua51 in [false, true] {
                assert_eq!(execute(&source, lua51), execute("return true", lua51));
            }
        }
    }
}

#[test]
fn bootstrap_row_replacement_cannot_change_the_first_decoded_program() {
    for layout in [Layout::Rows, Layout::Columns] {
        for intense in [false, true] {
            for forged in [vec![41, 42, 43], vec![41, 42]] {
                let authentic = packet_configured(&[vec![7, 8, 9]], 73, intense).unwrap();
                let replacement = packet_configured(&[forged], 991, intense).unwrap();
                let make = factory(layout);
                let source=format!("{} local packet={authentic} local replacement={replacement} packet[1][1]=replacement[1][1] local read=({make})(packet) local scratch={{}} local ok,reason=pcall(read,ctx,1,scratch,7) return ok,tostring(reason)",context());
                for lua51 in [false, true] {
                    assert_eq!(
                        execute(&source, lua51),
                        execute("return false,'LUARIS_VM_RECORD'", lua51)
                    );
                }
            }
        }
    }
}


#[test]
fn packed_tags_preserve_both_hash_components_exactly_in_lua_numbers() {
    assert!(HASH1 * HASH2 - 1 < 1u64 << 48);
    let words=vec![vec![-1_000_000_000,0,1_000_000_000,-1,1],vec![7]];
    let values=format!("{{{}}}",words.iter().map(|row|format!("{{{}}}",row.iter().map(ToString::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","));
    for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {for seed in [73,334462] {
        let packet=packet_configured(&words,seed,intense).unwrap();let factory=factory(layout);
        let source=format!(r#"{} local packet={packet} local values={values} local read=({factory})(packet) local scratch={{}}
for pass=1,4 do for id=1,2 do
 assert(read(ctx,id,scratch,pass*31+id))
 local first=(packet[5]+id*257)%16777213 local second=(packet[6]+id*263)%15485863
 for j,word in ipairs(values[id]) do
  assert(scratch[j]==word) local encoded=word>=0 and word*2 or -word*2-1
  first=(first*131+encoded+j)%16777213 second=(second*137+encoded+j*17)%15485863
 end
 local nonce=owned[2][id] local tag=owned[3][id]
 assert(type(tag)=='number' and tag%1==0 and tag>=0 and tag<281474976710656)
 assert(tag==((first+nonce*173)%16777213)*15485863+(second+nonce*179)%15485863)
end end return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }}}
}

#[test]
fn packed_tag_corruption_fails_without_changing_retained_state() {
    for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {
        let reader=reader_configured(&[vec![-7,8,-9]],73,layout,intense).unwrap();
        let source=format!(r#"{} local read={reader} local scratch={{}} assert(read(ctx,1,scratch,1))
local tag=owned[3][1] local nonce=owned[2][1]
for i=1,6 do
 local bad=({{tag+1,tag-1,'tag',true,false}})[i] owned[3][1]=bad
 local ok,reason=pcall(read,ctx,1,scratch,i+1)
 assert(not ok and reason=='LUARIS_VM_RECORD' and owned[2][1]==nonce and owned[3][1]==bad)
end
owned[3][1]=tag assert(read(ctx,1,scratch,17)) return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }}
}

fn packed_tag_owner_context() -> &'static str {
    r#"local owned={} local alive=true local scratch={} local checkHook
local function clear(t) for k in pairs(t) do t[k]=nil end end
local function purge() for _,t in ipairs(owned) do clear(t) end clear(scratch) end
local ctx={type=type,byte=string.byte,fail=function(message) error(message,0) end}
ctx.check=function() if checkHook then checkHook() end return alive end
ctx.own=function(t)
 assert(type(t)=='table')
 if not ctx.check() then clear(t) return t end
 owned[#owned+1]=t
 if not ctx.check() then clear(t) end
 return t
end
local function beforeTag()
 return scratch.n==3 and scratch[1]==-7 and scratch[2]==8 and scratch[3]==-9
  and owned[2] and owned[2][1]==nil and owned[3][1]==nil
end
"#
}

#[test]
fn packed_tag_first_read_preserves_owner_check_order_and_quiet_purge() {
    for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {for stop_at in 1..=3 {
        let reader=reader_configured(&[vec![-7,8,-9]],73,layout,intense).unwrap();
        let expected_checks=if stop_at==1 {2}else{stop_at.max(3)};
        let source=format!(r#"{} local read={reader} local reached=0
checkHook=function()
 if reached>0 or beforeTag() then reached=reached+1 if reached=={stop_at} then alive=false purge() end end
end
local ok,allowed=pcall(read,ctx,1,scratch,7)
assert(ok and allowed==false and reached=={expected_checks} and next(scratch)==nil)
for _,t in ipairs(owned) do assert(next(t)==nil) end
return true"#,packed_tag_owner_context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }}}
}

#[test]
fn packed_tag_owner_check_can_reenter_a_different_record_without_shared_tag_state() {
    for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {
        let reader=reader_configured(&[vec![-7,8,-9],vec![41,-42]],73,layout,intense).unwrap();
        let source=format!(r#"{} local read={reader} local entered=false local other={{}}
checkHook=function()
 if not entered and beforeTag() then
  entered=true assert(read(ctx,2,other,37)) assert(other.n==2 and other[1]==41 and other[2]==-42)
 end
end
assert(read(ctx,1,scratch,7) and entered)
checkHook=nil
assert(type(owned[3][1])=='number' and type(owned[3][2])=='number')
assert(read(ctx,1,scratch,11) and scratch[1]==-7 and scratch[3]==-9)
assert(read(ctx,2,other,13) and other[1]==41 and other[2]==-42)
local before=#owned for i=1,20 do assert(read(ctx,1,scratch,i)) assert(read(ctx,2,other,i)) end assert(#owned==before)
return true"#,packed_tag_owner_context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }}
}

#[test]
fn packed_tag_guard_specialization_stays_valid_and_observes_live_denial() {
    for layout in [Layout::Rows,Layout::Columns] {for intense in [false,true] {
        let factory=factory(layout);
        assert!(factory.contains("ctx.check()"));
        assert!(!factory.contains("__record_test_"));
        // Production replaces these calls with live boolean expressions before adding packet data.
        let factory=factory.replace("ctx.check()","((not __record_test_revoked and __record_test_context==__record_test_expected) or __record_test_guard())");
        let packet=packet_configured(&[vec![-7,8,-9]],73,intense).unwrap();
        let source=format!(r#"{}
local __record_test_revoked=false local __record_test_context,__record_test_expected=17,17 local __record_test_guard=function() return false end
local read=({factory})({packet}) local scratch={{}}
assert(read(ctx,1,scratch,7) and scratch[1]==-7 and scratch[3]==-9)
assert(read(ctx,1,scratch,11)) __record_test_context=18 assert(read(ctx,1,scratch,13)==false)
__record_test_context=__record_test_expected __record_test_revoked=true assert(read(ctx,1,scratch,17)==false)
return true"#,context());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }}
}
