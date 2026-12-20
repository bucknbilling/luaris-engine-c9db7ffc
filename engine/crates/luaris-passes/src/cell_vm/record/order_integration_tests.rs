use super::*;
use crate::onyx_vm::language::tests::execute;

// Exercise the production callers with a real authenticated, indexed packet;
// do not depend on the size selector choosing this transport for a small fixture.
fn indexed_packet(rows: &[Vec<i64>], key: Option<u64>, binding: &str) -> String {
    let labels = (0..rows.len()).map(|id| ((id * 7 + 2) % 5) as u32).collect::<Vec<_>>();
    let order = super::order::build(&labels).unwrap();
    assert!(order.rows.iter().enumerate().any(|(ordinal, &id)| ordinal != id));
    let transport = order.rows.iter().map(|&id| rows[id].clone()).collect::<Vec<_>>();
    let mut plan = super::grouped::plan(&transport, super::compact::page_starts(&transport)).unwrap();
    plan.order = Some(order);
    super::admission::packet_from_plan(rows, 73, true, key, binding, &plan).unwrap()
}

fn both(source: &str) {
    for lua51 in [false, true] {
        assert_eq!(execute(source, lua51), execute("return true", lua51), "Lua51={lua51}");
    }
}

fn context() -> &'static str {
    r#"local owned={} local alive=true
local ctx={check=function()return alive end,type=type,byte=string.byte,fail=function(message)error(message,0)end,own=function(t)owned[#owned+1]=t return t end}
"#
}

#[test]
fn cached_admission_releases_activation_contexts_on_success_denial_error_reentry_and_abandoned_proofs() {
    let rows=(1..=257).map(|id|vec![id,-id,17]).collect::<Vec<_>>();
    let plan=super::compact::plan_group(&rows,73,super::compact::page_starts(&rows),true,false,false).unwrap();
    let ordinary=super::admission::packet_from_plan(&rows,73,true,None,"",&plan).unwrap();
    for indexed in [false,true] {for mode in ["success","denial","error","reentry","abandon","sealing-error"] {
        let packet=if indexed {indexed_packet(&rows,None,"")}else{ordinary.clone()};
        let source=format!(r#"local packet={packet} local index=packet[17] local mode='{mode}'
local read=({})(packet) local weak=setmetatable({{}},{{__mode='v'}})
local function prove(words,widths,finish,ids)
 local saved,sizes,starts,physical={{}},{{}},{{}},{{}} local cursor=1
 for i=1,#words do saved[i]=words[i] words[i]=nil end
 for row=1,#widths do sizes[row]=widths[row] widths[row]=nil starts[row]=cursor cursor=cursor+sizes[row] if ids then physical[row]=ids[row] end end
 assert(finish(function(row,column)
  if column==-1 then return physical[row] end if column==0 then return sizes[row] end
  return saved[starts[row]+column-1]
 end))
 if ids then for row=1,#ids do ids[row]=nil end end
end
local function exercise(id,action)
 local marker={{keep=17}} local alive,entered=true,false local ctx
 ctx={{frame={{marker}},type=type,check=function()return alive end,own=function(value)return value end,fail=function(reason)error(reason,0)end}}
 weak[1],weak[2]=ctx,marker
 ctx.byte=function(text,...)
  if (action=='denial' or action=='error' or action=='reentry') and not entered and (not index or text==index) then
   entered=true
   if action=='denial' then alive=false
   elseif action=='error' then error(marker,0)
   else local ok,reason=pcall(read,ctx,id,nil,true) assert(not ok and reason=='LUARIS_VM_RECORD','nested attempt did not poison admission') end
  end return string.byte(text,...)
 end
 local ok,words,widths,first,page,workspace,finish,ids=pcall(read,ctx,id,nil,true)
 if action=='success' then assert(ok and words) prove(words,widths,finish,ids)
 elseif action=='abandon' or action=='sealing-error' then
  assert(ok and words and type(finish)=='function','page did not reach consumer sealing')
  if action=='sealing-error' then
   local function seal(value)error(marker,0)end
   local ok,reason=pcall(function()for i=1,#words do seal(words[i])end end)
   assert(not ok and rawequal(reason,marker) and alive,'consumer sealing changed its error or revoked the owner')
  end
 elseif action=='denial' then assert(entered and ok and words==nil,'owner denial did not stop admission')
 elseif action=='error' then assert(entered and not ok and (index and rawequal(words,marker) or not index and words=='LUARIS_VM_RECORD'),'admission changed its error contract')
 else assert(entered and not ok and words=='LUARIS_VM_RECORD','caught reentry did not stay poisoned') end
end
exercise(1,mode) collectgarbage('collect') collectgarbage('collect')
assert(weak[1]==nil and weak[2]==nil,'cached admission retained an expired activation on '..mode)
if mode=='success' then
 exercise(65,'success') collectgarbage('collect') collectgarbage('collect')
 assert(weak[1]==nil and weak[2]==nil,'cached index/hash retained a later activation')
else
 local ctx={{check=function()return true end,type=type,byte=string.byte,own=function(value)return value end,fail=function(reason)error(reason,0)end}}
 for _,id in ipairs({{65,1}}) do
  local ok,reason=pcall(read,ctx,id,nil,true) assert(not ok and reason=='LUARIS_VM_RECORD','failed or abandoned admission was restored')
 end
end return true"#,bootstrap_factory());
        assert_eq!(execute(&source,true),execute("return true",true),"indexed={indexed}/{mode}");
    }}
}

#[test]
fn completed_finisher_cannot_authorize_a_later_pending_page() {
    let rows=(1..=257).map(|id|vec![id,-id,17]).collect::<Vec<_>>();
    let packet=indexed_packet(&rows,None,"");
    both(&format!(r#"{} local read=({})({packet})
local words,widths,first,page,workspace,old,ids=read(ctx,1,nil,true)
local saved,sizes,starts,physical={{}},{{}},{{}},{{}} local cursor=1
for i=1,#words do saved[i]=words[i] words[i]=nil end
for row=1,#widths do sizes[row]=widths[row] widths[row]=nil physical[row]=ids[row] ids[row]=nil starts[row]=cursor cursor=cursor+sizes[row] end
assert(old(function(row,column)
 if column==-1 then return physical[row] end if column==0 then return sizes[row] end
 return saved[starts[row]+column-1]
end))
local words,widths,first,page,workspace,current=read(ctx,65,workspace,true) assert(words and current)
local calls=0 local function forbidden()calls=calls+1 error('replayed getter',0)end
local ok,reason=pcall(old,forbidden) assert(not ok and reason=='LUARIS_VM_RECORD' and calls==0,'used finisher authorized a later phase')
ok,reason=pcall(current,forbidden) assert(not ok and reason=='LUARIS_VM_RECORD' and calls==0,'replay did not poison the pending page')
return true"#,context(),bootstrap_factory()));
}

#[test]
fn indexed_shared_readers_restore_physical_ids_in_both_layouts_and_keep_hot_reads_local() {
    let rows = (1..=321).map(|id| (1..=id % 7 + 1).map(|j| id * 101 - j * 17).collect::<Vec<_>>()).collect::<Vec<_>>();
    let packet = indexed_packet(&rows, None, "");
    for layout in [Layout::Rows, Layout::Columns] {
        let source = format!(r#"{} local packet={packet} assert(type(packet[17])=='string')
local read=({})(packet) local scratch={{}}
local function verify(id,flow)
 assert(read(ctx,id,scratch,flow) and scratch.n==id%7+1,'missing physical row')
 for j=1,scratch.n do assert(scratch[j]==id*101-j*17,'transport ordinal replaced physical ID') end
end
for id=321,1,-1 do verify(id,id) end
assert(next(packet[1])==nil,'transport page not retired')
ctx.byte=function()error('hot read queried bootstrap or global index')end
for _,id in ipairs({{1,64,65,128,257,321}}) do verify(id,7) verify(id,11) end
return true"#, context(), factory(layout));
        both(&source);
    }
}

#[test]
fn indexed_shared_readers_reject_wrong_missing_duplicate_and_retained_ids_without_fallback() {
    let rows = (1..=257).map(|id| vec![id, -id, 17]).collect::<Vec<_>>();
    let packet = indexed_packet(&rows, None, "");
    for fault in ["duplicate", "outside", "missing", "membership", "retained"] {
        let admission = format!(r#"(function(packet,field)
 local read=({})(packet,field)
 return function(ctx,id,workspace,sequential)
  local words,widths,first,page,ws,finish,ids=read(ctx,id,workspace,sequential)
  if words then
   assert(ids and #ids==#widths)
   if '{fault}'=='duplicate' then ids[2]=ids[1]
   elseif '{fault}'=='outside' then ids[1]=258
   elseif '{fault}'=='missing' then ids[#ids]=nil
   elseif '{fault}'=='membership' then for row=1,#ids do if ids[row]==id then ids[row]=id==257 and 256 or 257 end end
   elseif '{fault}'=='retained' then
    local original=finish
    finish=function(get) ids[1],ids[2]=ids[2],ids[1] return original(get) end
   end
  end
  return words,widths,first,page,ws,finish,ids
 end
end)"#, super::admission::factory());
        for layout in [Layout::Rows, Layout::Columns] {
            let source = format!(r#"{} local packet={packet}
local read=({})(packet) local scratch={{}}
local ok,result=pcall(read,ctx,1,scratch,7)
assert(not ok or result==false,'bad indexed page was published')
assert(next(scratch)==nil and packet[1][1]~=nil,'bad page yielded customer words or was retired')
for _,id in ipairs({{1,2,65}}) do
 ok,result=pcall(read,ctx,id,{{}},9)
 assert(not ok and result=='LUARIS_VM_RECORD','caught proof failure enabled fallback')
end return true"#, context(), factory_with_admission(layout, &admission));
            both(&source);
        }
    }
}

#[test]
fn indexed_onyx_bootstrap_proves_original_ids_and_clears_page_metadata() {
    let rows = (1..=321).map(|id| vec![id % 251, id * 13]).collect::<Vec<_>>();
    let packet = indexed_packet(&rows, Some(17), "17:29:3:5:7:11");
    let bootstrap = format!(r#"(function(packet)
 local read=({})(packet)
 return function(ctx,id,workspace,sequential)
  assert(sequential==true,'eager bootstrap used a physical ID as ordinal')
  local a,b,c,d,e,f,ids=read(ctx,id,workspace,sequential)
  assert(ids and #ids>0 and #ids<=64) held[#held+1]=ids
  return a,b,c,d,e,f,ids
 end
end)"#, bootstrap_factory());
    let unpack = include_str!("../../onyx_bootstrap.lua")
        .replace("__BOOTSTRAP__", &bootstrap).replace("__FIELDS__", "3,1,5,4,2");
    both(&format!(r#"local alive=true local held={{}} local owned={{}}
local protect,raise,type_of=pcall,error,type
local function check()assert(alive)end
local function own(value)owned[#owned+1]=value return value end
local function __onyx_fail(reason)error(reason,0)end
{unpack}
local packet={packet} local code=unpack_code({{code=packet,auth={{3,5,7,11}},key=17,seed=29}})
for pc=1,321 do
 local nonce=code[5][pc] assert(nonce and nonce>0)
 assert((code[3][pc]-nonce*7)%16777213==pc%251,'Onyx opcode at wrong physical ID')
 assert((code[1][pc]-nonce*11)%16777213==pc*13,'Onyx argument at wrong physical ID')
end
assert(#held>1 and next(packet[1])==nil)
for _,ids in ipairs(held) do assert(next(ids)==nil,'retained Onyx page IDs') end
return true"#));
}

#[test]
fn indexed_register_bootstrap_preserves_original_rows_and_modulo_representatives() {
    let rows = (1..=321).map(|id| vec![17, id, 0, -1, id * 7, 16_777_213 + id]).collect::<Vec<_>>();
    let packet = indexed_packet(&rows, Some(17), "");
    both(&format!(r#"{}
local owned={{}} local packet={packet} assert(type(packet[17])=='string')
local records=codec[8](packet,17,29,owned,function()return true end,1)
local fields={{1,2,3,4,5,6}} local weights={{1,1,1,1,1,1}}
local metadata={{0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,true}}
local fetch=codec[7](records,17,29,1,owned,true,fields,{{[17]=9}},weights,metadata,nil)
assert(next(packet[1])==nil)
for pass=1,3 do for slot=321,1,-1 do
 local a,b,c,d,e,f=fetch(slot,pass)
 assert(a==9 and b==slot and c==0 and d==-1 and e==slot*7 and f==slot,'register record at wrong physical ID')
end end return true"#, crate::vm_codec::runtime("codec", "error", 73)));
}

#[test]
fn indexed_lazy_query_rejects_a_different_valid_index_after_header_validation() {
    let count = 321;
    let rows = (1..=count).map(|id| (1..=id % 7 + 1).map(|j| id * 101 - j * 17).collect::<Vec<_>>()).collect::<Vec<_>>();
    let labels = (0..count).map(|id| ((id * 7 + 2) % 5) as u32).collect::<Vec<_>>();
    let original = super::order::build(&labels).unwrap();
    let mut changed_labels = labels.clone();
    changed_labels.rotate_left(1);
    let changed = super::order::build(&changed_labels).unwrap();
    assert_eq!(original.bytes.len(), changed.bytes.len());
    let ordinal = |order: &super::order::Order, physical| order.rows.iter().position(|&id| id == physical).unwrap();
    let first_page = ordinal(&original, 0) / 64;
    let target = (1..count as usize).find(|&id| {
        let page = ordinal(&original, id) / 64;
        page != first_page && page != ordinal(&changed, id) / 64
    }).expect("late replacement must select a different cold page") + 1;
    let page = ordinal(&original, target - 1) / 64 + 1;
    let packet = indexed_packet(&rows, None, "");
    let alternate = super::compact::lua_bytes(&changed.bytes);
    for layout in [Layout::Rows, Layout::Columns] {
        both(&format!(r#"{} local packet={packet} local index=packet[17]
local alternateRaw={alternate} local chunks={{string.sub(index,1,5)}}
for at=1,#alternateRaw,4 do
 local word=0 for j=0,3 do word=word+(string.byte(alternateRaw,at+j) or 0)*256^j end
 local group=(at-1)/4
 local mask=(packet[11]*271+(group+1)*263+packet[5]*277+packet[6]*281)%2147483647
 local value=(word+mask)%4294967296 local digits={{}}
 for j=1,5 do digits[j]=string.char(33+value%85) value=math.floor(value/85) end
 chunks[#chunks+1]=table.concat(digits)
end
local alternate=table.concat(chunks) assert(#alternate==#index and alternate~=index)
local read=({})(packet) local scratch={{}}
assert(read(ctx,1,scratch,7) and scratch[1]==84,'baseline did not admit original index')
assert(packet[1][{page}]~=nil,'target already admitted')
local originalByte=ctx.byte local calls=0
ctx.byte=function(text,...)
 if text==index then calls=calls+1 return originalByte(alternate,...) end
 return originalByte(text,...)
end
scratch={{}} local ok,result=pcall(read,ctx,{target},scratch,9)
assert(calls>0 and not ok and result=='LUARIS_VM_RECORD','late index substitution was published')
assert(next(scratch)==nil and packet[1][{page}]~=nil,'late index mutation retired or returned a cold page')
local before=calls
for _,id in ipairs({{1,{target},65}}) do
 ok,result=pcall(read,ctx,id,{{}},11)
 assert(not ok and result=='LUARIS_VM_RECORD' and calls==before,'failed index query did not remain poisoned')
end return true"#, context(), factory(layout)));
    }
}

#[test]
fn caught_index_size_forward_and_inverse_reentry_stops_callbacks_with_a_live_base_owner() {
    let rows = (1..=321).map(|id| vec![id, -id, 17]).collect::<Vec<_>>();
    let packet = indexed_packet(&rows, None, "");
    for phase in ["size", "forward", "inverse"] {
        both(&format!(r#"local packet={packet} local index=packet[17] local phase='{phase}'
local read=({})(packet) local workspace local entered,after=false,0
local originalByte,originalType=string.byte,type
local ctx={{check=function()return true end,fail=function(reason)error(reason,0)end}}
ctx.type=function(value)if entered then after=after+1 end return originalType(value)end
ctx.own=function(value)if entered then after=after+1 end return value end
ctx.byte=originalByte
local function prove(words,widths,finish,ids)
 local sealed,sizes,physical,starts={{}},{{}},{{}},{{}} local cursor=1
 for i=1,#words do sealed[i]=words[i] words[i]=nil end
 for row=1,#widths do sizes[row]=widths[row] widths[row]=nil physical[row]=ids[row] starts[row]=cursor cursor=cursor+sizes[row] end
 assert(finish(function(row,j)
  if j==-1 then return physical[row] end if j==0 then return sizes[row] end
  return sealed[starts[row]+j-1]
 end))
 for row=1,#ids do ids[row]=nil end
end
if phase~='size' then
 local words,widths,first,page,ws,finish,ids=read(ctx,1,nil,true)
 assert(words and ids) workspace=ws prove(words,widths,finish,ids)
end
ctx.byte=function(text,...)
 if entered then after=after+1 end
 local a,b,c,d,e=originalByte(text,...)
 if text==index and not entered then
  entered=true
  local ok,reason=pcall(read,ctx,1,workspace,true)
  assert(not ok and reason=='LUARIS_VM_RECORD' and ctx.check(),'inner reentry was not independently caught')
 end return a,b,c,d,e
end
local id=phase=='forward' and 193 or phase=='inverse' and 65 or 1
local sequential=phase~='forward' and true or nil
local ok,reason=pcall(read,ctx,id,workspace,sequential)
assert(entered and not ok and reason=='LUARIS_VM_RECORD' and after==0 and ctx.check(),'index reentry continued callbacks after its latch was poisoned')
for _,id in ipairs({{1,65,257}}) do
 ok,reason=pcall(read,ctx,id,workspace,true)
 assert(not ok and reason=='LUARIS_VM_RECORD' and after==0,'caught index reentry restored a poisoned reader')
end return true"#, bootstrap_factory()));
    }
}
