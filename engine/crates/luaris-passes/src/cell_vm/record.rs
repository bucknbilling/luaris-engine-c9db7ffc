//! Shared word sealing only. Callers define distinct physical record schemas,
//! instruction sets and machines. Plain records are never retained in caches.
use crate::rng::Rng;
use std::fmt::Write;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod order_integration_tests;
mod compact;
mod bitpack;
mod admission;
mod order;
mod grouped;
const MOD: u64 = 2_147_483_647;
const HASH1: u64 = 16_777_213;
const HASH2: u64 = 15_485_863;
const BOOT_PAGE_RECORDS: usize = 256;
const FIELD_SOURCE:&str=r#"local function field(ctx,text,offset,width)
 local value,scale,first=0,1,0
 if width==5 then
  local a,b,c,d,e=ctx.byte(text,offset,offset+4)
  if not ctx.check() then return nil end
  local kind=ctx.type(a) if not ctx.check() then return nil end
  if kind~='number' or a%1~=0 or a<33 or a>117 then ctx.fail('LUARIS_VM_RECORD',0) end
  if b~=nil and c~=nil and d~=nil and e~=nil then
   kind=ctx.type(b) if not ctx.check() then return nil end
   if kind~='number' or b%1~=0 or b<33 or b>117 then ctx.fail('LUARIS_VM_RECORD',0) end
   kind=ctx.type(c) if not ctx.check() then return nil end
   if kind~='number' or c%1~=0 or c<33 or c>117 then ctx.fail('LUARIS_VM_RECORD',0) end
   kind=ctx.type(d) if not ctx.check() then return nil end
   if kind~='number' or d%1~=0 or d<33 or d>117 then ctx.fail('LUARIS_VM_RECORD',0) end
   kind=ctx.type(e) if not ctx.check() then return nil end
   if kind~='number' or e%1~=0 or e<33 or e>117 then ctx.fail('LUARIS_VM_RECORD',0) end
   return (a-33)+(b-33)*85+(c-33)*7225+(d-33)*614125+(e-33)*52200625
  end
  value=a-33 scale=85 first=1
 end
 for digit=first,width-1 do
  local byte=ctx.byte(text,offset+digit)
  if not ctx.check() then return nil end
  local kind=ctx.type(byte)
  if not ctx.check() then return nil end
  if kind~='number' or byte%1~=0 or byte<33 or byte>117 then ctx.fail('LUARIS_VM_RECORD',0) end
  value=value+(byte-33)*scale scale=scale*85
 end
 return value
end"#;

pub(crate) fn bootstrap_packet(records:&[Vec<i64>],seed:u64,key_offset:u64)->Result<Option<String>,String>{
    bootstrap_packet_bound(records,seed,key_offset,"")
}
pub(crate) fn bootstrap_packet_bound(records:&[Vec<i64>],seed:u64,key_offset:u64,binding:&str)->Result<Option<String>,String>{
    admission::packet_with_key_offset(records,seed,false,Some(key_offset),binding)
}
pub(crate) fn bootstrap_factory()->String {
    format!("(function(packet) {FIELD_SOURCE} return ({}) (packet,field) end)",admission::factory())
}

fn append_radix85(mut value:u64,width:usize,out:&mut Vec<u8>)->Result<(),String> {
    for _ in 0..width {out.push(33+(value%85)as u8);value/=85;}
    if value!=0 {return Err("machine bootstrap field exceeds encoded range".into());}
    Ok(())
}

// Print ciphertext unchanged. A long literal avoids escape overhead on large
// packets, and short packets keep the smaller quoted form.
fn ascii_literal(bytes: &[u8]) -> String {
    let value = std::str::from_utf8(bytes).expect("record alphabet is printable radix85");
    if bytes.iter().filter(|&&byte| matches!(byte, b'\"' | b'\\')).nth(2).is_some() {
        crate::payload_pack::lua_literal(value)
    } else {
        crate::payload_pack::lua_string(value)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Layout {
    Columns,
    Rows,
}

fn encode(
    words: &[i64],
    seed: u64,
    id: usize,
    salt1: u64,
    salt2: u64,
) -> Result<(u64,u64,Vec<u8>,u64), String> {
    let mut rng = Rng::new(seed ^ (id as u64).wrapping_mul(0x9e37_79b9));
    let key = 1 + rng.next() % (MOD - 1);
    let salt = 1 + rng.next() % (MOD - 1);
    let mut mask = key;
    let mut tag = (salt + id as u64) % MOD;
    let mut bytes = Vec::with_capacity((words.len() + 1) * 5);
    let mut first = (salt1 + id as u64 * 257) % HASH1;
    let mut second = (salt2 + id as u64 * 263) % HASH2;
    let mut emit_word = |word, position| {
        mask = (mask * 48_271 + position * 31 + salt) % MOD;
        append_radix85((word + mask) % MOD, 5, &mut bytes)
    };
    for (index, &word) in words.iter().enumerate() {
        let word = if word >= 0 {
            (word as u64).checked_mul(2)
        } else {
            word.checked_neg()
                .and_then(|word| (word as u64).checked_mul(2))
                .and_then(|word| word.checked_sub(1))
        }
        .ok_or("instruction word overflow")?;
        if word >= MOD {
            return Err("instruction word exceeds sealed range".into());
        }
        tag = (tag * 131 + word + index as u64 + 1) % MOD;
        first = (first * 131 + word + index as u64 + 1) % HASH1;
        second = (second * 137 + word + (index as u64 + 1) * 17) % HASH2;
        emit_word(word, index as u64 + 1)?;
    }
    emit_word(tag, words.len() as u64 + 1)?;
    Ok((key,salt,bytes,first*HASH2+second))
}

/// Bootstrap data for bounded authenticated admission or independent small rows.
pub(super) fn packet_configured(
    records: &[Vec<i64>],
    seed: u64,
    intense: bool,
) -> Result<String, String> {
    if let Some(packet) = admission::packet(records, seed, intense)? { return Ok(packet); }
    packet_legacy_configured(records, seed, intense)
}

fn packet_legacy_configured(records: &[Vec<i64>], seed: u64, intense: bool) -> Result<String, String> {
    if records.is_empty() {
        return Err("empty machine record pool".into());
    }
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        let words: usize = records.iter().map(Vec::len).sum();
        eprintln!("[profile] sealed packet: {} records, {words} words, widest {}", records.len(), records.iter().map(Vec::len).max().unwrap_or(0));
    }
    let mut sources = String::new();
    let packed=records.len()>=BOOT_PAGE_RECORDS;
    let mut pages=Vec::<Vec<u8>>::new();
    let mut index_bytes=Vec::with_capacity(if packed { records.len() * 5 } else { 0 });
    let mut rng = Rng::new(seed ^ 0x574f_5244_5345_414c);
    let salt1 = 1 + rng.next() % 16_777_212;
    let salt2 = 1 + rng.next() % 15_485_862;
    let coeff = 17 + rng.next() % 223;
    let mut fingerprints = Vec::with_capacity(records.len() * 8);
    for (index, record) in records.iter().enumerate() {
        if record.is_empty() {
            return Err("empty machine record".into());
        }
        let (key,salt,bytes,mut fingerprint) = encode(record, seed, index + 1, salt1, salt2)?;
        if packed {
            if index%BOOT_PAGE_RECORDS==0 {pages.push(Vec::new());}
            let page=pages.last_mut().unwrap();
            append_radix85((page.len()+1)as u64,5,&mut index_bytes)?;
            append_radix85(key,5,page)?;append_radix85(salt,5,page)?;
            page.extend(bytes);
        } else {
            writeln!(sources,"{{{key},{salt},{},{}}},",record.len(),ascii_literal(&bytes)).unwrap();
        }
        // A paired 24-bit hash fits exactly below 2^48. Eight radix85 digits
        // keep independent first-read bindings compact, with no extra tables.
        for _ in 0..8 {
            fingerprints.push(33 + (fingerprint % 85) as u8);
            fingerprint /= 85;
        }
        debug_assert_eq!(fingerprint, 0);
    }
    let limits = if packed {
        sources=pages.iter().map(|page|ascii_literal(page)).collect::<Vec<_>>().join(",");
        ascii_literal(&index_bytes)
    } else {format!("{{{}}}",records
        .iter()
        .map(|row| row.len().to_string())
        .collect::<Vec<_>>()
        .join(","))};
    let fingerprints = ascii_literal(&fingerprints);
    let data_marker=luaris_ast::provenance::generated_data_table_marker();
    Ok(format!(
        "{{{data_marker}{{{sources}}},{limits},{},{coeff},{salt1},{salt2},{intense},{fingerprints}{}}}",
        records.len(),if packed {",true"}else{""}
    ))
}

/// Emits the reader implementation once. Every packet instantiation owns its
/// bootstrap/cipher/generation state; no prototype shares decoded records.
pub(super) fn factory(layout: Layout) -> String {
    factory_with_admission(layout, &admission::factory())
}

pub(super) fn admission_factory(seed: u64) -> String {
    crate::vm_codec::bind_runtime_type_expression(&admission::factory(),seed)
}

pub(super) fn factory_with_admission(layout: Layout, admission: &str) -> String {
    let get = match layout {
        Layout::Rows => "cipher[id][j]",
        Layout::Columns => "cipher[j][id]",
    };
    let proof_bank = match layout {Layout::Rows=>"cipher[id]",Layout::Columns=>"cipher[j]"};
    let proof_value = match layout {Layout::Rows=>"bank[j]",Layout::Columns=>"bank[id]"};
    let setup = match layout {
        Layout::Rows => {
            "local row=ctx.own({}) if not ctx.check() then return false end cipher[id]=row"
        }
        Layout::Columns => "",
    };
    let store=match layout{Layout::Rows=>"cipher[id][j]=value",Layout::Columns=>"if not cipher[j] then local column=ctx.own({}) if not ctx.check() then return false end cipher[j]=column end cipher[j][id]=value"};
    let template = r#"(function(packet)
local boot,limits,limit,coeff,salt1,salt2,intense,fingerprints,packed=packet[1],packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9]
local paged=packet[10]==3 local compactPacket=paged and packet
local index=packed and limits local loaded
if packed then limits=nil end
packet=nil
local cipher,generations,tags,counts,witnesses,scales,headerChecked,pageBusy,pageDenied,pageWorkspace
local protect=pcall
local epoch=0
__FIELD__
local admitPage=paged and (__ADMISSION__)(compactPacket,field) compactPacket=nil
-- Fresh identity affects only the private generations.
local ok,value=protect(function()
 local identity=tostring({})
 if type(identity)~='string' then return 0 end
 local byte=string.byte
 local value=0
 for i=1,math.min(#identity,64) do
  local digit=byte(identity,i)
  if type(digit)~='number' or digit%1~=0 or digit<0 or digit>255 then return 0 end
  value=(value*31+digit)%16777212
 end
 return value
end)
if ok then epoch=value end
return function(ctx,id,scratch,flow)
 if not ctx.check() then return false end
 if pageBusy then pageDenied=true end
 if pageDenied then ctx.fail('LUARIS_VM_RECORD',0) return false end
 if not headerChecked then
  local fields={limit,coeff,salt1,salt2} local maxima={2147483646,239,16777212,15485862}
  for i=1,4 do
   local value=fields[i] local kind=ctx.type(value) if not ctx.check() then return false end
   if kind~='number' or value%1~=0 or value<1 or value>maxima[i] then ctx.fail('LUARIS_VM_RECORD',0) end
  end
  local kind=ctx.type(intense) if not ctx.check() then return false end
  if kind~='boolean' or (packed~=nil and packed~=true) then ctx.fail('LUARIS_VM_RECORD',0) end
  headerChecked=true
 end
 local idType=ctx.type(id)
 if not ctx.check() then return false end
 if idType~='number' or id%1~=0 or id<1 or id>limit then ctx.fail('LUARIS_VM_RECORD',0) end
 if flow==nil then flow=0 end local flowType=ctx.type(flow)
 if not ctx.check() then return false end
 if flowType~='number' or flow%1~=0 or flow<0 or flow>9007199254740991 then ctx.fail('LUARIS_VM_RECORD',0) end
 flow=flow%16777212
 if not cipher then
  local c=ctx.own({}) local g=ctx.own({}) local t=ctx.own({}) local n=ctx.own({})
  if not ctx.check() then return false end
  if packed then
   local widths=ctx.own({}) local visits=ctx.own({})
   if not ctx.check() then return false end
   limits,loaded=widths,visits
  end
  cipher,generations,tags,counts=c,g,t,n
  if intense then witnesses=ctx.own({}) if not ctx.check() then return false end end
 end
 local nonce=generations[id] local count=counts[id]
 if paged and not nonce then
  pageBusy=true
  local base=ctx local pageWords,pageWidths,pageIds
  ctx={binding=base.binding,own=base.own,type=base.type,byte=base.byte,fail=base.fail,check=function()
   local allowed=false if not pageDenied then allowed=base.check() end
   if pageDenied or not allowed then
    if pageWords then for i=1,#pageWords do pageWords[i]=nil end end
    if pageWidths then for i=1,#pageWidths do pageWidths[i]=nil end end
    if pageIds then for i=1,#pageIds do pageIds[i]=nil end end
    return false
   end return true
  end}
  if not ctx.check() then return false end
  local words,widths,start,page,workspace,finish,ids=admitPage(ctx,id,pageWorkspace) if not words then return false end
  pageWords,pageWidths,pageIds=words,widths,ids
  pageWorkspace=workspace
  local rows=#widths local matches=0
  if rows<1 or rows>64 or (ids and #ids~=rows) then ctx.fail('LUARIS_VM_RECORD',0) end
  for row=1,rows do
   local physical if ids then physical=ids[row] else physical=start+row-1 end
   local kind=ctx.type(physical) if not ctx.check() then return false end
   if kind~='number' or physical%1~=0 or physical<1 or physical>limit or generations[physical]~=nil or counts[physical]~=nil then ctx.fail('LUARIS_VM_RECORD',0) end
   counts[physical]=0
   if physical==id then matches=matches+1 end
  end
  if matches~=1 then ctx.fail('LUARIS_VM_RECORD',0) end
  local cursor=1
  for row=1,rows do
   local id if ids then id=ids[row] else id=start+row-1 end
   local idType=ctx.type(id) if not ctx.check() then return false end
   if idType~='number' or id%1~=0 or id<1 or id>limit or generations[id]~=nil or counts[id]~=0 then ctx.fail('LUARIS_VM_RECORD',0) end
   local count=widths[row]
   local first=(salt1+id*257)%16777213 local second=(salt2+id*263)%15485863
   for j=1,count do local word=words[cursor+j-1] first=(first*131+word+j)%16777213 second=(second*137+word+j*17)%15485863 end
   __SETUP__
   if not scales then local values=ctx.own({}) if not ctx.check() then return false end scales=values end
   for j=#scales+1,count do scales[j]=(j*coeff)%241+17 end
   local nonce=(salt1+salt2+id*257+epoch)%16777212+1
   for j=1,count do local value=words[cursor+j-1]+nonce*scales[j] __STORE__ end
   if intense then
    local witness=ctx.own({}) if not ctx.check() then return false end witnesses[id]=witness
    witness[1]=(first*17+nonce*181+id)%16777213 witness[2]=(second*23+nonce*191+count)%15485863 witness[3]=0
   end
   tags[id]=((first+nonce*173)%16777213)*15485863+(second+nonce*179)%15485863 generations[id]=nonce counts[id]=count limits[id]=count
   cursor=cursor+count
  end
  for j=1,#words do words[j]=nil end for row=1,#widths do widths[row]=nil end
  local function finalWord(row,j)
   if not ctx.check() then return nil end
   local id if ids then id=ids[row] else id=start+row-1 end
   local idType=ctx.type(id) if not ctx.check() then return nil end
   if idType~='number' or id%1~=0 or id<1 or id>limit then ctx.fail('LUARIS_VM_RECORD',0) end
   local count=counts[id]
   local kind=ctx.type(count) if not ctx.check() then return nil end
   if kind~='number' or count%1~=0 or count<1 or count>1048576 or count~=limits[id] then ctx.fail('LUARIS_VM_RECORD',0) end
   if j==-1 then return id end
   if j==0 then return count end
   local nonce=generations[id] kind=ctx.type(nonce) if not ctx.check() then return nil end
   if kind~='number' or nonce%1~=0 or nonce<1 or nonce>16777212 then ctx.fail('LUARIS_VM_RECORD',0) end
   local scale=scales[j] kind=ctx.type(scale) if not ctx.check() then return nil end
   if kind~='number' or scale~=(j*coeff)%241+17 then ctx.fail('LUARIS_VM_RECORD',0) end
   local bank=__PROOF_BANK__ kind=ctx.type(bank) if not ctx.check() then return nil end
   if kind~='table' then ctx.fail('LUARIS_VM_RECORD',0) end
   local encoded=__PROOF_VALUE__ kind=ctx.type(encoded) if not ctx.check() then return nil end
   if kind~='number' then ctx.fail('LUARIS_VM_RECORD',0) end
   local value=encoded-nonce*scale
   if value%1~=0 or value<0 or value>=2147483647 then ctx.fail('LUARIS_VM_RECORD',0) end
   return value
  end
  if ids then
   local ok,verified=protect(finish,finalWord)
   for row=1,#ids do ids[row]=nil end
   if not ctx.check() then return false end
   if not ok then ctx.fail(verified) return false end
   if not verified then return false end
  else
   if not finish(finalWord) then return false end
  end
  nonce=generations[id] count=counts[id]
  if not nonce or nonce==0 or not count then ctx.fail('LUARIS_VM_RECORD',0) end
  boot[page]=nil
  pageBusy=false
 end
 local first=(salt1+id*257)%16777213 local second=(salt2+id*263)%15485863
 if not nonce then
  local key,salt,size,blob local blobOffset=0
  if packed then
   local bt=ctx.type(boot)
   if not ctx.check() then return false end
   local it=ctx.type(index)
   if not ctx.check() then return false end
   if bt~='table' or it~='string' or (#index~=limit*5 and #index~=limit*10) then ctx.fail('LUARIS_VM_RECORD',0) end
   local page=(id-1-(id-1)%256)/256+1 blob=boot[page]
   local kind=ctx.type(blob) if not ctx.check() then return false end
   if kind~='string' then ctx.fail('LUARIS_VM_RECORD',0) end
   local stride=#index/limit
   local offset=field(ctx,index,(id-1)*stride+1,5) if not offset then return false end
   if stride==10 then
    size=field(ctx,index,(id-1)*stride+6,5) if not size then return false end
   else
    local finish=#blob+1
    if id%256~=0 and id<limit then finish=field(ctx,index,id*stride+1,5) if not finish then return false end end
    if offset%5~=1 or finish%5~=1 or finish>#blob+1 then ctx.fail('LUARIS_VM_RECORD',0) end
    size=(finish-offset)/5-3
   end
   if offset<1 or size<1 or size>=2147483647 or offset+9+(size+1)*5>#blob then ctx.fail('LUARIS_VM_RECORD',0) end
   key=field(ctx,blob,offset,5) if not key then return false end
   salt=field(ctx,blob,offset+5,5) if not salt then return false end
   blobOffset=offset+9
  else
   local source=boot[id] local sourceType=ctx.type(source) if not ctx.check() then return false end if sourceType~='table' then ctx.fail('LUARIS_VM_RECORD',0) end
   key,salt,size,blob=source[1],source[2],source[3],source[4]
  end
  local kt=ctx.type(key)
  if not ctx.check() then return false end
  local st=ctx.type(salt)
  if not ctx.check() then return false end
  local nt=ctx.type(size)
  if not ctx.check() then return false end
  local bt=ctx.type(blob)
  if not ctx.check() then return false end
  local ft=ctx.type(fingerprints)
  if not ctx.check() then return false end
  if kt~='number' or st~='number' or nt~='number' or bt~='string' or ft~='string' or key%1~=0 or salt%1~=0 or key<1 or key>=2147483647 or salt<1 or salt>=2147483647 or size%1~=0 or size<1 or (not packed and (size~=limits[id] or #blob~=(size+1)*5)) or #fingerprints~=limit*8 then ctx.fail('LUARIS_VM_RECORD',0) end
  local mask=key local tag=(salt+id)%2147483647
  for j=1,size+1 do
   local value=field(ctx,blob,blobOffset+(j-1)*5+1,5)
   if not value then return false end
   if value>=2147483647 then ctx.fail('LUARIS_VM_RECORD',0) end
   mask=(mask*48271+j*31+salt)%2147483647 value=(value-mask)%2147483647
   if j==size+1 then if value~=tag then ctx.fail('LUARIS_VM_RECORD',0) end
   else scratch[j]=value tag=(tag*131+value+j)%2147483647 first=(first*131+value+j)%16777213 second=(second*137+value+j*17)%15485863 end
  end
  nonce=(key+salt+id*257+epoch)%16777212+1 count=size
 else
  local countType=ctx.type(count)
  if not ctx.check() then return false end
  if countType~='number' or count%1~=0 or count<1 or count~=limits[id] then ctx.fail('LUARIS_VM_RECORD',0) end
  -- One field read per fetch; every word still gets its own checked type.
  local typeOf=ctx.type
  for j=1,count do
   local encoded=__GET__ local encodedType=typeOf(encoded)
   if not ctx.check() then return false end
   if encodedType~='number' then ctx.fail('LUARIS_VM_RECORD',0) end
   local value=encoded-nonce*scales[j]
   if value%1~=0 or value<0 or value>=2147483647 then ctx.fail('LUARIS_VM_RECORD',0) end scratch[j]=value
   first=(first*131+value+j)%16777213 second=(second*137+value+j*17)%15485863
  end
 end
 if not generations[id] then
  local expected=field(ctx,fingerprints,(id-1)*8+1,8)
  if not expected then return false end
  if expected~=first*15485863+second then ctx.fail('LUARIS_VM_RECORD',0) end
  __SETUP__
 end
 if generations[id] then if tags[id]~=((first+nonce*173)%16777213)*15485863+(second+nonce*179)%15485863 then ctx.fail('LUARIS_VM_RECORD',0) end end
 if intense and generations[id] then
  local witness=witnesses[id] if not witness then ctx.fail('LUARIS_VM_WITNESS',0) end
  local witnessType=ctx.type(witness[3])
  if not ctx.check() then return false end
  if witnessType~='number' or witness[1]~=(first*17+nonce*181+witness[3]*19+id)%16777213 or witness[2]~=(second*23+nonce*191+witness[3]*29+count)%15485863 then ctx.fail('LUARIS_VM_WITNESS',0) end
 end
 if not ctx.check() then return false end
 if not scales then local values=ctx.own({}) if not ctx.check() then return false end scales=values end
 -- Only authenticated widths can extend this immutable coefficient bank.
 for j=#scales+1,count do scales[j]=(j*coeff)%241+17 end
 local nextNonce=(nonce*157+flow+id*269)%16777212+1
 local previous=scratch.n or 0 scratch.n=count
 for j=1,count do
  local word=scratch[j] local value=word+nextNonce*scales[j] __STORE__
  if word%2==0 then scratch[j]=word/2 else scratch[j]=-(word+1)/2 end
 end
 -- Preserve own's pre/post/caller checks when the packed tag needs no table.
 if not tags[id] then if ctx.check() then if ctx.check() then end end if not ctx.check() then return false end end
 tags[id]=((first+nextNonce*173)%16777213)*15485863+(second+nextNonce*179)%15485863 generations[id]=nextNonce counts[id]=count
 if packed then
  if not limits[id] then
   local pageSize=256
   limits[id]=count local page=(id-1-(id-1)%pageSize)/pageSize+1 loaded[page]=(loaded[page] or 0)+1
   local remaining=limit-(page-1)*pageSize if remaining>pageSize then remaining=pageSize end
   if loaded[page]==remaining then boot[page]=nil end
  end
 else boot[id]=nil end
 if intense then local witness=witnesses[id] if not witness then witness=ctx.own({}) if not ctx.check() then return false end witnesses[id]=witness end witness[1]=(first*17+nextNonce*181+flow*19+id)%16777213 witness[2]=(second*23+nextNonce*191+flow*29+count)%15485863 witness[3]=flow end
 for j=count+1,previous do scratch[j]=nil end
 return ctx.check()
end end)"#;
    let source = template
        .replace("__SETUP__", setup)
        .replace("__FIELD__",FIELD_SOURCE)
        .replace("__ADMISSION__", admission)
        .replace("__GET__", get)
        .replace("__PROOF_BANK__",proof_bank)
        .replace("__PROOF_VALUE__",proof_value)
        .replace("__STORE__", store);
    // The template has no packet data or customer expressions. Constructor
    // scalars keep late ConstantArray decoding out of every word/type check.
    crate::vm_codec::bind_runtime_type_expression(
        &source,
        match layout {Layout::Rows=>0x524f_5753_5459_5045,Layout::Columns=>0x434f_4c53_5459_5045},
    )
}

pub(super) fn reader(records: &[Vec<i64>], seed: u64, layout: Layout) -> Result<String, String> {
    reader_configured(records, seed, layout, false)
}
pub(super) fn reader_configured(
    records: &[Vec<i64>],
    seed: u64,
    layout: Layout,
    intense: bool,
) -> Result<String, String> {
    Ok(format!(
        "({})({})",
        factory(layout),
        packet_configured(records, seed, intense)?
    ))
}
