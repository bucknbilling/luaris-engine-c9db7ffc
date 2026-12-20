//! Bounded LZMA1 transport. Integrity remains the caller's authenticated boundary.
use std::io::Write;

/// Inputs this large use the fast hash-chain search: same stream format and
/// properties, slightly larger output, several times less build time.
const FAST_SEARCH_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn compress(raw:&[u8])->Option<Vec<u8>> {
    compress_configured(raw,false,if raw.len()>=FAST_SEARCH_BYTES {2} else {6},8*1024*1024)
}

pub(crate) fn compress_outer(raw: &[u8]) -> Option<Vec<u8>> {
    // Fast hash-chain matching keeps the optional candidate bounded for large builds.
    compress_configured(raw, false, 2, 1024 * 1024)
}

pub(crate) fn compress_record(raw:&[u8])->Option<Vec<u8>> {
    compress_configured(raw,raw.len()<=8192,6,8*1024*1024)
}

fn compress_configured(raw:&[u8],short_record:bool,preset:u32,max_dictionary:usize)->Option<Vec<u8>> {
    let mut options=lzma_rust2::LzmaOptions::with_preset(preset);
    // Small record pages cannot train eight literal contexts effectively.
    if short_record {options.lc=1;options.pb=0;}
    options.dict_size=raw.len().clamp(4096,max_dictionary).next_power_of_two() as u32;
    let mut encoder=lzma_rust2::LzmaWriter::new(Vec::new(),&options,true,true,Some(raw.len()as u64)).ok()?;
    encoder.write_all(raw).ok()?;
    encoder.finish().ok()
}

fn compact_decoder(source:&str)->String {
    use luaris_ast::Transform;
    let ast=luaris_ast::parse(source).expect("owned LZMA decoder must parse");
    let ast=crate::rename::Rename {seed:0x4c5a_4d41_434f_4445}.apply(ast);
    luaris_ast::print(&crate::minify::Minify.apply(ast))
}

#[cfg(test)]
pub(crate) fn decoder()->&'static str {
    static SOURCE:std::sync::LazyLock<String>=std::sync::LazyLock::new(||compact_decoder(include_str!("lzma.lua")));
    &SOURCE
}

pub(crate) fn record_decoder()->&'static str {
    static SOURCE:std::sync::LazyLock<String>=std::sync::LazyLock::new(||compact_decoder(&include_str!("lzma.lua")
        .replace("if byte()~=93 then fail() end","local properties=byte() local literalDiv,positions\n if properties==93 then literalDiv,positions=32,4 elseif properties==1 then literalDiv,positions=128,1 else fail() end")
        .replace("local pos=on%4","local pos=on%positions")
        .replace("(previous-previous%32)/32*768","(previous-previous%literalDiv)/literalDiv*768")));
    &SOURCE
}

/// The LZMA1 stream of `lzma.lua` for the outer shells, with every range-decoder
/// bit inlined so the hot loop makes no call and touches no upvalue. `ops`
/// supplies byte storage: Luau buffers, or table shims on hosts without them.
/// Model slots are the portable ones plus one. `code<range` holds by induction
/// once the header establishes it, so it is checked there instead of after
/// every bit; a stream that breaks it still cannot reach the accepting end
/// marker (`code==0`). Reads past the input are refused by the storage accessor,
/// and the end marker requires every input byte to have been consumed.
fn shell_decoder()->&'static str {
    static SOURCE:std::sync::LazyLock<String>=std::sync::LazyLock::new(||{
        let bit=|index:&str,zero:&str,one:&str|format!("do local i={index} local p=probs[i] local bound=(range-range%2048)/2048*p if code<bound then range=bound probs[i]=up[p] {zero} else range=range-bound code=code-bound probs[i]=down[p] {one} end if range<top then range=range*256 code=code*256+take(input,position) position=position+1 end end");
        let tree=|base:&str,bits:u32|format!("do local symbol=1 for _=1,{bits} do {} end value=symbol-{} end",bit(&format!("{base}+symbol"),"symbol=symbol*2","symbol=symbol*2+1"),1u32<<bits);
        let length=format!("{} if choice==0 then {} else {} if choice==0 then {} value=value+8 else {} value=value+16 end end",
            bit("lengths","choice=0","choice=1"),tree("lengths+2+pos*8",3),bit("lengths+1","choice=0","choice=1"),tree("lengths+130+pos*8",3),tree("lengths+258",8));
        let flag=|index:&str|bit(index,"choice=0","choice=1");
        let reverse=|index:&str|bit(index,"symbol=symbol*2","symbol=symbol*2+1 result=result+power");
        compact_decoder(&format!(r#"return function(input,count,expected,ops)
 local read,write,copy,take=ops.readu8,ops.writeu8,ops.copy,ops.input
 local function fail() error('LUARIS_PAYLOAD_STREAM',0) end
 if count<18 or take(input,0)~=93 then fail() end
 local dictionary=take(input,1)+take(input,2)*256+take(input,3)*65536+take(input,4)*16777216
 if dictionary<4096 or dictionary>67108864 then fail() end
 local size,unknown,highZero=0,true,true
 for i=0,7 do local v=take(input,5+i) unknown=unknown and v==255 if i<4 then size=size+v*256^i else highZero=highZero and v==0 end end
 if not unknown and (not highZero or size~=expected) then fail() end
 if take(input,13)~=0 then fail() end
 local range,code=4294967295,take(input,14)*16777216+take(input,15)*65536+take(input,16)*256+take(input,17)
 if code>=range then fail() end
 local position,top=18,16777216
 local probs,up,down={{}},{{}},{{}}
 for i=1,7990 do probs[i]=1024 end
 for p=1,2047 do local q=2048-p up[p]=p+(q-q%32)/32 down[p]=p-(p-p%32)/32 end
 local output=ops.create(expected)
 local on,state,rep0,rep1,rep2,rep3,previous=0,0,0,0,0,0,0
 local choice,value
 while true do
  local pos=on%4
  {is_match}
  if choice==0 then
   if on>=expected then fail() end
   local base=1847+(previous-previous%32)/32*768
   local symbol=1
   if state>=7 then
    if rep0>=on then fail() end
    local matched=read(output,on-rep0-1)
    while symbol<256 do
     local expectedBit=0 if matched>=128 then expectedBit=1 matched=matched-128 end matched=matched*2
     {matched_bit}
     if choice~=expectedBit then break end
    end
   end
   while symbol<256 do {literal_bit} end
   previous=symbol-256 write(output,on,previous) on=on+1
   if state<4 then state=0 elseif state<10 then state=state-3 else state=state-6 end
  else
   local length,lengths=nil,819
   {is_rep}
   if choice==1 then
    lengths=1333
    {is_rep_g0}
    if choice==0 then
     {is_rep0_long}
     if choice==0 then
      if state<7 then state=9 else state=11 end length=1
     end
    else
     local distance
     {is_rep_g1}
     if choice==0 then distance=rep1
     else
      {is_rep_g2}
      if choice==0 then distance=rep2 else distance=rep3 rep3=rep2 end
      rep2=rep1
     end
     rep1=rep0 rep0=distance
    end
   else
    rep3,rep2,rep1=rep2,rep1,rep0
   end
   if not length then
    {length}
    length=value+2
    if lengths==1333 then
     if state<7 then state=8 else state=11 end
    else
     if state<7 then state=7 else state=10 end
     local slotState=length-2 if slotState>3 then slotState=3 end
     {slot}
     local slot=value
     if slot<4 then rep0=slot else
      local bits=(slot-slot%2)/2-1 rep0=(2+slot%2)*2^bits
      local symbol,result,power=1,0,1
      if slot<14 then
       local reverseBase=689+rep0-slot-1
       for _=1,bits do {reverse_bit} power=power*2 end
       rep0=rep0+result
      else
       local direct=0
       for _=1,bits-4 do
        range=(range-range%2)/2
        if code>=range then code=code-range direct=direct*2+1 else direct=direct*2 end
        if range<top then range=range*256 code=code*256+take(input,position) position=position+1 end
       end
       for _=1,4 do {align_bit} power=power*2 end
       rep0=rep0+direct*16+result
      end
      if rep0==4294967295 then
       if on~=expected or code~=0 or position~=count then fail() end
       return output,on
      end
     end
    end
   end
   if rep0>=on or rep0>=dictionary or length>expected-on then fail() end
   local start,available=on-rep0-1,rep0+1
   while length>0 do
    local part=length if part>available then part=available end
    copy(output,on,output,start,part) on=on+part length=length-part available=available+part
   end
   previous=read(output,on-1)
  end
 end
end"#,is_match=flag("state*16+pos+1"),matched_bit=bit("base+256+expectedBit*256+symbol","symbol=symbol*2 choice=0","symbol=symbol*2+1 choice=1"),
            literal_bit=bit("base+symbol","symbol=symbol*2","symbol=symbol*2+1"),is_rep=flag("193+state"),is_rep_g0=flag("205+state"),is_rep0_long=flag("241+state*16+pos"),
            is_rep_g1=flag("217+state"),is_rep_g2=flag("229+state"),length=length,slot=tree("433+slotState*64",6),
            reverse_bit=reverse("reverseBase+symbol"),align_bit=reverse("803+symbol")))
    });
    &SOURCE
}

pub(crate) fn outer_decoder(name:&str,raw:usize)->String {
    format!(r#"local {name}=(function()
return function(input,count)
 local b=buffer local kind=type(input) local ops
 local function bad() error('LUARIS_PAYLOAD_STREAM',0) end
 local function checked(value) if type(value)~='number' or value%1~=0 or value<0 or value>255 then bad() end return value end
 if kind=='string' and #input~=count then bad() end
 if type(b)=='table' and type(b.create)=='function' and type(b.readu8)=='function' and type(b.writeu8)=='function' and type(b.copy)=='function' and type(b.readstring)=='function' then
  ops={{create=b.create,readu8=b.readu8,writeu8=b.writeu8,copy=b.copy,input=b.readu8}}
  if kind~='buffer' then
   -- Strings, tables and lazy streams are read once, in order.
   local packed=b.create(count)
   for i=1,count do b.writeu8(packed,i-1,checked(kind=='string' and string.byte(input,i) or input[i])) end
   input=packed
  end
 else
  b=nil
  ops={{create=function() return {{}} end,readu8=function(t,i) return t[i+1] end,writeu8=function(t,i,v) t[i+1]=v end,
   copy=function(t,to,_,from,n) for i=1,n do t[to+i]=t[from+i] end end,
   input=kind=='string' and function(s,i) return string.byte(s,i+1) end or function(t,i) return checked(t[i+1]) end}}
 end
 local output,length=(function() {} end)()(input,count,{raw},ops)
 if b then return b.readstring(output,0,length) end
 local parts,chars={{}},{{}}
 for first=1,length,4096 do
  local size=length-first+1 if size>4096 then size=4096 end
  for i=1,size do chars[i]=string.char(output[first+i-1]) end
  for i=size+1,#chars do chars[i]=nil end
  parts[#parts+1]=table.concat(chars)
 end return table.concat(parts)
end end)()"#,shell_decoder())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onyx_vm::language::tests::execute;
    use crate::string_encrypt::lua_bytes;

    #[test]
    fn short_record_lzma_profiles_roundtrip_and_clear_reused_models() {
        let mut rng=crate::rng::Rng::new(7331);
        let mut source=format!("local decode=(function() {} end)() local models={{}}\n",record_decoder());
        for length in [0,1,63,64,255,1024,4096,8192,8193,16384] {
            for pattern in 0..4 {
                let raw=(0..length).map(|i|match pattern {0=>0,1=>i as u8,2=>if i%17==0 {rng.next()as u8}else{b'A'},_=>rng.next()as u8}).collect::<Vec<_>>();
                for compressed in [compress(&raw).unwrap(),compress_record(&raw).unwrap()] {
                    assert!(compressed[0]==93 || (length<=8192 && compressed[0]==1));
                    source.push_str(&format!(r#"do local input={} local expected={} local at=0 local output={{}}
local actual,count=decode(function() at=at+1 return string.byte(input,at) end,#input,#expected,function(t)return t end,output,models)
assert(actual==output and count==#expected and at==#input and next(models)==nil)
for i=1,count do assert(actual[i]==string.byte(expected,i),i) end
if buffer then
 local native,size=decode(function() error('UNEXPECTED_CALLBACK') end,#input,#expected,function(t)return t end,nil,models,buffer,buffer.fromstring(input))
 assert(buffer.readstring(native,0,size)==expected and next(models)==nil)
end end
"#,lua_bytes(&compressed),lua_bytes(&raw)));
                }
            }
        }
        assert_eq!(compress_record(&[0;8192]).unwrap()[0],1);
        assert_eq!(compress_record(&[0;8193]).unwrap()[0],93);
        source.push_str("return true");
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn short_record_lzma_rejects_other_profiles_truncation_and_denied_reads() {
        let raw=b"bounded short record bounded short record bounded short record";
        let compressed=compress_record(raw).unwrap();
        let source=format!(r#"local decode=(function() {} end)() local strict=(function() {} end)() local input={} local wanted={}
local function check(text,size,reader)
 local at=0 assert(not pcall(reader or decode,function() at=at+1 return string.byte(text,at) end,#text,size,function(t)return t end))
end
for properties=0,255 do if properties~=1 and properties~=93 then check(string.char(properties)..string.sub(input,2),wanted) end end
check(input,wanted,strict)
for last=0,#input-1 do check(string.sub(input,1,last),wanted) end
check(input,wanted-1) check(input,wanted+1) check(input..'\0',wanted)
for stop=1,#input do
 local alive=true local owned={{}} local calls=0
 local ok=pcall(decode,function()
  assert(alive,'READ_AFTER_DENIAL') calls=calls+1
  if calls==stop then alive=false for _,t in ipairs(owned) do for k in pairs(t) do t[k]=nil end end return nil end
  return string.byte(input,calls)
 end,#input,wanted,function(t) assert(alive,'OWN_AFTER_DENIAL') owned[#owned+1]=t return t end,nil,nil,nil,nil,error)
 assert(not ok and calls==stop)
 for _,t in ipairs(owned) do assert(next(t)==nil,'REPOPULATED_AFTER_DENIAL') end
end return true"#,record_decoder(),decoder(),lua_bytes(&compressed),raw.len());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn portable_lzma_matches_independent_native_bytes_and_clears_models() {
        let mut rng=crate::rng::Rng::new(771);
        let mut source=format!("local decode=(function() {} end)() local function own(t)return t end\n",decoder());
        for length in [0,1,2,4,5,7,8,15,16,31,63,64,127,255,256,511,1024,4096,65535,65536,65537] {
            for pattern in 0..6 {
                let raw=(0..length).map(|i|match pattern {0=>0,1=>i as u8,2=>(i%7)as u8,3=>if i%17==0 {rng.next()as u8}else{b'A'},4=>(rng.next()%16)as u8,_=>rng.next()as u8}).collect::<Vec<_>>();
                let compressed=compress(&raw).unwrap();
                source.push_str(&format!(r#"do local input={} local expected={} local at=0 local models={{}} local output={{}}
local actual,count=decode(function() at=at+1 return string.byte(input,at) end,#input,#expected,own,output,models)
assert(actual==output and count==#expected and next(models)==nil)
for i=1,count do assert(actual[i]==string.byte(expected,i),i) end end
"#,lua_bytes(&compressed),lua_bytes(&raw)));
                source.push_str(&format!(r#"if buffer then local input={} local expected={} local at=0
local actual,count=decode(function() at=at+1 return string.byte(input,at) end,#input,#expected,own,nil,nil,buffer)
assert(buffer.readstring(actual,0,count)==expected)
local direct,size=decode(function() error('UNEXPECTED_CALLBACK') end,#input,#expected,own,nil,nil,buffer,buffer.fromstring(input))
assert(buffer.readstring(direct,0,size)==expected) end
"#,lua_bytes(&compressed),lua_bytes(&raw)));
            }
        }
        source.push_str("return true");
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn a_valid_dictionary_header_cannot_authorize_an_out_of_window_backreference() {
        let mut rng=crate::rng::Rng::new(0x4449_4354_5749_4e44);
        let prefix=(0..8192).map(|_|rng.next()as u8).collect::<Vec<_>>();
        let raw=[prefix.as_slice(),prefix.as_slice()].concat();
        let compressed=compress(&raw).unwrap();
        assert!(compressed.len()<raw.len()*3/4,"fixture must encode the distant repetition");
        let mut lowered=compressed.clone();lowered[1..5].copy_from_slice(&4096u32.to_le_bytes());
        let control=include_str!("lzma.lua").replacen(" or distance>=dictionary","",1);
        assert_ne!(control,include_str!("lzma.lua"),"negative control must remove only the dictionary window guard");
        let source=format!(r#"local decode=(function() {} end)()
local unsafe=(function() {control} end)() local valid={} local lowered={} local expected={}
local function run(reader,text,denied)
 local at,after,alive=0,0,true local owned={{}}
 local function raise(reason)
  alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end
  error(reason,0)
 end
 local ok,output,count=pcall(reader,function()
  if not alive then after=after+1 error('READ_AFTER_DICTIONARY_FAILURE',0) end
  at=at+1 return string.byte(text,at)
 end,#text,#expected,function(t)
  if not alive then after=after+1 error('OWN_AFTER_DICTIONARY_FAILURE',0) end
  owned[#owned+1]=t return t
 end,nil,nil,nil,nil,raise)
 if denied then
  assert(not ok and output=='LUARIS_PAYLOAD_STREAM' and at>18 and after==0,'accepted a distant copy with a valid smaller dictionary')
  for _,t in ipairs(owned) do assert(next(t)==nil,'repopulated after dictionary failure') end
 else
  assert(ok and count==#expected and at==#text,tostring(output))
  for i=1,count do assert(output[i]==string.byte(expected,i)) end
 end
end
run(decode,valid,false) run(decode,lowered,true)
run(unsafe,lowered,false) -- The missing window check alone must restore the unsafe result.
return true"#,decoder(),lua_bytes(&compressed),lua_bytes(&lowered),lua_bytes(&raw));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn lzma_rejects_truncation_wrong_sizes_headers_and_trailing_data() {
        let raw=b"bounded LZMA transport with repeated repeated repeated bytes";
        let compressed=compress(raw).unwrap();
        let source=format!(r#"local decode=(function() {} end)() local input={} local wanted={}
local function check(text,size)
 local at=0 local ok=pcall(decode,function() at=at+1 return string.byte(text,at) end,#text,size,function(t)return t end)
 assert(not ok)
end
for last=0,#input-1 do check(string.sub(input,1,last),wanted) end
check(input,wanted-1) check(input,wanted+1) check(input..'\0',wanted)
check('\0'..string.sub(input,2),wanted)
check(string.sub(input,1,1)..'\0\0\0\0'..string.sub(input,6),wanted)
check(string.sub(input,1,9)..'\255'..string.sub(input,11),wanted)
check(string.sub(input,1,13)..'\1'..string.sub(input,15),wanted)
if buffer then
 for _,value in ipairs({{-1,256,0.5}}) do
  local ops={{create=buffer.create,copy=buffer.copy,writeu8=buffer.writeu8,readu8=function()return value end}}
  assert(not pcall(decode,function() error('UNEXPECTED_CALLBACK') end,#input,wanted,function(t)return t end,nil,nil,ops,buffer.fromstring(input)))
 end
 for last=0,#input-1 do
  local text=string.sub(input,1,last)
  assert(not pcall(decode,function() error('UNEXPECTED_CALLBACK') end,#text,wanted,function(t)return t end,nil,nil,buffer,buffer.fromstring(text)))
 end
end
return true"#,decoder(),lua_bytes(&compressed),raw.len());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn lzma_outer_adapter_preserves_table_buffer_and_lazy_stream_inputs() {
        let mut rng=crate::rng::Rng::new(771);
        for length in [0,1,4095,4096,4097,65537] {
            let raw=(0..length).map(|i|if i%71<32 {rng.next()as u8}else{(i%17)as u8}).collect::<Vec<_>>();
            let encoded=compress(&raw).unwrap();
            let source=format!(r#"{} local encoded={} local expected={} local input={{}}
for i=1,#encoded do input[i]=string.byte(encoded,i) end
assert(expand(input,#encoded)==expected)
local at=0 local lazy=setmetatable({{}},{{__index=function(_,index) at=at+1 assert(index==at and index<=#encoded) return input[index] end}})
assert(expand(lazy,#encoded)==expected and at==#encoded)
if buffer then
 assert(expand(buffer.fromstring(encoded),#encoded)==expected)
 for last=0,math.min(32,#encoded-1) do assert(not pcall(expand,buffer.fromstring(string.sub(encoded,1,last)),last)) end
 local env=getfenv(0) local original=bit32 env.bit32={{}}
 assert(expand(buffer.fromstring(encoded),#encoded)==expected) env.bit32=original
end
local env=getfenv(0) local original=buffer env.buffer={{}} assert(expand(input,#encoded)==expected) env.buffer=original
return true"#,outer_decoder("expand",length),lua_bytes(&encoded),lua_bytes(&raw));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
        }
    }

    #[test]
    fn shell_decoder_matches_the_encoder_on_every_host_and_bounds_malformed_streams() {
        let mut rng=crate::rng::Rng::new(0x5348_454c_4c5a);
        // Every input form on buffer hosts, then the table shims (`buffer` hidden, or absent on Lua 5.1).
        let forms=r#"local function forms(encoded)
 local bytes={} for i=1,#encoded do bytes[i]=string.byte(encoded,i) end
 local list={bytes,encoded} if buffer and buffer.fromstring then list[3]=buffer.fromstring(encoded) end return list
end
local env=getfenv(0) local original=buffer
local function hosts(run) run() env.buffer={} run() env.buffer=original end
"#;
        let mut source=String::from(forms);
        for (index,length) in [0usize,1,2,17,255,4096,70000].into_iter().enumerate() {
            for pattern in 0..3 {
                let raw=(0..length).map(|i|match pattern {0=>(i%251)as u8,1=>if i%29<9 {rng.next()as u8}else{b"local function end "[i%19]},_=>rng.next()as u8}).collect::<Vec<_>>();
                for (profile,encoded) in [compress(&raw).unwrap(),compress_outer(&raw).unwrap()].into_iter().enumerate() {
                    source.push_str(&format!("do {} local encoded={} local expected={}\nhosts(function() for _,input in ipairs(forms(encoded)) do assert(expand(input,#encoded)==expected,'sample {index}/{pattern}/{profile}') end end) end\n",
                        outer_decoder("expand",length),lua_bytes(&encoded),lua_bytes(&raw)));
                }
            }
        }
        let raw=b"bounded shell stream: local function end local function end 0123456789 local function end".repeat(3);
        let encoded=compress(&raw).unwrap();
        let prefix=(0..8192).map(|_|rng.next()as u8).collect::<Vec<_>>();
        let distant=[prefix.as_slice(),prefix.as_slice()].concat();
        let mut lowered=compress(&distant).unwrap();
        lowered[1..5].copy_from_slice(&4096u32.to_le_bytes());
        source.push_str(&format!(r#"{} {} {} {}
local encoded={} local expected={} local lowered={}
local function rejects(reader,text,why)
 hosts(function() for _,input in ipairs(forms(text)) do
  local ok,reason=pcall(reader,input,#text) assert(not ok,why) assert(type(reason)=='string',why)
 end end)
end
for last=0,#encoded-1 do rejects(expand,string.sub(encoded,1,last),'truncated at '..last) end
rejects(expand,encoded..'\0','trailing byte') rejects(short,encoded,'declared size too small') rejects(long,encoded,'declared size too large')
rejects(expand,'\0'..string.sub(encoded,2),'properties') rejects(expand,string.sub(encoded,1,1)..'\0\0\0\0'..string.sub(encoded,6),'dictionary')
rejects(expand,string.sub(encoded,1,9)..'\255'..string.sub(encoded,11),'size field') rejects(expand,string.sub(encoded,1,13)..'\1'..string.sub(encoded,15),'range prefix')
rejects(window,lowered,'copy outside the declared dictionary')
-- An unknown-size header is accepted only when the stream ends exactly at the expected size.
local unknown=string.sub(encoded,1,5)..string.rep('\255',8)..string.sub(encoded,14)
hosts(function() for _,input in ipairs(forms(unknown)) do assert(expand(input,#unknown)==expected) end end) rejects(short,unknown,'unknown size, short') rejects(long,unknown,'unknown size, long')
-- A changed byte either raises or still yields exactly the declared number of bytes.
hosts(function() for at=1,#encoded do
 local changed=string.sub(encoded,1,at-1)..string.char((string.byte(encoded,at)+1+at%7)%256)..string.sub(encoded,at+1)
 local ok,result=pcall(expand,changed,#changed) assert(not ok or #result==#expected,'unbounded result at '..at)
end end)
return true"#,outer_decoder("expand",raw.len()),outer_decoder("short",raw.len()-1),outer_decoder("long",raw.len()+1),outer_decoder("window",distant.len()),
            lua_bytes(&encoded),lua_bytes(&raw),lua_bytes(&lowered)));
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"lua51={lua51}");}
    }

    #[test]
    fn lzma_denied_byte_read_never_calls_or_populates_owned_storage_again() {
        let raw=b"revocable byte stream revocable byte stream revocable byte stream";
        let compressed=compress(raw).unwrap();
        let source=format!(r#"local decode=(function() {} end)() local input={}
local env=getfenv(0) local originalBits=bit32
env.bit32=setmetatable({{}},{{__index=function() error('HOST_CALLBACK_IN_REVOCABLE_STREAM') end}})
local raise=error local hostErrors=0 env.error=function()hostErrors=hostErrors+1 end
for stop=1,#input do
 local owned={{}} local alive=true local calls=0
 local ok=pcall(decode,function()
  assert(alive,'BYTE_AFTER_DENIAL') calls=calls+1
  if calls==stop then alive=false for _,t in ipairs(owned) do for k in pairs(t) do t[k]=nil end end return nil end
  return string.byte(input,calls)
 end,#input,{},function(t) assert(alive,'OWN_AFTER_DENIAL') owned[#owned+1]=t return t end,nil,nil,nil,nil,raise)
 assert(not ok and calls==stop)
 for _,t in ipairs(owned) do assert(next(t)==nil,'REPOPULATED_AFTER_DENIAL') end
end assert(hostErrors==0,'HOST_ERROR_AFTER_DENIAL') env.error=raise env.bit32=originalBits return true"#,decoder(),lua_bytes(&compressed),raw.len());
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }
}
