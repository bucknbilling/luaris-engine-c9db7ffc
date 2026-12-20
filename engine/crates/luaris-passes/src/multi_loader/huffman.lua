local function __NAME__(input,count)
 if count~=__ENCODED__ then error('LUARIS_PAYLOAD_STREAM',0) end
 local widths={__LENGTHS__} local counts,firsts,bases,symbols,fast={},{},{},{},{}
 local floor,type_=math.floor,type
 local B=buffer local native=type_(B)=='table' and type_(B.readu8)=='function' and type_(input)=='buffer'
 if not native and type_(input)~='table' then error('LUARIS_PAYLOAD_STREAM',0) end
 for symbol=0,255 do
  local width=widths[symbol+1]
  if type_(width)~='number' or width%1~=0 or width<0 or width>24 then error('LUARIS_PAYLOAD_STREAM',0) end
  if width>0 then counts[width]=(counts[width] or 0)+1 end
 end
 local code,base=0,0
 for width=1,24 do
  code=(code+(counts[width-1] or 0))*2 firsts[width]=code bases[width]=base
  if code+(counts[width] or 0)>2^width then error('LUARIS_PAYLOAD_STREAM',0) end
  for symbol=0,255 do if widths[symbol+1]==width then
   symbols[base+1]=symbol local current=code+base-bases[width]
   if width<=8 then for suffix=0,2^(8-width)-1 do fast[current*2^(8-width)+suffix+1]=symbol*32+width end end
   base=base+1
  end end
 end
 if base<2 or code+(counts[24] or 0)~=16777216 then error('LUARIS_PAYLOAD_STREAM',0) end
 local position,produced,accumulator,bits,last=0,0,0,0,nil
 local function raw()
  if position>=count then error('LUARIS_PAYLOAD_STREAM',0) end
  local value
  if native then value=B.readu8(input,position) else value=input[position+1] end position=position+1
  if type_(value)~='number' or value%1~=0 or value<0 or value>255 then error('LUARIS_PAYLOAD_STREAM',0) end
  return value
 end
 local function take(_,index)
  if index==produced and produced>0 then return last end
  if index~=produced+1 or index>__RAW__ then error('LUARIS_PAYLOAD_STREAM',0) end
  while bits<8 and position<count do accumulator=accumulator*256+raw() bits=bits+8 end
  local value
  if bits>=8 then
   local entry=fast[floor(accumulator/2^(bits-8))+1]
   if entry then local width=entry%32 bits=bits-width accumulator=accumulator%2^bits value=floor(entry/32) end
  end
  if value==nil then
   local current=0
   for width=1,24 do
    if bits==0 then accumulator=raw() bits=8 end
    bits=bits-1 current=current*2+floor(accumulator/2^bits) accumulator=accumulator%2^bits
    local offset=current-firsts[width]
    if offset>=0 and offset<(counts[width] or 0) then value=symbols[bases[width]+offset+1] break end
   end
   if value==nil then error('LUARIS_PAYLOAD_STREAM',0) end
  end
  produced=produced+1 last=value
  if produced==__RAW__ and (position~=count or bits>7 or accumulator~=0) then error('LUARIS_PAYLOAD_STREAM',0) end
  return value
 end
 local function finish()
  if produced~=__RAW__ then error('LUARIS_PAYLOAD_STREAM',0) end
 end
 return setmetatable({},{__index=take,__metatable=false}),finish
end
