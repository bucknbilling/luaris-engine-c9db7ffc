-- LZMA1 format from the public-domain LZMA SDK; fixed lc=3/lp=0/pb=2.
return function(read,compressed,expected,own,output,probabilities,buf,inputBuffer,raise)
 local position=0
 local readBuffer=buf and buf.readu8
 raise=raise or error
 local function fail() raise('LUARIS_PAYLOAD_STREAM',0) end
 local function byte()
  if position>=compressed then fail() end
  local value if inputBuffer then value=readBuffer(inputBuffer,position) else value=read() end
  if value==nil or value%1~=0 or value<0 or value>255 then fail() end
  position=position+1 return value
 end
 if byte()~=93 then fail() end
 local dictionary=0 for i=0,3 do dictionary=dictionary+byte()*256^i end
 if dictionary<4096 or dictionary>67108864 then fail() end
 local size,unknown,highZero=0,true,true
 for i=0,7 do local value=byte() unknown=unknown and value==255 if i<4 then size=size+value*256^i else highZero=highZero and value==0 end end
 if not unknown and (not highZero or size~=expected) then fail() end
 probabilities=probabilities or own({})
 if not output then if buf then output=buf.create(expected) else output=own({}) end end local on=0
 local range,code=4294967295,0
 if byte()~=0 then fail() end
 for i=1,4 do code=code*256+byte() end
 local function bit(index)
  local probability=probabilities[index] or 1024
  local quotient=range/2048 local bound=(quotient-quotient%1)*probability local value
  if code<bound then
   range=bound local change=(2048-probability)/32 probabilities[index]=probability+change-change%1 value=0
  else
   range=range-bound code=code-bound local change=probability/32 probabilities[index]=probability-change+change%1 value=1
  end
  if range<16777216 then range=range*256 code=code*256+byte() end
  if code>=range then fail() end return value
 end
 local function tree(base,bits)
  local symbol=1 for i=1,bits do symbol=symbol*2+bit(base+symbol) end return symbol-2^bits
 end
 local function reverse(base,bits)
  local symbol,value,power=1,0,1
  for i=1,bits do local b=bit(base+symbol) symbol=symbol*2+b value=value+b*power power=power*2 end return value
 end
 local function direct(bits)
  local value=0
  for i=1,bits do
   range=(range-range%2)/2 local b=0 if code>=range then code=code-range b=1 end value=value*2+b
   if range<16777216 then range=range*256 code=code*256+byte() end
   if code>=range then fail() end
  end return value
 end
 local function length(base,pos)
  if bit(base)==0 then return tree(base+2+pos*8,3) end
  if bit(base+1)==0 then return 8+tree(base+130+pos*8,3) end
  return 16+tree(base+258,8)
 end
 local function copy(distance,count)
  if distance>=on or distance>=dictionary or count>expected-on then fail() end
  if buf then
   local start=on-distance-1 local available=distance+1
   while count>0 do
    local size=count if size>available then size=available end
    buf.copy(output,on,output,start,size) on=on+size count=count-size available=available+size
   end
  else for i=1,count do on=on+1 output[on]=output[on-distance-1] end end
 end
 local state,rep0,rep1,rep2,rep3=0,0,0,0,0
 while true do
  local pos=on%4
  if bit(state*16+pos)==0 then
   if on>=expected then fail() end
   local previous=0 if on>0 then if buf then previous=buf.readu8(output,on-1) else previous=output[on] end end
   local base=1846+(previous-previous%32)/32*768 local symbol=1
   if state>=7 then
    if rep0>=on then fail() end local matched
    if buf then matched=buf.readu8(output,on-rep0-1) else matched=output[on-rep0] end
    while symbol<256 do
     local expectedBit=(matched-matched%128)/128 matched=matched*2%256
     local b=bit(base+256+expectedBit*256+symbol) symbol=symbol*2+b
     if b~=expectedBit then break end
    end
   end
   while symbol<256 do symbol=symbol*2+bit(base+symbol) end
   if buf then buf.writeu8(output,on,symbol-256) else output[on+1]=symbol-256 end on=on+1
   if state<4 then state=0 elseif state<10 then state=state-3 else state=state-6 end
  else
   local count
   if bit(192+state)==1 then
    if bit(204+state)==0 then
     if bit(240+state*16+pos)==0 then
      if state<7 then state=9 else state=11 end count=1
     end
    else
     local distance
     if bit(216+state)==0 then distance=rep1
     else
      if bit(228+state)==0 then distance=rep2 else distance=rep3 rep3=rep2 end
      rep2=rep1
     end
     rep1=rep0 rep0=distance
    end
    if not count then count=length(1332,pos)+2 if state<7 then state=8 else state=11 end end
   else
    rep3,rep2,rep1=rep2,rep1,rep0 count=length(818,pos)+2
    if state<7 then state=7 else state=10 end
    local slotState=count-2 if slotState>3 then slotState=3 end
    local slot=tree(432+slotState*64,6)
    if slot<4 then rep0=slot else
     local bits=(slot-slot%2)/2-1 rep0=(2+slot%2)*2^bits
     if slot<14 then rep0=rep0+reverse(688+rep0-slot-1,bits)
     else rep0=rep0+direct(bits-4)*16+reverse(802,4) end
     if rep0==4294967295 then
      if on~=expected or code~=0 or position~=compressed then fail() end
      for index=0,7989 do probabilities[index]=nil end return output,on
     end
    end
   end
   copy(rep0,count)
  end
 end
end
