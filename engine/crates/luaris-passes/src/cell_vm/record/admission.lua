(function(packet,field)
 local makeHash=__HASH__ local hash
 local decodeLzma=(function() __LZMA__ end)()
 local makeOrder=(function() __ORDER__ end)()
 local pages,digests,limit,coeff,salt1,salt2,intense,key,dictionary,lengths,expected,directory=packet[1],packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[11],packet[12],packet[13],packet[14],packet[15]
 local counts,firsts,bases,symbols,fast,bindings,starts,wordLimits,ready,busy,integerBook,tokenBook,groupMap,groupOffset,pending
 local proofPhase={}
 local integerLengths=packet[16]
 local orderIndex=packet[17] local orderContext,forward,inverse
 local floor,concat,pcall_,char,raise=math.floor,table.concat,pcall,string.char,error
 local function bad(ctx) ctx.fail('LUARIS_VM_RECORD',0) end
 local function kind(ctx,value,wanted)
  local actual=ctx.type(value) if not ctx.check() then return false end
  if actual~=wanted then bad(ctx) end return true
 end
 local function checkedHash(text,ctx,words)
  if not hash then hash=makeHash(ctx) end
  if not ctx.check() then return nil end
  return hash(text,ctx,words)
 end
 local function digest(ctx,text,wanted,words)
  local ok,value=pcall_(checkedHash,text,ctx,words)
  if not ctx.check() then return false end
  if not ok or value~=wanted then bad(ctx) end return true
 end
 local function book(ctx,text,limit)
  local out=ctx.own({}) if not ctx.check() then return nil end
  for i=1,5 do out[i]=ctx.own({}) if not ctx.check() then return nil end end
  local counts,firsts,bases,symbols,fast=out[1],out[2],out[3],out[4],out[5]
  local widths=ctx.own({}) if not ctx.check() then return nil end
  local group
  for symbol=0,limit-1 do
   -- Four widths share one validated group; decode it once.
   if symbol%4==0 then
    group=field(ctx,text,floor(symbol/4)*5+1,5) if not group then return nil end
    if group>4294967295 then bad(ctx) end
   end
   local width=floor(group/256^(symbol%4))%256
   if width>24 then bad(ctx) end widths[symbol+1]=width
   if width>0 then counts[width]=(counts[width] or 0)+1 end
  end
  local code,base=0,0
  for width=1,24 do
   code=(code+(counts[width-1] or 0))*2 firsts[width]=code bases[width]=base
   if code+(counts[width] or 0)>2^width then bad(ctx) end
   for symbol=0,limit-1 do if widths[symbol+1]==width then
    symbols[base+1]=symbol local current=code+base-bases[width]
    if width<=8 then for suffix=0,2^(8-width)-1 do fast[current*2^(8-width)+suffix+1]=symbol*32+width end end
    base=base+1
   end end
  end
  if base<2 then bad(ctx) end for i=1,limit do widths[i]=nil end
  return out
 end
 local function prepare(ctx)
  if busy then bad(ctx) end busy=true
  if not kind(ctx,pages,'table') or not kind(ctx,digests,'table') or not kind(ctx,dictionary,'string') or not kind(ctx,lengths,'string') or not kind(ctx,expected,'string') or not kind(ctx,key,'number') then return false end
  if not kind(ctx,limit,'number') or not kind(ctx,coeff,'number') or not kind(ctx,salt1,'number') or not kind(ctx,salt2,'number') or not kind(ctx,intense,'boolean') then return false end
  if not kind(ctx,directory,'string') or not kind(ctx,integerLengths,'string') then return false end
  if orderIndex~=nil and not kind(ctx,orderIndex,'string') then return false end
  if limit%1~=0 or limit<1 or limit>2147483646 or coeff%1~=0 or coeff<1 or coeff>239 or salt1%1~=0 or salt1<1 or salt1>16777212 or salt2%1~=0 or salt2<1 or salt2>15485862 then bad(ctx) end
  if key%1~=0 or key<1 or key>=2147483647 or #dictionary%5~=0 or #dictionary>20480 or (#lengths~=0 and #lengths~=320) or #expected~=32 then bad(ctx) end
  if (#integerLengths~=0 and #integerLengths~=40) or (#integerLengths~=0 and #lengths==0) then bad(ctx) end
  if orderIndex and (#orderIndex<10 or #orderIndex>limit*6+4096) then bad(ctx) end
  local pagesCount=#directory/10
  if pagesCount%1~=0 or pagesCount<1 or pagesCount>limit then bad(ctx) end
  if #pages~=pagesCount or #digests~=pagesCount then bad(ctx) end
  bindings=ctx.own({}) if not ctx.check() then return false end
  for i=1,pagesCount do
   if not kind(ctx,digests[i],'string') then return false end
   if #digests[i]~=40 then bad(ctx) end bindings[i]=digests[i]
  end
  local binding=ctx.binding if binding==nil then binding='' end
  if not kind(ctx,binding,'string') then return false end
  local version=orderIndex and (#orderIndex..':v2:') or 'v1:'
  local header=limit..':'..coeff..':'..salt1..':'..salt2..':'..(intense and 'true' or 'false')..':'..key..':'..binding..':'..#dictionary..':'..#lengths..':'..#directory..':'..#integerLengths..':'..version..dictionary..lengths..directory..integerLengths..(orderIndex or '')..concat(bindings)
  if not digest(ctx,header,expected) then return false end
  if orderIndex then
   orderContext=ctx
   local checked={
    check=function()
     if not orderContext.check() then return false end
     if pending~=true then bad(orderContext) return false end return true
    end,
    byte=function(...)return orderContext.byte(...)end,
    type=function(value)return orderContext.type(value)end,
    fail=function(...)return orderContext.fail(...)end
   }
   -- One index query span reuses the groups it decoded; every read still passes
   -- the owner gate, and each later span decodes the live index again. Owned
   -- scratch, so a revocation purge also clears an interrupted span. Locals of
   -- this function only, so no host closure gains another upvalue.
   local groups=ctx.own({}) if not ctx.check() then return false end
   local function forget()
    local count=groups[0] or 0
    for i=1,count do local key=groups[-i] if key~=nil then groups[key]=nil end groups[-i]=nil end
    groups[0]=nil
   end
   local size=field(checked,orderIndex,1,5) if size==nil then return false end
   if size<9 or size>limit*5+4096 or #orderIndex~=5+floor((size+3)/4)*5 then bad(ctx) end
   local group,cached=-1,0
   local function readIndex(at)
    local ctx=checked if not ctx.check() then return nil end
    if at%1~=0 or at<1 or at>size then bad(ctx) end
    local current=floor((at-1)/4)
    if current~=group then
     local word=groups[current+1]
     if word==nil then
      local value=field(ctx,orderIndex,current*5+6,5) if value==nil then return nil end
      if value>4294967295 then bad(ctx) end
      local mask=(key*271+(current+1)*263+salt1*277+salt2*281)%2147483647
      word=(value-mask)%4294967296
      if current==floor((size-1)/4) and size%4~=0 and word>=256^(size%4) then bad(ctx) end
      local count=(groups[0] or 0)+1
      groups[current+1]=word groups[0]=count groups[-count]=current+1
     end
     cached=word group=current
    end
    return floor(cached/256^((at-1)%4))%256
   end
   orderContext=ctx
   local rawForward,rawInverse=makeOrder(readIndex,limit,size,function()bad(orderContext)end)
   forget()
   if not ctx.check() then return false end
   if not rawForward or not rawInverse then bad(ctx) end
   forward=function(position) forget() local value=rawForward(position) forget() return value end
   inverse=function(position,first,last)
    if first then forget() end
    local value=rawInverse(position) if last then forget() end return value
   end
  end
  starts=ctx.own({}) wordLimits=ctx.own({}) if not ctx.check() then return false end
  for page=1,pagesCount do
   local start=field(ctx,directory,(page-1)*10+1,5) if not start then return false end
   local words=field(ctx,directory,(page-1)*10+6,5) if not words then return false end
   if start<1 or start>limit or words<1 or words>1048576 or (page==1 and start~=1) or (page>1 and start<=starts[page-1]) then bad(ctx) end
   starts[page]=start wordLimits[page]=words
  end
  starts[pagesCount+1]=limit+1
  for page=1,pagesCount do
   local rows=starts[page+1]-starts[page]
   if rows<1 or rows>64 or wordLimits[page]<rows or (rows>1 and wordLimits[page]>65536) then bad(ctx) end
  end
  if #lengths~=0 then
   local value=book(ctx,lengths,256) if not value then return false end
   tokenBook=value
   counts,firsts,bases,symbols,fast=value[1],value[2],value[3],value[4],value[5]
  end
  if #integerLengths~=0 then integerBook=book(ctx,integerLengths,32) if not integerBook then return false end end
  ready=true busy=false return true
 end
 local function admit(ctx,id,workspace,sequential)
  if pending~=nil then pending=false bad(ctx) return nil end
  pending=true
  if not ready and not prepare(ctx) then return nil end
  if orderIndex then orderContext=ctx end
  if id%1~=0 or id<1 or id>limit or (sequential~=nil and sequential~=true) then bad(ctx) end
  local requested=id
  if forward and not sequential then
   local position=forward(id-1) if position==nil or not ctx.check() then return nil end
   id=position+1
  end
  local low,high,page=1,#wordLimits,1
  while low<=high do local middle=floor((low+high)/2) if starts[middle]<=id then page=middle low=middle+1 else high=middle-1 end end
  local first,rows,maxWords=starts[page],starts[page+1]-starts[page],wordLimits[page]
  local ids
  if inverse then
   if workspace then
    if not kind(ctx,workspace,'table') then return nil end
   else workspace=ctx.own({}) if not ctx.check() then return nil end end
   ids=workspace[8]
   if ids then
    if not kind(ctx,ids,'table') then return nil end
    for row=1,#ids do ids[row]=nil end
   else ids=ctx.own({}) if not ctx.check() then return nil end workspace[8]=ids end
   local found=0
   for row=1,rows do
    local physical=inverse(first+row-2,row==1,row==rows) if physical==nil or not ctx.check() then return nil end
    if physical%1~=0 or physical<0 or physical>=limit then bad(ctx) end
    ids[row]=physical+1 if physical+1==requested then found=found+1 end
   end
   if not sequential and found~=1 then bad(ctx) end
  end
  local blob=pages[page]
  if not kind(ctx,blob,'string') then return nil end
  if (#blob-11)%5~=0 or #blob<16 then bad(ctx) end
  local finish=field(ctx,blob,1,5) if not finish then return nil end
  local decoded=field(ctx,blob,6,5) if not decoded then return nil end
  local codec=field(ctx,blob,11,1) if not codec then return nil end
  if finish<1 or decoded<1 or codec>6 or floor((finish+3)/4)*5+11~=#blob then bad(ctx) end
  if codec==2 then
   if not integerBook or decoded>maxWords*80+rows*56 or finish~=floor((decoded+7)/8) then bad(ctx) end
  elseif codec==6 then
   if integerBook or not tokenBook or decoded>(maxWords+rows*3+1)*56 or finish~=floor((decoded+7)/8) then bad(ctx) end
  elseif codec==4 or codec==5 then
   if integerBook or counts or decoded>maxWords*6+rows*12+16 then bad(ctx) end
  elseif integerBook or decoded>maxWords*6+rows*5 then bad(ctx) end
  if codec==4 or codec==5 or codec==6 then
   if #dictionary~=0 and not groupMap then
    groupOffset=(key*48271+salt1*263+salt2)%2147483646+1
    local mapping=ctx.own({}) if not ctx.check() then return nil end
    local seen=ctx.own({}) if not ctx.check() then return nil end
    local count=#dictionary/5
    for rank=0,count-1 do
     local word=field(ctx,dictionary,rank*5+1,5) if not word then return nil end
     if word>=2147483647 then bad(ctx) end
     word=(word-(key*48271+(rank+1)*263+salt1)%2147483647)%2147483647
     local encoded=(word+groupOffset)%2147483647
     if seen[encoded] then bad(ctx) end seen[encoded]=true mapping[(rank+groupOffset)%2147483647]=encoded
    end
    local rank=0
    for word=0,count-1 do if not seen[(word+groupOffset)%2147483647] then
     while rank<count and (mapping[(rank+groupOffset)%2147483647]-groupOffset)%2147483647<count do rank=rank+1 end
     if rank>=count then bad(ctx) end mapping[mapping[(rank+groupOffset)%2147483647]]=(word+groupOffset)%2147483647 rank=rank+1
    end end
    for index=0,count-1 do seen[mapping[(index+groupOffset)%2147483647]]=nil end
    groupMap=mapping
   end
  end
  local position,group,cached=0,-1,0
  local mask=(key+page*269)%2147483646+1 local salt=(key*257+page*263)%2147483646+1
  local accumulator,bits=0,0
  local function raw()
   if position>=finish then bad(ctx) end local current=floor(position/4)
   if current~=group then
    local value=field(ctx,blob,current*5+12,5) if not value then return nil end
    if value>4294967295 then bad(ctx) end cached=value group=current
   end
   local value=floor(cached/256^(position%4))%256 position=position+1
   mask=(mask*48271+position*31+salt)%2147483647 return (value-mask%256)%256
  end
  local tokenCount=0
  local function nextByte()
   tokenCount=tokenCount+1
   if not counts then return raw() end
   while bits<8 and position<finish do local value=raw() if value==nil then return nil end accumulator=accumulator*256+value bits=bits+8 end
   if bits>=8 then
    local value=fast[floor(accumulator/2^(bits-8))+1]
    if value then local width=value%32 bits=bits-width accumulator=accumulator%2^bits return floor(value/32) end
   end
   local code=0
   for width=1,24 do
    if bits==0 then local value=raw() if value==nil then return nil end accumulator=value bits=8 end
    bits=bits-1 code=code*2+floor(accumulator/2^bits) accumulator=accumulator%2^bits
    local offset=code-firsts[width]
    if offset>=0 and offset<(counts[width] or 0) then return symbols[bases[width]+offset+1] end
   end bad(ctx)
  end
  local inflated,tokenPosition
  if workspace then
   if not kind(ctx,workspace,'table') then return nil end
  else workspace=ctx.own({}) if not ctx.check() then return nil end end
  local function scratch(index)
   local value=workspace[index]
   if value then if not kind(ctx,value,'table') then return nil end
   else value=ctx.own({}) if not ctx.check() then return nil end workspace[index]=value end
   return value
  end
  if codec==1 or codec==3 or codec==4 then
   inflated=scratch(4) if not inflated then return nil end
   if codec==3 or codec==4 then
    local models=scratch(5) if not models then return nil end
    local function materialize()
     local length=0
     for i=0,3 do local value=nextByte() if value==nil then return nil end length=length+value*256^i end
     if length<18 or length>decoded+1024 then bad(ctx) end
     return decodeLzma(nextByte,length,decoded,ctx.own,inflated,models,nil,nil,ctx.fail)
    end
    local ok,value,count=pcall_(materialize)
    if not ctx.check() then return nil end
    if not ok or value~=inflated or count~=decoded then bad(ctx) end
   else
   while #inflated<decoded do
    local flags=nextByte() if flags==nil then return nil end
    for bit=0,7 do
     if #inflated==decoded then
      local padding=nextByte() if padding==nil then return nil end
      if floor(flags/2^bit)%2~=1 or padding~=32 then bad(ctx) end
     elseif floor(flags/2^bit)%2==1 then
      local value=nextByte() if value==nil then return nil end inflated[#inflated+1]=value
     else
      local high=nextByte() if high==nil then return nil end
      local low=nextByte() if low==nil then return nil end
      local size=nextByte() if size==nil then return nil end size=size+4
      local offset=high*256+low
      if offset<1 or offset>#inflated or #inflated+size>decoded then bad(ctx) end
      for i=1,size do inflated[#inflated+1]=inflated[#inflated-offset+1] end
     end
    end
   end
   end
   if position~=finish or (counts and (bits>7 or accumulator~=0)) then bad(ctx) end
   tokenPosition=0 nextByte=function()
    tokenPosition=tokenPosition+1 if tokenPosition>decoded then bad(ctx) end return inflated[tokenPosition]
   end
  end
  local function integer(maximum)
   maximum=maximum or 2147483647
   local value,scale=0,1
   for i=1,5 do
    local part=nextByte() if part==nil then return nil end value=value+(part%128)*scale
    if value>=maximum then bad(ctx) end
    if part<128 then if i>1 and part==0 then bad(ctx) end return value end scale=scale*128
   end bad(ctx)
  end
  local consumed=0
  if codec==2 or codec==6 then
   local function take(width)
    if consumed+width>decoded then bad(ctx) end
    while bits<width do local value=raw() if value==nil then return nil end accumulator=accumulator*256+value bits=bits+8 end
    bits=bits-width consumed=consumed+width
    local value=floor(accumulator/2^bits) accumulator=accumulator%2^bits return value
   end
   local function symbol(book)
    if decoded-consumed>=8 then
     while bits<8 do local value=raw() if value==nil then return nil end accumulator=accumulator*256+value bits=bits+8 end
     local value=book[5][floor(accumulator/2^(bits-8))+1]
     if value then local width=value%32 take(width) return floor(value/32) end
    end
    local code=0
    for width=1,24 do
     local bit=take(1) if bit==nil then return nil end code=code*2+bit
     local offset=code-book[2][width]
     if offset>=0 and offset<(book[1][width] or 0) then return book[4][book[3][width]+offset+1] end
    end bad(ctx)
   end
   if codec==6 then
    integer=function(maximum)
     local width=symbol(tokenBook) if width==nil then return nil end
     if width>32 then bad(ctx) end
     local value=0
     if width>0 then local low=take(width-1) if low==nil then return nil end value=2^(width-1)+low end
     if value>=(maximum or 2147483647) then bad(ctx) end return value
    end
   else
    nextByte=function() return symbol(tokenBook) end
    integer=function()
     local width=symbol(integerBook) if width==nil then return nil end
     if width==0 then return 0 end
     local low=take(width-1) if low==nil then return nil end
     local value=2^(width-1)+low if value>=2147483647 then bad(ctx) end return value
    end
   end
  end
  local words=scratch(1) if not words then return nil end
  local widths=scratch(2) if not widths then return nil end
  local parts=scratch(3) if not parts then return nil end
  local packed,place,byteCount=0,1,0
  local function put(value)
   packed=packed+value*place place=place*256 byteCount=byteCount+1
   if place==4294967296 then parts[#parts+1]=packed packed=0 place=1 end
  end
  local function canonical(value)
   while value>=128 do put(value%128+128) value=floor(value/128) end put(value)
  end
  local groupHeaders,rowStarts
  if codec==4 or codec==5 or codec==6 then
   groupHeaders=scratch(6) rowStarts=scratch(7) if not groupHeaders or not rowStarts then return nil end
   local groups=integer() if not groups then return nil end
   if groups<1 or groups>rows then bad(ctx) end
   local total=0
   for group=1,groups do
    local count=integer() if not count then return nil end
    local width=integer() if not width then return nil end
    if count<1 or count>rows-total or width<1 or width>maxWords then bad(ctx) end total=total+count
    groupHeaders[#groupHeaders+1]=count groupHeaders[#groupHeaders+1]=width
    local previous=0
    for i=1,count do
     local delta=integer() if delta==nil then return nil end
     local id=previous+delta if id>=rows or (i>1 and delta==0) or widths[id+1] then bad(ctx) end
     groupHeaders[#groupHeaders+1]=id+1 widths[id+1]=width previous=id
    end
   end
   if total~=rows then bad(ctx) end
   local offset=1
   for row=1,rows do
    local width=widths[row] if not width or width>maxWords-offset+1 then bad(ctx) end
    rowStarts[row]=offset offset=offset+width
   end
   if offset~=maxWords+1 then bad(ctx) end
   local at=1
   for group=1,groups do
    local count,width=groupHeaders[at],groupHeaders[at+1]
    for column=1,width do
     local previous=0
     for i=1,count do
      local delta=integer(4294967296) if delta==nil then return nil end
      if delta%2==0 then delta=delta/2 else delta=-(delta+1)/2 end
      local value=previous+delta if value< -1073741823 or value>1073741823 then bad(ctx) end previous=value
      local unsigned=value>=0 and value*2 or -value*2-1
      if groupMap then local mapped=groupMap[(unsigned+groupOffset)%2147483647] if mapped~=nil then unsigned=(mapped-groupOffset)%2147483647 end end
      words[rowStarts[groupHeaders[at+i+1]]+column-1]=unsigned
     end
    end at=at+count+2
   end
   for row=1,rows do
    if ids then canonical(ids[row]) end
    canonical(widths[row])
    for column=1,widths[row] do canonical(words[rowStarts[row]+column-1]) end
   end
  else
  local previousStart,previousWidth=1,0
  for row=1,rows do
   local size=integer() if not size then return nil end
   if size<1 or size>maxWords-#words then bad(ctx) end widths[row]=size
   if ids then canonical(ids[row]) end canonical(size)
   local start=#words+1
   for i=1,size do
    local symbol=nextByte() if symbol==nil then return nil end local value
    if symbol<128 then value=symbol
    elseif symbol==253 then
     local delta=integer() if delta==nil then return nil end
     if delta%2==0 then delta=delta/2 else delta=-(delta+1)/2 end
     value=(i<=previousWidth and words[previousStart+i-1] or 0)+delta
     if value<0 or value>=2147483647 then bad(ctx) end
    elseif symbol==255 then
     value=integer() if value==nil then return nil end
     if value<128 then local index=#words-value if index<1 then bad(ctx) end value=words[index] end
    else
     local entry=symbol-128 if symbol==254 then entry=integer() if entry==nil then return nil end entry=entry+125 end
     if entry*5+5>#dictionary then bad(ctx) end
     value=field(ctx,dictionary,entry*5+1,5) if not value then return nil end if value>=2147483647 then bad(ctx) end
     value=(value-(key*48271+(entry+1)*263+salt1)%2147483647)%2147483647
    end words[#words+1]=value canonical(value)
   end
   previousStart,previousWidth=start,size
  end
  end
  if codec==2 or codec==6 then
   if consumed~=decoded or position~=finish or bits>7 or accumulator~=0 then bad(ctx) end
  elseif inflated then
   if tokenPosition~=decoded then bad(ctx) end
  elseif tokenCount~=decoded or position~=finish or (counts and (bits>7 or accumulator~=0)) then bad(ctx) end
  if #words~=maxWords then bad(ctx) end
  local wanted=''
  for group=0,7 do
   local value=field(ctx,bindings[page],group*5+1,5) if not value then return nil end
   if value>4294967295 then bad(ctx) end
   wanted=wanted..char(value%256,floor(value/256)%256,floor(value/65536)%256,floor(value/16777216)%256)
  end
  if place~=1 then parts[#parts+1]=packed end
  if not digest(ctx,parts,wanted,byteCount) then return nil end
  if pending~=true then bad(ctx) return nil end
  for i=1,#parts do parts[i]=nil end
  if groupHeaders then for i=1,#groupHeaders do groupHeaders[i]=nil end for i=1,#rowStarts do rowStarts[i]=nil end end
  if inflated then for i=1,#inflated do inflated[i]=nil end end
  local used=false local finish
  local function clearParts() for i=1,#parts do parts[i]=nil end end
  finish=function(get)
   if used or pending~=proofPhase then pending=false clearParts() bad(ctx) return false end
   used=true
   local function healthy()
    if not ctx.check() then return false end
    if pending~=proofPhase then bad(ctx) return false end
    return true
   end
   local function verify()
    if not healthy() then return false end
    -- Compiler-owned getters validate their fields; host callbacks must not receive raw words.
    clearParts() packed,place,byteCount=0,1,0
    local total=0
    for row=1,rows do
     if ids then
      local physical=get(row,-1) if not healthy() then return false end
      if physical%1~=0 or physical<1 or physical>limit then bad(ctx) return false end
      canonical(physical)
     end
     local width=get(row,0) if not healthy() then return false end
     if width%1~=0 or width<1 or width>maxWords-total then bad(ctx) return false end
     total=total+width canonical(width)
     for column=1,width do
      local word=get(row,column) if not healthy() then return false end
      if word%1~=0 or word<0 or word>=2147483647 then bad(ctx) return false end
      canonical(word)
     end
    end
    if total~=maxWords then bad(ctx) return false end
    if place~=1 then parts[#parts+1]=packed end
    return digest(ctx,parts,wanted,byteCount)
   end
   local ok,valid=pcall_(verify)
   clearParts()
   if not ctx.check() then pending=false return false end
   if not ok or valid~=true or pending~=proofPhase then pending=false bad(ctx) return false end
   pending=nil return true
  end
  pending=proofPhase
  return words,widths,first,page,workspace,finish,ids
 end
 return function(ctx,id,workspace,sequential)
  if not orderIndex then return admit(ctx,id,workspace,sequential) end
  -- Index callbacks use the current admission only. A nested attempt restores
  -- the outer context while its poisoned pending latch stops that admission.
  local previous=orderContext
  local ok,a,b,c,d,e,f,g=pcall_(admit,ctx,id,workspace,sequential)
  orderContext=previous
  if not ok then raise(a,0) end
  if a==nil then return nil end
  return a,b,c,d,e,f,g
 end
end)
