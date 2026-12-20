local packedKind=type_of(packed)
if allowed~=nil and not allowed() then return nil end
if packedKind=='table' then
 if allowed==nil then fail('LUARIS_VM_WIRE',0) end
 local keyKind=type_of(key) if not allowed() then return nil end
 local seedKind=type_of(seed) if not allowed() then return nil end
 local opKind=type_of(opfield) if not allowed() then return nil end
 if keyKind~='number' or key%1~=0 or key<0 or key>=16777213 or seedKind~='number' or seed%1~=0 or seed<0 or seed>=16777213 or opKind~='number' or opfield%1~=0 or opfield<1 or opfield>6 then fail('LUARIS_VM_WIRE',0) end
 local function clear(t) for k in next0,t do rawset0(t,k,nil) end end
 local function own(t)
  if not allowed() then clear(t) return t end
  if owned then owned[t]=true end
  if not allowed() then if owned then rawset0(owned,t,nil) end clear(t) end return t
 end
 if not allowed() then return nil end
 local offsetKind=type_of(packed[11]) if not allowed() then return nil end
 if packed[10]~=3 or offsetKind~='number' or packed[11]%1~=0 or packed[11]<0 or packed[11]>=2147483647 then fail('LUARIS_VM_WIRE',0) end
 packed[11]=(packed[11]+key)%2147483647
 local count=packed[3] local ctx={check=allowed,own=own,type=type_of,byte=byte,fail=fail}
 local countKind=type_of(count) if not allowed() then return nil end
 if countKind~='number' or count%1~=0 or count<1 or count>2147483646 then fail('LUARIS_VM_WIRE',0) end
 local read=(__BOOTSTRAP__)(packed)
 local records=own({}) if not allowed() then return nil end
 for column=1,8 do local values=own({}) if not allowed() then return nil end records[column]=values end
 local fingerprints=own({}) if not allowed() then return nil end
 local quotients=own({}) if not allowed() then return nil end
 local start,workspace=1,nil
 while start<=count do
  local words,widths,first,page,nextWorkspace,finish,ids=read(ctx,start,workspace,true) if not words then return nil end
  workspace=nextWorkspace
  local rows=#widths local nextStart
  local function sealPage()
  if first~=start or rows<1 or rows>64 or first+rows>count+1 or (ids and #ids~=rows) then fail('LUARIS_VM_WIRE',0) end
  nextStart=first+rows
  for row=1,rows do
   local slot if ids then slot=ids[row] else slot=first+row-1 end
   local kind=type_of(slot) if not allowed() then return nil end
   if kind~='number' or slot%1~=0 or slot<1 or slot>count or records[8][slot]~=nil then fail('LUARIS_VM_WIRE',0) end
   records[8][slot]=0
  end
  local cursor=1
  for row=1,rows do
   if widths[row]~=6 then fail('LUARIS_VM_WIRE',0) end
   local slot if ids then slot=ids[row] else slot=first+row-1 end
   local kind=type_of(slot) if not allowed() then return nil end
   if kind~='number' or slot%1~=0 or slot<1 or slot>count or records[8][slot]~=0 then fail('LUARIS_VM_WIRE',0) end
   local nonce=(key*48271+seed*263+slot*269)%16777212+1
   local a,b=(key+nonce)%16777213,(seed+slot)%16777213
   local fp1,fp2=(key+slot*257)%16777213,(seed+slot*263)%15485863
   for p=1,6 do
    local word=words[cursor] cursor=cursor+1
    if word%2==0 then word=word/2 else word=-(word+1)/2 end
    -- The wire reduces modulo MOD; retain only the original representative's lift.
    quotients[(row-1)*6+p]=(word-word%16777213)/16777213
    word=word%16777213
    local normalized=word if p~=opfield and normalized==16777212 then normalized=-1 end
    fp1=(fp1*131+normalized+p)%16777213 fp2=(fp2*137+normalized+p*17)%15485863
    a,b=step(a,b,0,p) local encrypted=(word+a+b)%16777213
    a,b=step(a,b,encrypted,p) records[p][slot]=encrypted
   end
   fingerprints[slot]=fp1*15485863+fp2 records[8][slot]=nonce
  end
  clear(words) clear(widths)
  local function finalWord(row,j)
   if not allowed() then return nil end if j==0 then return 6 end
   local slot if ids then slot=ids[row] else slot=first+row-1 end
   local slotType=type_of(slot) if not allowed() then return nil end
   if slotType~='number' or slot%1~=0 or slot<1 or slot>count then fail('LUARIS_VM_WIRE',0) end
   local nonces=records[8]
   local kind=type_of(nonces) if not allowed() then return nil end
   if kind~='table' then fail('LUARIS_VM_WIRE',0) end
   local nonce=nonces[slot] kind=type_of(nonce) if not allowed() then return nil end
   if kind~='number' or nonce%1~=0 or nonce<1 or nonce>16777212 then fail('LUARIS_VM_WIRE',0) end
   if j==-1 then return slot end
   local a,b=(key+nonce)%16777213,(seed+slot)%16777213 local word
   for p=1,j do
    local column=records[p] kind=type_of(column) if not allowed() then return nil end
    if kind~='table' then fail('LUARIS_VM_WIRE',0) end
    local encoded=column[slot] kind=type_of(encoded) if not allowed() then return nil end
    if kind~='number' or encoded%1~=0 or encoded<0 or encoded>=16777213 then fail('LUARIS_VM_WIRE',0) end
    a,b=step(a,b,0,p) word=(encoded-a-b)%16777213 a,b=step(a,b,encoded,p)
   end
   local quotient=quotients[(row-1)*6+j] kind=type_of(quotient) if not allowed() then return nil end
   if kind~='number' or quotient%1~=0 or quotient< -65 or quotient>64 then fail('LUARIS_VM_WIRE',0) end
   word=word+quotient*16777213
   if word< -1073741823 or word>1073741823 then fail('LUARIS_VM_WIRE',0) end
   return word>=0 and word*2 or -word*2-1
  end
  return finish(finalWord)
  end
  local ok,verified=pcall(sealPage)
  clear(words) clear(widths) clear(quotients)
  if ids then clear(ids) end
  if not allowed() then return nil end
  if not ok then fail(verified,0) end
  if not verified then return nil end
  packed[1][page]=nil start=nextStart
 end
 if not admissions then admissions=own(meta({},{__mode='k'})) if not allowed() then return nil end end
 local proof=own({key,seed,fingerprints,opfield}) if not allowed() then return nil end admissions[records]=proof
 return records
end
