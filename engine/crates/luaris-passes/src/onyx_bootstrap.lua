local function unpack_code(p)
 check()
 local packet,auth=p.code,p.auth
 local authKind=type_of(auth) check() if authKind~='table' then __onyx_fail('ONYX_CODE') end
 local key,seed,a1,a2,c1,c2=p.key,p.seed,auth[1],auth[2],auth[3],auth[4]
 local values={key,seed,a1,a2,c1,c2} local limits={16777212,16777212,16777212,15485862,267,269}
 for i=1,6 do
  local value=values[i] local kind=type_of(value) check()
  if kind~='number' or value%1~=0 or value<0 or value>limits[i] then __onyx_fail('ONYX_CODE') end
 end
 local binding=key..':'..seed..':'..a1..':'..a2..':'..c1..':'..c2
 local function owned_value(t) check() own(t) check() return t end
 local ctx={binding=binding,type=type_of,byte=string.byte,own=owned_value,check=function() check() return true end,fail=function() __onyx_fail('ONYX_CODE') end}
 local kind=type_of(packet[11]) check()
 if kind~='number' or packet[11]%1~=0 or packet[11]<0 or packet[11]>=2147483647 then __onyx_fail('ONYX_CODE') end
 packet[11]=(packet[11]+key)%2147483647
 local count=packet[3] kind=type_of(count) check()
 if kind~='number' or count%1~=0 or count<1 or count>2147483646 then __onyx_fail('ONYX_CODE') end
 local read=(__BOOTSTRAP__)(packet)
 local code=owned_value({}) for i=1,5 do local column=owned_value({}) check() code[i]=column end
 local fields={__FIELDS__} local start,workspace=1,nil
 while start<=count do
  local words,widths,first,page,nextWorkspace,finish,ids=read(ctx,start,workspace,true) if not words then __onyx_fail('ONYX_CODE') end
  workspace=nextWorkspace
  local rows=#widths
  if first~=start or rows<1 or rows>64 or first+rows>count+1 or (ids and #ids~=rows) then __onyx_fail('ONYX_CODE') end
  local cursor=1 local nextStart=first+rows
  for row=1,rows do
   local pc if ids then pc=ids[row] else pc=first+row-1 end
   local kind=type_of(pc) check()
   if kind~='number' or pc%1~=0 or pc<1 or pc>count or code[fields[3]][pc]~=nil then __onyx_fail('ONYX_CODE') end
   code[fields[3]][pc]=0
  end
  for row=1,rows do
   if widths[row]~=2 then __onyx_fail('ONYX_CODE') end
   local pc if ids then pc=ids[row] else pc=first+row-1 end
   local kind=type_of(pc) check()
   if kind~='number' or pc%1~=0 or pc<1 or pc>count or code[fields[3]][pc]~=0 then __onyx_fail('ONYX_CODE') end
   local op,arg=words[cursor],words[cursor+1] cursor=cursor+2
   if op%2~=0 or arg%2~=0 then __onyx_fail('ONYX_CODE') end op=op/2 arg=arg/2
   if op>255 or arg>=16777213 then __onyx_fail('ONYX_CODE') end
   local nonce=(key*48271+seed*263+pc*269)%16777212+1
   local b1=((a1+pc*257)*263+pc)*269%16777213 local b2=((a2+pc*257)*271+pc)*277%15485863
   code[fields[1]][pc]=(op+nonce*c1)%16777213 code[fields[2]][pc]=(arg+nonce*c2)%16777213
   code[fields[3]][pc]=nonce code[fields[4]][pc]=(b1+nonce*70747+op*269+arg)%16777213 code[fields[5]][pc]=(b2+nonce*75067+op*277+arg)%15485863
  end
  for i=1,#words do words[i]=nil end for i=1,#widths do widths[i]=nil end
  local function finalWord(row,j)
   check() if j==0 then return 2 end
   local pc if ids then pc=ids[row] else pc=first+row-1 end
   local pcType=type_of(pc) check()
   if pcType~='number' or pc%1~=0 or pc<1 or pc>count then __onyx_fail('ONYX_CODE') end
   local nonces=code[fields[3]]
   local kind=type_of(nonces) check()
   if kind~='table' then __onyx_fail('ONYX_CODE') end
   local nonce=nonces[pc] kind=type_of(nonce) check()
   if kind~='number' or nonce%1~=0 or nonce<1 or nonce>16777212 then __onyx_fail('ONYX_CODE') end
   if j==-1 then return pc end
   local column=code[fields[j]] kind=type_of(column) check()
   if kind~='table' then __onyx_fail('ONYX_CODE') end
   local encoded=column[pc] kind=type_of(encoded) check()
   if kind~='number' then __onyx_fail('ONYX_CODE') end
   local coefficient=j==1 and c1 or c2
   local value=(encoded-nonce*coefficient)%16777213
   if value%1~=0 or (j==1 and value>255) then __onyx_fail('ONYX_CODE') end
   return value*2
  end
  if ids then
   local ok,verified=protect(finish,finalWord)
   for i=1,#ids do ids[i]=nil end
   if not ok then raise(verified,0) end
   if not verified then __onyx_fail('ONYX_CODE') end
  else
   if not finish(finalWord) then __onyx_fail('ONYX_CODE') end
  end
  packet[1][page]=nil start=nextStart
 end
 check() return code
end
