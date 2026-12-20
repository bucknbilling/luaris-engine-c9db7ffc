return function(readByte,count,byteLength,fail)
 local floor=math.floor
 local function bad() fail('LUARIS_VM_RECORD',0) return nil end
 if count%1~=0 or count<0 or count>2147483646 or byteLength%1~=0 or byteLength<9 then return bad() end
 local function byte(at)
  if at<1 or at>byteLength then return bad() end
  local value=readByte(at) if value==nil then return nil end
  if value%1~=0 or value<0 or value>255 then return bad() end return value
 end
 local function u32(at)
  local a=byte(at) if a==nil then return nil end
  local b=byte(at+1) if b==nil then return nil end
  local c=byte(at+2) if c==nil then return nil end
  local d=byte(at+3) if d==nil then return nil end
  return a+b*256+c*65536+d*16777216
 end
 local n=u32(1) if n==nil then return nil end
 local classes=u32(5) if classes==nil then return nil end
 local levels=byte(9) if levels==nil then return nil end
 if n~=count or classes>n or (n==0 and classes~=0) or (n>0 and classes==0) or levels>31 then return bad() end
 local width,span=0,1 while span<classes do width=width+1 span=span*2 end
 if width~=levels then return bad() end
 local planeSize,checkpointCount=floor((n+7)/8),floor(n/256)+1
 if byteLength~=9+levels*(4+planeSize+4*checkpointCount) then return bad() end
 local power,pop={[0]=1},{[0]=0}
 for i=1,8 do power[i]=power[i-1]*2 end
 for i=1,255 do pop[i]=pop[floor(i/2)]+i%2 end
 local zeros,planes,checkpoints={},{},{} local at=10
 for level=1,levels do
  local zero=u32(at) if zero==nil then return nil end
  if zero>n then return bad() end
  zeros[level]=zero at=at+4 planes[level]=at at=at+planeSize checkpoints[level]=at at=at+checkpointCount*4
  local ones=0
  for offset=0,planeSize-1 do
   if offset%32==0 then
    local checkpoint=u32(checkpoints[level]+floor(offset/32)*4) if checkpoint==nil then return nil end
    if checkpoint~=ones then return bad() end
   end
   local value=byte(planes[level]+offset) if value==nil then return nil end
   local valid=n-offset*8 if valid>8 then valid=8 end
   if value>=power[valid] then return bad() end ones=ones+pop[value]
  end
  if n%256==0 then
   local checkpoint=u32(checkpoints[level]+(checkpointCount-1)*4) if checkpoint==nil then return nil end
   if checkpoint~=ones then return bad() end
  end
  if zero~=n-ones then return bad() end
 end
 local function rank(level,position)
  local block=floor(position/256) local tail=position-block*256
  local ones=u32(checkpoints[level]+block*4) if ones==nil then return nil end
  if ones>block*256 then return bad() end
  local whole=floor(tail/8) local start=planes[level]+block*32
  for offset=0,whole-1 do
   local value=byte(start+offset) if value==nil then return nil end ones=ones+pop[value]
  end
  local partial=tail%8
  if partial>0 then
   local value=byte(start+whole) if value==nil then return nil end ones=ones+pop[value%power[partial]]
  end
  if ones>position then return bad() end return ones
 end
 local function prefix(level,block,bit)
  local ones=u32(checkpoints[level]+block*4) if ones==nil then return nil end
  if ones>block*256 then return bad() end
  if bit==1 then return ones end return block*256-ones
 end
 local lastOrdinal,lastPosition={},{}
 local function selectBit(level,bit,ordinal)
  local total=bit==1 and n-zeros[level] or zeros[level]
  if ordinal<0 or ordinal>=total then return bad() end
  local key=level*2+bit
  if (n<=256 or total*32>=n) and lastOrdinal[key]~=nil and ordinal==lastOrdinal[key]+1 then
   local previous=lastPosition[key] local first=previous+1
   local boundary=(floor(previous/256)+1)*256 if boundary>n then boundary=n end
   if first<boundary then
    local start=floor(first/8) local last=floor((boundary-1)/8)
    for offset=start,last do
     local value=byte(planes[level]+offset) if value==nil then return nil end
     local from=offset==start and first%8 or 0
     local valid=boundary-offset*8 if valid>8 then valid=8 end
     local ones=pop[value%power[valid]]-pop[value%power[from]]
     local hits=bit==1 and ones or valid-from-ones
     if hits>0 then
      for position=from,valid-1 do
       if floor(value/power[position])%2==bit then
        local result=offset*8+position lastOrdinal[key]=ordinal lastPosition[key]=result return result
       end
      end
     end
    end
   end
  end
  local low,high=0,floor((n-1)/256)
  while low<high do
   local middle=floor((low+high+1)/2)
   local before=prefix(level,middle,bit) if before==nil then return nil end
   if before<=ordinal then low=middle else high=middle-1 end
  end
  local before=prefix(level,low,bit) if before==nil then return nil end
  local remaining=ordinal-before local start=low*32 local last=start+31
  if remaining<0 then return bad() end if last>=planeSize then last=planeSize-1 end
  for offset=start,last do
   local value=byte(planes[level]+offset) if value==nil then return nil end
   local valid=n-offset*8 if valid>8 then valid=8 end
   local ones=pop[value%power[valid]] local hits=bit==1 and ones or valid-ones
   if remaining>=hits then remaining=remaining-hits
   else
    for position=0,valid-1 do
     if floor(value/power[position])%2==bit then
      if remaining==0 then local result=offset*8+position lastOrdinal[key]=ordinal lastPosition[key]=result return result end remaining=remaining-1
     end
    end
   end
  end return bad()
 end
 local function forward(position)
  if position%1~=0 or position<0 or position>=n then return bad() end
  for level=1,levels do
   local value=byte(planes[level]+floor(position/8)) if value==nil then return nil end
   local bit=floor(value/power[position%8])%2
   local ones=rank(level,position) if ones==nil then return nil end
   if bit==1 then position=zeros[level]+ones else position=position-ones end
   if position<0 or position>=n then return bad() end
  end return position
 end
 local function inverse(position)
  if position%1~=0 or position<0 or position>=n then return bad() end
  for level=levels,1,-1 do
   if position>=zeros[level] then position=selectBit(level,1,position-zeros[level])
   else position=selectBit(level,0,position) end
   if position==nil then return nil end
  end return position
 end
 return forward,inverse
end
