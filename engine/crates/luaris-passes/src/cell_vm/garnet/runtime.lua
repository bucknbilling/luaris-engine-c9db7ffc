local RET,ESC,CONT,BRK=__RET__,__ESC__,__CONT__,__BRK__
if not __cv_G() then return __cv_STOP end
local S,I,R,C,W,expected,gates={},{},{},{},{},{},{}
__cv_O(S) __cv_O(I) __cv_O(R) __cv_O(C) __cv_O(W) __cv_O(expected) __cv_O(gates)
if not __cv_G() then return __cv_STOP end
expected[1]=initialChallenge
local flow=0 local windowCount,invokedCount=0,0 local windowResult local invoking=false
local function wipe(row) for i=1,row.n or 0 do row[i]=nil end row.n=0 end
local function read(id,row) flow=(flow+104729)%2147483647 return fetch(ctx,id,row,flow) end
local function count(row,index,maximum)
 local n=row[index] local kind=__cv_T(n) if not __cv_G() then return 0 end
 if kind~='number' or n%1~=0 or n<0 or n>maximum then __cv_F('GARNET_RECORD',0) end return n
end
local function slot(address)
 local kind=__cv_T(address) if not __cv_G() then return nil end
 if kind~='number' or address%1~=0 or address<1 or address>capacity then __cv_F('GARNET_SPILL',0) end return address
end
local function release_packet()
 wipe(R) if invoking then for i=1,windowCount do W[i]=nil end windowCount=0 end
end
-- Persistent register transfers; no block reset or phi value carriers.
local function transfer(id)
 if not read(id,R) then return __cv_STOP end
 local kind,target,window,nonce=R[2],R[3],R[4],R[5]
 local moves,kills=count(R,6,capacity*2),count(R,7,capacity)
 if not __cv_G() then return __cv_STOP end
 if R[1]~=__TICKET__ or R.n~=7+moves*2+kills or kind<0 or kind>5 then __cv_F('GARNET_PARALLEL',0) end
 for i=1,moves do
  local source,destination=slot(R[6+i*2]),slot(R[7+i*2])
  if not __cv_G() then return __cv_STOP end S[destination]=S[source]
 end
 for i=1,kills do local address=slot(R[7+moves*2+i]) if not __cv_G() then return __cv_STOP end S[address]=nil end
 if not __cv_G() then return __cv_STOP end
 if kind==1 or kind==3 then gates[target]=nonce
 else
  if window%1~=0 or window<1 or window>registerWindows then __cv_F('GARNET_REGISTER_GATE',0) end expected[window]=nonce
 end
 wipe(R) return kind,target
end
local run
run=function(pc,active)
 while true do
  if not __cv_G() then return __cv_STOP end
  local meta=B[pc] if not meta then __cv_F('GARNET_FLOW',0) end
  if not read(meta[1],R) then return __cv_STOP end
  local line,region,window,nonce=R[1],R[2],R[3],R[4]
  if R.n~=4 or region~=active or window~=meta[5] or region~=meta[6] then __cv_F('GARNET_REGISTER_GATE',0) end
  if __CHAIN__ and expected[window]~=nonce then __cv_F('GARNET_CHAIN',0) end wipe(R)
  for step=1,meta[3] do
   if not read(meta[2]+step-1,R) then return __cv_STOP end local code=R[1]
__HANDLERS__
  end
  if windowCount~=0 or invokedCount~=0 then __cv_F('GARNET_WINDOW',0) end
  if not __cv_G() then return __cv_STOP end ctx.line=line
  if not read(meta[4],C) then return __cv_STOP end local kind=C[1] local moveProgram
  if kind==__JUMP__ then moveProgram=C[2]
  elseif kind==__BRANCH__ then if S[slot(C[2])] then moveProgram=C[3] else moveProgram=C[4] end
  elseif kind==__NONE__ then wipe(C) local result=__cv_P() if not __cv_G() then return __cv_STOP end return RET,nil,result
  elseif kind==__ONE__ then local value=S[slot(C[2])] wipe(C) if not __cv_G() then return __cv_STOP end local one=ctx.one
   if one then local result,mode=one(value) if mode~=one then mode=false end if not __cv_G() then return __cv_STOP end return RET,nil,result,mode end
   local result=__cv_P(value) if not __cv_G() then return __cv_STOP end return RET,nil,result
  elseif kind==__TUPLE__ then local result=S[slot(C[2])] wipe(C) if not __cv_G() then return __cv_STOP end return RET,nil,result
  elseif kind==__ITERATE__ then
   local loop,iterator,binding,body,after,setup,ingress,exit,gate=C[2],S[slot(C[3])],C[4],C[5],C[6],C[7],C[8],C[9],C[10]
   wipe(C) if not __cv_G() then return __cv_STOP end
   local setupKind,setupTarget=transfer(setup) if setupKind==__cv_STOP then return __cv_STOP end
   if setupKind~=3 or setupTarget~=loop then __cv_F('GARNET_PARALLEL',0) end
   local arity=G[loop] if not arity or not ctx.iterate[arity] then __cv_F('GARNET_ITERATION',0) end
   local outcome,target,result,mode=ctx.iterate[arity](iterator,line,function(...)
    if not __cv_G() then return __cv_STOP end
    if __CHAIN__ and gates[loop]~=gate then __cv_F('GARNET_CHAIN',0) end
    local tuple=__cv_P(...) if not __cv_G() then return __cv_STOP end
    local enterKind,enterTarget=transfer(ingress) if enterKind==__cv_STOP then return __cv_STOP end
    if enterKind~=4 or enterTarget~=body then __cv_F('GARNET_PARALLEL',0) end
    local destination=slot(binding) if not __cv_G() then return __cv_STOP end S[destination]=tuple
    local k,t,v,mode=run(body,loop)
    if k==CONT and t==loop then if __CHAIN__ and gates[loop]~=gate then __cv_F('GARNET_CHAIN',0) end return nil end return k,t,v,mode
   end)
   if outcome==__cv_STOP or not __cv_G() then return __cv_STOP end
   if outcome==nil then
    local exitKind,exitTarget=transfer(exit) if exitKind==__cv_STOP then return __cv_STOP end
    if exitKind~=5 or exitTarget~=after then __cv_F('GARNET_PARALLEL',0) end pc=after
   elseif outcome==BRK and target==loop then pc=after
   elseif outcome==ESC and B[target] and B[target][6]==active then pc=target
   else return outcome,target,result,mode end
  else __cv_F('GARNET_FLOW',0) end
  if moveProgram then
   wipe(C) local action,target=transfer(moveProgram) if action==__cv_STOP then return __cv_STOP end
   if action==1 then return CONT,target elseif action==2 then return BRK,target
   elseif action~=0 then __cv_F('GARNET_PARALLEL',0)
   elseif B[target] and B[target][6]==active then pc=target else return ESC,target end
  end wipe(C)
 end
end
local kind,_,result,mode=run(entry,0)
if kind==__cv_STOP or not __cv_G() then return __cv_STOP end
if mode==0 then mode=nil end
if mode~=nil then
 if kind~=RET or mode==false or mode~=ctx.one then __cv_F('GARNET_RETURN',0) end
 return result,mode
end
if kind~=RET or __cv_T(result)~='table' or __cv_T(result.n)~='number' then __cv_F('GARNET_RETURN',0) end
return result
end end end)()