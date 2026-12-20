local RET,ESC,CONT,BRK=__RET__,__ESC__,__CONT__,__BRK__
if not __cv_G() then return __cv_STOP end
local banks={} __cv_O(banks) if not __cv_G() then return __cv_STOP end
for d=1,__DEPTH__ do local f={{},{},{},{},{},{},{},0} __cv_O(f) if not __cv_G() then return __cv_STOP end for j=1,7 do __cv_O(f[j]) if not __cv_G() then return __cv_STOP end end banks[d]=f end
local function wipe(r) for i=1,r.n or 0 do r[i]=nil end r.n=0 end
local function count(r,i,max) local n=r[i] if __cv_T(n)~='number' or n%1~=0 or n<0 or n>max then __cv_F('MICA_RECORD',0) end return n end
local function slot(i) if __cv_T(i)~='number' or i%1~=0 or i<1 or i>__CAPACITY__ then __cv_F('MICA_SPILL',0) end return i end
local function edge_end(r,e) local n=count(r,e+2,__OPERANDS__) local tail=e+3+n return tail+count(r,tail,__REGIONS__)+2 end
local function challenge(r,e) local n=count(r,e+2,__OPERANDS__) local tail=e+3+n return r[tail+count(r,tail,__REGIONS__)+1] end
banks[1][2].challenge=initialChallenge
local run
run=function(pc,active,depth,argumentCount)
 local f=banks[depth] if not f then __cv_F('MICA_REGION',0) end
 local S,A,X,I,R,C,J=f[1],f[2],f[3],f[4],f[5],f[6],f[7]
 local acc
 local function transfer(r,e,output) local n=count(r,e+2,__OPERANDS__) for i=1,n do output[i]=S[slot(r[e+2+i])] end output.challenge=challenge(r,e) return n end
 local ready
 local function owns(target) local b=B[target] if not b then __cv_F('MICA_FLOW',0) end f[8]=(f[8]+104729)%2147483647 if not fetch(ctx,b[1],J,f[8]) then return false end local yes=J[1]==active if yes then ready=true else wipe(J) end return yes end
 while true do
  if not __cv_G() then return __cv_STOP end local b=B[pc] if not b then __cv_F('MICA_FLOW',0) end
  if ready then ready=false R,J=J,R
  else f[8]=(f[8]+104729)%2147483647
   if not fetch(ctx,b[1],R,f[8]) then return __cv_STOP end
  end
  local line=R[2] if R[1]~=active then __cv_F('MICA_REGION',0) end
  local parameters=count(R,3,__CAPACITY__) if argumentCount~=parameters or R.n~=4+parameters then __cv_F('MICA_JOIN',0) end
  local headerChallenge=R[4+parameters] if __CHAIN__ and headerChallenge~=A.challenge then __cv_F('MICA_CHAIN',0) end
  for i=1,__CAPACITY__ do S[i]=nil end acc=nil
  for i=1,parameters do S[slot(R[3+i])]=A[i] A[i]=nil end wipe(R)
  for step=1,b[3] do
   if not fetch(ctx,b[2]+step-1,R,f[8]+step) then return __cv_STOP end
   local code=R[1]
__HANDLERS__
  end
  if not __cv_G() then return __cv_STOP end ctx.line=line
  if not fetch(ctx,b[4],C,f[8]+b[3]+1) then return __cv_STOP end
  local kind=C[1] local e
  if kind==__JUMP__ then e=2
  elseif kind==__BRANCH__ then if S[slot(C[2])] then e=3 else e=edge_end(C,3) end
  elseif kind==__NONE__ then wipe(C) return RET,nil,__cv_P(),0
  elseif kind==__ONE__ then local value=S[slot(C[2])] wipe(C) local one=ctx.one
   if one then local result,mode=one(value) if mode~=one then mode=false end return RET,nil,result,mode end
   return RET,nil,__cv_P(value),0
  elseif kind==__TUPLE__ then local value=S[slot(C[2])] wipe(C) return RET,nil,value,0
  elseif kind==__ITERATE__ then
   local region=C[2] local arity=G[region] if not arity or not ctx.iterate[arity] then __cv_F('MICA_REGION',0) end
   local body=5 local after=edge_end(C,body) local exitCount=transfer(C,after,X)
   local iterator=S[slot(C[3])] local bodyTarget,afterTarget,bodyCount=C[body+1],C[after+1],count(C,body+2,__OPERANDS__)
   local bodyChallenge,afterChallenge=challenge(C,body),challenge(C,after)
   if bodyCount~=exitCount+1 then __cv_F('MICA_JOIN',0) end wipe(C)
   local k,target,values,n=ctx.iterate[arity](iterator,line,function(...)
    if not __cv_G() then return __cv_STOP end local binding=__cv_P(...) if not __cv_G() then return __cv_STOP end
    local child=banks[depth+1] if not child then __cv_F('MICA_REGION',0) end
    for i=1,exitCount do child[2][i]=X[i] end child[2][bodyCount]=binding child[2].challenge=bodyChallenge
    local k,t,v,n=run(bodyTarget,region,depth+1,bodyCount)
    if k==CONT and t==region then if n~=exitCount then __cv_F('MICA_JOIN',0) end if __CHAIN__ and v.challenge~=headerChallenge then __cv_F('MICA_CHAIN',0) end for i=1,n do X[i]=v[i] end return nil end return k,t,v,n
   end)
   if not __cv_G() or k==__cv_STOP then return __cv_STOP end
   if k==nil then for i=1,exitCount do A[i]=X[i] X[i]=nil end A.challenge=afterChallenge argumentCount=exitCount pc=afterTarget
   elseif k==BRK and target==region then if __CHAIN__ and values.challenge~=afterChallenge then __cv_F('MICA_CHAIN',0) end for i=1,n do A[i]=values[i] end A.challenge=values.challenge argumentCount=n pc=afterTarget
   elseif k==ESC and owns(target) then for i=1,n do A[i]=values[i] end A.challenge=values.challenge argumentCount=n pc=target
   else return k,target,values,n end
  else __cv_F('MICA_FLOW',0) end
  if e then argumentCount=transfer(C,e,A) local target,edgeKind=C[e+1],C[e] wipe(C)
   if edgeKind==1 then return CONT,target,A,argumentCount elseif edgeKind==2 then return BRK,target,A,argumentCount elseif edgeKind~=0 then __cv_F('MICA_FLOW',0)
   elseif owns(target) then pc=target else return ESC,target,A,argumentCount end
  end wipe(C)
 end
end
local kind,_,result,mode=run(__ENTRY__,0,1,0)
if kind==__cv_STOP or not __cv_G() then return __cv_STOP end
if mode==0 then mode=nil end
if mode~=nil then
 if kind~=RET or mode==false or mode~=ctx.one then __cv_F('MICA_RETURN',0) end
 return result,mode
end
if kind~=RET or __cv_T(result)~='table' or __cv_T(result.n)~='number' then __cv_F('MICA_RETURN',0) end
return result
end end end)()
