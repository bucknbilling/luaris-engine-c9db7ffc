local __onyx_factory=(function(env,raise,pack,unpack,protect,next,rawset,setmeta,select,newtable,move)
return function(guard,on_revoke,external,registry,before_revoke,trusted_guard)
 local alive=true
 local owned=setmeta({},{__mode="k"})
 local function clear(t) for key in next,t do rawset(t,key,nil) end end
 local function revoke(reason)
  local first=alive
  alive=false
  for t in next,owned do clear(t) end
  clear(owned)
  if first and on_revoke then protect(on_revoke,reason) end
  return first
 end
 local function __onyx_fail(reason)
  -- Production enters the shared owner latch first, so registered cleanup may
  -- execute on its designated thread before every interpreter's data is purged.
  if alive and before_revoke then protect(before_revoke,reason) end
  revoke(reason)
  raise(reason,0)
 end
 local function check()
  if not alive then __onyx_fail("ONYX_REVOKED") end
  if guard then
   if trusted_guard then
    if not guard() then __onyx_fail("ONYX_REVOKED") end
   else
    local ok,allowed=protect(guard)
    if not ok or allowed~=true or not alive then __onyx_fail("ONYX_REVOKED") end
   end
  end
 end
 local function own(t) owned[t]=true if registry then registry[t]=true end return t end
 local function cell(value) return own({value}) end
 local function tuple(...)
  local values=pack(...)
  if not alive then clear(values) __onyx_fail("ONYX_REVOKED") end
  own(values)
  return values
 end
 local interpolate=string.format
 if not protect(interpolate,"%*",true) then
  local format,replace,convert=string.format,string.gsub,tostring
  interpolate=function(pattern,...)
   local values=tuple(...)
   for i=1,values.n do values[i]=convert(values[i]) check() end
   pattern=replace(pattern,"%%([%%*])",function(kind) if kind=="*" then return "%s" else return "%%" end end)
   return format(pattern,unpack(values,1,values.n))
  end
 end
 check()
 $CODEC$
 local prototypes=$PROTOTYPES$
 local native_for=$NUMERIC_FOR$
 local type_of,find,number=type,string.find,tonumber
 $BOOTSTRAP$
 local policies=setmeta({},{__mode="k"})
 -- The constant codec only writes into the owned set it is given. Registering each
 -- table as it is written keeps load linear in program size, instead of re-walking
 -- every owned table after each prototype.
 local codec_owned=registry and setmeta({},{__newindex=function(_,t,v) owned[t]=v registry[t]=v end}) or owned
 local function prepare(p)
  $UNPACK_CODE$
  own(p) own(p.code) own(p.captures) own(p.children) own(p.auth)
  for i=1,#p.code do own(p.code[i]) end
  local code=p.code
  local count=#code[1]
  local auth=own({p.auth[1],p.auth[2],p.auth[3],p.auth[4]})
  local children,captures,cells=own({}),own({}),own({})
  for slot,value in next,p.cells do cells[slot]=value end own(p.cells) clear(p.cells)
  for i=1,#p.children do children[i]=p.children[i] end
  for i=1,#p.captures do captures[i]=p.captures[i] end
  local offsets,generations=own({own({}),own({})}),own({})
  local witnesses=p.intense and own({})
  for pc=1,count do
   local nonce=boot[3]
   local op=(boot[1]-nonce*auth[3])%16777213
   local arg=(boot[2]-nonce*auth[4])%16777213
   local b1=((auth[1]+pc*257)*263+pc)*269%16777213
   local b2=((auth[2]+pc*257)*271+pc)*277%15485863
   if boot[4]~=(b1+nonce*70747+op*269+arg)%16777213 or boot[5]~=(b2+nonce*75067+op*277+arg)%15485863 then __onyx_fail("ONYX_CODE") end
   offsets[1][pc],offsets[2][pc]=b1,b2 generations[pc]=nonce
   local phase=nonce%512>=256 and 256 or 0
   boot[1],boot[2]=op+phase+nonce*auth[3],arg+nonce*auth[4]
   boot[4],boot[5]=(boot[4]+phase*269)%16777213,(boot[5]+phase*277)%15485863
   boot[3]=nil
   if witnesses then witnesses[pc]=(boot[1]*auth[4]+boot[2]*auth[3]+boot[4]*97+boot[5]*101+nonce*103+pc)%16776199 end
  end
  local iterators=own({}) for arity,driver in next,p.iterators do iterators[arity]=driver end own(p.iterators) clear(p.iterators)
  if p.lines then own(p.lines) end
  policies[p]=own({n=count,witnesses=witnesses,lines=p.lines,code=p.code,auth=auth,children=children,captures=captures,cells=cells,iterators=iterators,external=p.external,parameters=p.parameters,vararg=p.vararg,terminal_update=p.terminal_update,offsets=offsets,generations=generations,k=__onyx_codec[2](p.constants,p.key,p.seed,codec_owned,true)})
  p.external=nil
  p.constants=nil
  clear(p.auth) clear(p.captures) clear(p.children)
  p.key=nil p.seed=nil p.parameters=nil
  return policies[p]
 end
 -- A function is verified and decoded on its first call, so a large script pays only
 -- for what it runs. Every raw prototype is still owned here, so revocation purges
 -- unprepared functions exactly as it purges prepared ones.
 local function adopt(p)
  own(p) own(p.code) own(p.captures) own(p.children) own(p.auth) own(p.cells) own(p.iterators)
  if p.code[10]==3 then own(p.code[1]) else for i=1,#p.code do own(p.code[i]) end end
  if p.lines then own(p.lines) end
  if p.constants then own(p.constants) end
  for i=1,#p.children do adopt(p.children[i]) end
 end
 adopt(prototypes)
 prepare(prototypes)
 local function reader(policy)
  local code,auth,offsets,generations,witnesses=policy.code,policy.auth,policy.offsets,policy.generations,policy.witnesses
  $COLUMN_SETUP$
  local c1,c2=auth[3],auth[4]
  return function(pc,context)
 $READ_INSTRUCTION$
  return op,arg
  end
 end
 local names=$FREE$
 local function roots(external)
 local rootup=own({})
 local access=names[0]
 for i=1,#names do
  local slot,name=i,names[i]
  local permission=access and access[i]
  if permission~=0 and permission~=1 and permission~=2 and permission~=3 then __onyx_fail("ONYX_CAPTURE") end
  local canRead,canWrite=permission%2==1,permission>=2
  rootup[i]=own(setmeta({}, {
   __index=function(_,key) if key==1 then check() if not canRead then return end local value if external then value=external(slot,false) else value=env[name] end check() return value end end,
   __newindex=function(_,key,value) if key==1 then check() if not canWrite then return end if external then external(slot,true,value) else env[name]=value end check() end end,
   __metatable=false
  }))
 end
 return rootup
 end
 local rootup=roots(external)
 local function update_capture(up,arg,b)
  local capture=arg%256 local rest=(arg-capture)/256 local slot=rest%256 local kind=(rest-slot)/256
  local a=up[capture][1] local value
  if kind==4 then value=a+b elseif kind==5 then value=a-b elseif kind==6 then value=a*b elseif kind==7 then value=a/b elseif kind==8 then value=a%b else value=a^b end
  check() up[capture][1]=value check()
 end
 local function terminal_update(policy,up,...)
  local read=policy.read or reader(policy) policy.read=read
  local op,arg=read(1,policy.auth[1])
  if op~=$UPDATE_OPCODE$ then __onyx_fail("ONYX_OP") end
  local capture=arg%256 local rest=(arg-capture)/256 local slot=rest%256
  update_capture(up,arg,select(slot,...))
 end
 local function mapped_error(policy,pc,reason)
  local line=policy.lines and policy.lines[pc]
  -- Only errors positioned inside this chunk come from VM work; level-0 and
  -- foreign messages keep their exact text (sentinel comparisons rely on it).
  -- The helper (and its probe) is stripped from builds without line maps.
  if line and line>0 and type_of(reason)=="string" then
   local _,probe=protect(function(value) return value.x end)
   local own=type_of(probe)=="string" and string.match(probe,"^(.-):%d+: ")
   if own and string.sub(reason,1,#own+1)==own..":" then
    local rest=string.match(string.sub(reason,#own+2),"^%d+: (.*)$")
    if rest then reason="Luaris source line "..line..": "..rest end
   end
  end
  raise(reason,0)
 end
 local invoke
 local function execute(frame,prototype,up,...)
  check()
  local policy=policies[prototype] or prepare(prototype)
  local code,k=policy.code,policy.k
  local auth,offsets,generations,witnesses=policy.auth,policy.offsets,policy.generations,policy.witnesses
  $COLUMN_SETUP$
  local c1,c2=auth[3],auth[4]
 $READER_SETUP$
  local stack,sp=frame[1],0
  local locals=frame[2]
  for i=1,policy.parameters do local value=select(i,...) if policy.cells[i] then locals[i]=cell(value) else locals[i]=value end end
  local varargs
  if policy.vararg then varargs=tuple(select(policy.parameters+1,...)) end
  frame[3]=varargs
 $DISPATCH_START$
  while pc<=n do
 $DISPATCH_BOUNDARY$
   $TRACK_SOURCE_PC$
   check()
   if witness~=(pc*131+state)%16777213 then __onyx_fail("ONYX_FLOW") end
   local oldsp=sp
   local context=state
 $READ_INSTRUCTION$
   local authenticated_op,authenticated_arg=op,arg
   local nextpc=pc+1
   if op==254 then
    local source=arg%4096 locals[(arg-source)/4096]=locals[source]
   elseif op==255 then
    local source=arg%4096 local key=(arg-source)/4096 local value
    if source>=3072 then value=up[source-3072][1] elseif source>=2048 then value=locals[source-2048][1] elseif source>=1024 then value=k(source-1024) else value=locals[source] end
    local index=k(key) check()
    sp=sp+1 stack[sp]=value[index]
   elseif op==124 then
    local source=arg%4096 local target=(arg-source)/4096 local value
    if source>=3072 then value=up[source-3072][1] elseif source>=2048 then value=locals[source-2048][1] elseif source>=1024 then value=k(source-1024) else value=locals[source] end
    check() if not value then nextpc=target end
   elseif op>=112 and op<=123 then
    local a,b,target
    if op>=118 then
     local rhs=arg%4096 target=(arg-rhs)/4096 a=stack[sp] stack[sp]=nil sp=sp-1 op=op-6
     if rhs>=3072 then b=up[rhs-3072][1] elseif rhs>=2048 then b=locals[rhs-2048][1] elseif rhs>=1024 then b=k(rhs-1024) else b=locals[rhs] end
    else
     local lhs=arg%256 local rest=(arg-lhs)/256 local rhs=rest%256 target=(rest-rhs)/256
     if lhs>=192 then a=up[lhs-192][1] elseif lhs>=128 then a=locals[lhs-128][1] elseif lhs>=64 then a=k(lhs-64) else a=locals[lhs] end
     if rhs>=192 then b=up[rhs-192][1] elseif rhs>=128 then b=locals[rhs-128][1] elseif rhs>=64 then b=k(rhs-64) else b=locals[rhs] end
    end
    check()
    local value
    if op==112 then value=a==b elseif op==113 then value=a~=b elseif op==114 then value=a<b elseif op==115 then value=a<=b elseif op==116 then value=a>b else value=a>=b end
    check() if not value then nextpc=target end
   elseif op==125 then
    $RETURN_EXPANDED_STACK$
   elseif op==126 then
    $RETURN_FIXED_STACK$
   elseif op==127 then
    local source=arg%512 local rest=(arg-source)/512
    local item=rest%8+1 rest=(rest-item+1)/8
    local destination=rest%1024 local mode=(rest-destination)/1024
    local values=locals[source]
    -- Original PUSHL post-check and TUPLEGET pre-check.
    check() check()
    local value=values[item]
    -- Original TUPLEGET post-check and destination-write pre-check.
    check() check()
    if mode==0 then locals[destination]=value
    elseif mode==1 then locals[destination][1]=value
    elseif mode==2 then locals[destination]=cell(value)
    else up[destination][1]=value end
   elseif op==176 or op==177 then
    sp=sp+1
    if arg>=3072 then stack[sp]=up[arg-3072][1] elseif arg>=2048 then stack[sp]=locals[arg-2048][1] elseif arg>=1024 then stack[sp]=k(arg-1024) else stack[sp]=locals[arg] end
    -- Original load post-check and nil-push pre-check.
    check() check()
    sp=sp+1 stack[sp]=nil
    -- Original nil-push post-check and comparison pre-check.
    check() check()
    local b=stack[sp] oldsp=sp sp=sp-1
    if op==176 then stack[sp]=stack[sp]==b else stack[sp]=stack[sp]~=b end
   elseif op==178 then
    if arg<1 or arg>4 or arg%1~=0 then __onyx_fail("ONYX_CALL") end
    -- VARARGS post-check, PACK pre/post-checks, scalar call pre-check.
    check() check() check() check()
    local base=sp-arg local callee=stack[base] local value
    if arg==1 then value=callee(stack[base+1],unpack(varargs,1,varargs.n))
    elseif arg==2 then value=callee(stack[base+1],stack[base+2],unpack(varargs,1,varargs.n))
    elseif arg==3 then value=callee(stack[base+1],stack[base+2],stack[base+3],unpack(varargs,1,varargs.n))
    else value=callee(stack[base+1],stack[base+2],stack[base+3],stack[base+4],unpack(varargs,1,varargs.n)) end
    check()
    for i=base,sp do stack[i]=nil end
    sp=base stack[sp]=value
   elseif op>=240 then
    local a,b,destination
    if arg>=12582912 then
     destination=arg-12582912 a,b=stack[sp-1],stack[sp] sp=sp-2
    elseif arg>=8388608 then
     arg=arg-8388608 local rhs=arg%4096 destination=(arg-rhs)/4096
     a=stack[sp] sp=sp-1
     if rhs>=3072 then b=up[rhs-3072][1] elseif rhs>=2048 then b=locals[rhs-2048][1] elseif rhs>=1024 then b=k(rhs-1024) else b=locals[rhs] end
    else
     local lhs=arg%256 arg=(arg-lhs)/256 local rhs=arg%256 destination=(arg-rhs)/256
     if lhs>=192 then a=up[lhs-192][1] elseif lhs>=128 then a=locals[lhs-128][1] elseif lhs>=64 then a=k(lhs-64) else a=locals[lhs] end
     if rhs>=192 then b=up[rhs-192][1] elseif rhs>=128 then b=locals[rhs-128][1] elseif rhs>=64 then b=k(rhs-64) else b=locals[rhs] end
    end
    local value
    if op==240 then value=a+b elseif op==241 then value=a-b elseif op==242 then value=a*b elseif op==243 then value=a/b elseif op==244 then value=a%b elseif op==245 then value=a^b
    elseif op==246 then value=a==b elseif op==247 then value=a~=b elseif op==248 then value=a<b elseif op==249 then value=a<=b elseif op==250 then value=a>b elseif op==251 then value=a>=b elseif op==252 then value=a..b else value=math.floor(a/b) end
    check() locals[destination]=value
   else
   if op>=64 then
    if op>=128 then
     if op>=192 then
     if op<193 or op>239 then __onyx_fail("ONYX_OP") end
     $ADDRESS_192$
     else
     if op<129 or op>175 then __onyx_fail("ONYX_OP") end
     $ADDRESS_128$
     end
    else
     if op<65 or op>111 then __onyx_fail("ONYX_OP") end
     $ADDRESS_64$
    end
   end
   if op==1 then sp=sp+1 stack[sp]=k(arg)
   elseif op==2 then sp=sp+1 stack[sp]=locals[arg]
   elseif op==3 then locals[arg]=stack[sp] stack[sp]=nil sp=sp-1
   elseif op==4 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]+b
   elseif op==5 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]-b
   elseif op==6 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]*b
   elseif op==7 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]/b
   elseif op==8 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]%b
   elseif op==9 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]^b
   elseif op==10 then stack[sp]=-stack[sp]
   elseif op==11 then $RETURN_TUPLE$
   elseif op==12 then sp=sp+1 stack[sp]=nil
   elseif op==13 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]==b
   elseif op==14 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]~=b
   elseif op==15 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]<b
   elseif op==16 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]<=b
   elseif op==17 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]>b
   elseif op==18 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]>=b
   elseif op==19 then stack[sp]=not stack[sp]
   elseif op==20 then nextpc=arg
   elseif op==21 then local c=stack[sp] sp=sp-1 if not c then nextpc=arg end
   elseif op==22 then if not stack[sp] then nextpc=arg else sp=sp-1 end
   elseif op==23 then if stack[sp] then nextpc=arg else sp=sp-1 end
   elseif op==24 then
    sp=sp+1
    local index,limit,step=locals[arg],locals[arg+1],locals[arg+2]
    if native_for then stack[sp]=index~=nil
    else stack[sp]=(step>0 and index<=limit) or (not (step>0) and limit<=index) end
   elseif op==25 then
    if native_for then locals[arg]=native_for[2](locals[arg],locals[arg+1],locals[arg+2])
    else locals[arg]=locals[arg]+locals[arg+2] end
   elseif op==26 then sp=sp+1 if arg==0 then stack[sp]={} else stack[sp]=newtable(arg) end
   elseif op==27 then local key=stack[sp] sp=sp-1 stack[sp]=stack[sp][key]
   elseif op==28 then local v=stack[sp] local key=stack[sp-1] sp=sp-2 stack[sp][key]=v
   elseif op==29 then local v=stack[sp] local key=stack[sp-1] local t=stack[sp-2] sp=sp-3 t[key]=v
   elseif op==30 then stack[sp]=#stack[sp]
   elseif op==31 then sp=sp+1 stack[sp]=env[k(arg)]
   elseif op==32 then sp=sp+1 stack[sp]=tuple()
   elseif op==33 then
    local tail=stack[sp] local base=sp-arg local values=tuple()
    values.n=arg+tail.n
    for i=1,arg do values[i]=stack[base+i-1] end
    for i=1,tail.n do values[arg+i]=tail[i] end
    for i=base,sp do stack[i]=nil end
    sp=base stack[sp]=values
   elseif op==34 then stack[sp]=stack[sp][1]
   elseif op==35 then
    check()
    local args=stack[sp] local callee=stack[sp-1]
    stack[sp]=nil stack[sp-1]=nil sp=sp-1
    local values=tuple(callee(unpack(args,1,args.n)))
    check()
    stack[sp]=values
   elseif op==36 then
    local receiver=stack[sp-1] local args=stack[sp]
    local callee
    if arg==0 then callee=receiver[1] receiver=receiver[2] else callee=receiver[k(arg)] end
    check()
    stack[sp]=nil stack[sp-1]=nil sp=sp-1
    local values=tuple(callee(receiver,unpack(args,1,args.n)))
    check()
    stack[sp]=values
   elseif op==37 then sp=sp+1 stack[sp]=varargs
   elseif op==38 then stack[sp]=nil sp=sp-1
   elseif op==39 then stack[sp]=stack[sp][arg]
   elseif op==40 then
    local values=stack[sp] stack[sp]=nil sp=sp-1
    if move then move(values,1,values.n,arg,stack[sp]) else for i=1,values.n do stack[sp][arg+i-1]=values[i] end end
   elseif op==41 then $RETURN_ONE$
   elseif op==42 then locals[arg]=cell(stack[sp]) stack[sp]=nil sp=sp-1
   elseif op==43 then sp=sp+1 stack[sp]=up[arg][1]
   elseif op==44 then up[arg][1]=stack[sp] stack[sp]=nil sp=sp-1
   elseif op==45 then
    local child=policy.children[arg]
    -- An unprepared child still carries its own routes; preparing moves them into its policy.
    local prepared=policies[child]
    local routes,external
    if prepared then routes,external=prepared.captures,prepared.external else routes,external=child.captures,child.external end
    local captures=own({})
    for i=1,#routes do local slot=routes[i] if slot>0 then captures[i]=locals[slot] else captures[i]=up[-slot] end end
    sp=sp+1
    if external then
     local implementation=external(captures)
     stack[sp]=function(...) check() local result=tuple(implementation(...)) check() return unpack(result,1,result.n) end
    else stack[sp]=function(...) return invoke(child,captures,...) end end
   elseif op==46 then local b=stack[sp] sp=sp-1 stack[sp]=stack[sp]..b
   elseif op==47 then local b=stack[sp] sp=sp-1 stack[sp]=math.floor(stack[sp]/b)
   elseif op==48 then
    local base=sp-arg
    local callee=stack[base]
    local values=tuple(callee(unpack(stack,base+1,sp)))
    check()
    for i=base,sp do stack[i]=nil end
    sp=base stack[sp]=values
   elseif op==49 then
    local slot=arg%4096 local st=locals[slot+2]
    local value,limit=locals[slot],locals[slot+1]
    if native_for then
     if value==nil then nextpc=(arg-slot)/4096 end
    elseif not ((st>0 and value<=limit) or (not (st>0) and limit<=value)) then nextpc=(arg-slot)/4096 end
   elseif op==50 then
    local slot=arg%4096
    if native_for then locals[slot]=native_for[2](locals[slot],locals[slot+1],locals[slot+2])
    else locals[slot]=locals[slot]+locals[slot+2] end
    nextpc=(arg-slot)/4096
   elseif op==51 then
    local base=sp-arg local callee=stack[base]
    local value
    if arg==0 then value=callee() elseif arg==1 then value=callee(stack[base+1]) elseif arg==2 then value=callee(stack[base+1],stack[base+2]) else value=callee(unpack(stack,base+1,sp)) end
    check()
    for i=base,sp do stack[i]=nil end
    sp=base stack[sp]=value
   elseif op==52 or op==53 then
    local callee=stack[sp-1] local args=stack[sp] local value
    if op==53 then local receiver=callee if arg==0 then callee=receiver[1] receiver=receiver[2] else callee=receiver[k(arg)] end check() value=callee(receiver,unpack(args,1,args.n))
    else value=callee(unpack(args,1,args.n)) end
    check()
    stack[sp]=nil sp=sp-1 stack[sp]=value
   elseif op==54 then $RETURN_NONE$
   elseif op==55 then
    local base=sp-arg local callee=stack[base]
    if arg==0 then callee() elseif arg==1 then callee(stack[base+1]) elseif arg==2 then callee(stack[base+1],stack[base+2]) else callee(unpack(stack,base+1,sp)) end
    check()
    for i=base,sp do stack[i]=nil end
    sp=base-1
   elseif op==56 then sp=sp+1 stack[sp]=locals[arg][1]
   elseif op==57 then locals[arg][1]=stack[sp] stack[sp]=nil sp=sp-1
   elseif op==58 then
    local base=sp-arg
    local value=interpolate(stack[base],unpack(stack,base+1,sp))
    check()
    for i=base,sp do stack[i]=nil end
    sp=base stack[sp]=value
   elseif op==60 then stack[sp-1],stack[sp]=stack[sp],stack[sp-1]
   elseif op==61 then local receiver=stack[sp] local callee=receiver[k(arg)] check() stack[sp]=tuple(callee,receiver)
   elseif op==62 then
    local capture=arg%256 local rest=(arg-capture)/256 local slot=rest%256 local kind=(rest-slot)/256
    update_capture(up,arg,locals[slot])
    $RETURN_NONE$
   elseif op==63 then
    if native_for then
     locals[arg],locals[arg+1],locals[arg+2]=native_for[1](locals[arg],locals[arg+1],locals[arg+2])
    else
     local initial,limit,step=number(locals[arg]),number(locals[arg+1]),number(locals[arg+2])
     if not (initial and limit and step) then for _=locals[arg],locals[arg+1],locals[arg+2] do break end raise("invalid numeric for control",0) end
     locals[arg],locals[arg+1],locals[arg+2]=initial,limit,step
    end
 $ITERATION$
   else __onyx_fail("ONYX_OP") end
   end
   check()
   for i=sp+1,oldsp do stack[i]=nil end
   state=(state*157+authenticated_op*173+authenticated_arg+pc)%16777213
   witness=(nextpc*131+state)%16777213
   pc=nextpc
  end
  __onyx_fail("ONYX_FALLOFF")
 $DISPATCH_FINISH$
 end
 invoke=function(prototype,up,...)
  check()
  local policy=policies[prototype] or prepare(prototype)
  if policy.terminal_update then
   local ok,reason=protect(terminal_update,policy,up,...)
   if not ok then mapped_error(policy,1,reason) end
   check()
   return
  end
  local frame=policy.frame
  policy.frame=nil
  local finish
  if frame then finish=frame[6]
  else
   frame={own({}),own({}),false}
   finish=function(ok,...)
    for i=1,3 do if frame[i] then clear(frame[i]) end end
    if frame[4] then for _,values in next,frame[4] do clear(values) end end
    frame[3]=nil
    if not ok then
     local reason=(...)
     local pc=frame[5]
     frame[5]=nil
     mapped_error(policy,pc,reason)
    end
    frame[5]=nil
    check()
    policy.frame=frame
    return ...
   end
   -- The local finisher survives a registration-time purge of the frame.
   frame[6]=finish
   own(frame)
  end
  return finish(protect(execute,frame,prototype,up,...))
 end
 return function(...) return invoke(prototypes,rootup,...) end,revoke,function(external,...) return invoke(prototypes,roots(external),...) end
end
end)((getfenv and getfenv()) or _ENV or _G,error,(table.pack or function(...) return {n=select("#",...),...} end),table.unpack or unpack,pcall,next,rawset,setmetatable,select,$TABLES$,table.move)
local __onyx_run,__onyx_revoke=__onyx_factory()
