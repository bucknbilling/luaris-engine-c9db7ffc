$TABLE$=(function(pack0,unpack,floor,protect,raise,next,rawset,setmeta,select,type_of,number,byte,char,sub,concat,find,read_context)
 local registry=$REGISTRY$
 local __cv_type_number,__cv_type_table,__cv_type_string,__cv_type_function="number","table","string","function"
 -- Only errors positioned inside this chunk come from VM work; level-0 and
 -- foreign messages keep their exact text (sentinel comparisons rely on it).
 local __cv_own=nil
 do local _,probe=protect(function(v) return v.x end)
  if type_of(probe)==__cv_type_string then local s=find(probe,":%d+: ") if s then __cv_own=sub(probe,1,s-1) end end end
 $EXPECTED_BINDING$
 local function $CHECK_NAME$()
  if not ($OWNER$) then return false end
  if not ($GUARD$) then $FAILURE$("LUARIS_VM_REVOKED",0) end
  return true
 end
 local __cv_NT,__cv_MV=$NEWTABLE$,$MOVE$
 $TARGETS$
 local builders={$DESCRIPTORS$}
 local policies=setmeta({},{__mode="k"})
 local STOP=function() end
 local ownerStop=$OWNER_STOP$
 local environment=$ENVIRONMENT$
 local native_for=$NUMERIC_FOR$
 local register=$REGISTER$
 local function clear(t) for key in next,t do rawset(t,key,nil) end end
 local function own(t)
  if not $CHECK$ then clear(t) return t end
  if registry then registry[t]=true end
  if not $CHECK$ then if registry then rawset(registry,t,nil) end clear(t) end
  return t
 end
 own(builders) own(policies)
 local function fail(reason) $FAILURE$(reason,0) end
 local function cell(value) return own({value}) end
 local function pack(...) return own(pack0(...)) end
 -- Scalar returns keep pack ownership checks without owning the customer value.
 local function one(value)
  if not $CHECK$ then
  elseif not $CHECK$ then
  end
  return value,one
 end
 local interpolate=string.format
 if not protect(interpolate,"%*",true) then
  local format,replace,convert=string.format,string.gsub,tostring
  interpolate=function(pattern,...)
   local values=pack(...)
   for i=1,values.n do values[i]=convert(values[i]) if not $CHECK$ then return end end
   pattern=replace(pattern,"%%([%%*])",function(kind) if kind=="*" then return "%s" else return "%%" end end)
   return format(pattern,unpack(values,1,values.n))
  end
 end
 -- Helpers survive table purge so a suspended decoder can observe denial;
 -- activation banks and captures remain registered for teardown.
 local contextMeta={__index={pack=pack,one=one,unpack=unpack,check=$CHECK_NAME$,own=own,cell=cell,number=number,numeric=native_for,type=type_of,floor=floor,interpolate=interpolate,fail=fail,STOP=STOP,environment=environment,byte=byte,char=char,sub=sub,concat=concat,select=select,next=next,rawset=rawset,setmeta=setmeta},__metatable=false}
 local function prepare(p)
  own(p) if not $CHECK$ then return false end
  own(p.cells) if not $CHECK$ then return false end
  own(p.captures) if not $CHECK$ then return false end
  if p.capture_access then own(p.capture_access) if not $CHECK$ then return false end end
  own(p.slots) if not $CHECK$ then return false end
  own(p.children) if not $CHECK$ then return false end
  own(p.policy) if not $CHECK$ then return false end
  local owned=setmeta({},{__mode="k"})
  local context=$CONTEXT$
  if p.context_index then
   if not read_context then fail("LUARIS_VM_CONTEXT") end
   context=read_context(p.context_index)
  end
  local k=$CODEC$[2](p.constants,(p.key+context)%16777213,p.seed,owned,true)
  if not $CHECK$ then return false end
  for t in next,owned do own(t) end
  if not $CHECK$ then return false end
  for i=1,#p.children do if not prepare(p.children[i]) then return false end end
  local policy=own({parameters=p.parameters,vararg=p.vararg,cells=p.cells,captures=p.captures,capture_count=p.capture_count,capture_access=p.capture_access,slots=p.slots,children=p.children,K=k,lines=p.lines,iteration=p.iteration,execute=p.execute,external=p.external,policy=p.policy})
  if not $CHECK$ then return false end
  policies[p]=policy
  clear(p)
  return true
 end
 local function finishExternal(ok,...)
  if not ok then
   local reason=(...)
   if reason==ownerStop then return end
   raise(reason,0)
  end
  -- A cleared carrier stays empty even if a later check permits access.
  local denied=false
  if not $CHECK$ then denied=true
  elseif not $CHECK$ then denied=true
  end
  if not $CHECK$ or denied then return end
  return ...
 end
 local invoke
 invoke=function(p,up,...)
  if not $CHECK$ then return end
  p=policies[p]
  if not p then fail("LUARIS_VM_POLICY") end
  if p.external then
   local implementation=p.external(up)
   if not $CHECK$ then return end
   implementation=register(implementation,true)
   if ownerStop then
    return finishExternal(protect(implementation,...))
   end
   return finishExternal(true,implementation(...))
  end
  local share=#p.children==0
  local L=own({})
  if not $CHECK$ then return end
  for i=1,p.parameters do local value=select(i,...) if p.cells[i] then value=cell(value) end if not $CHECK$ then return end L[i]=value end
  local varargs=p.vararg and pack(select(p.parameters+1,...))
  if not $CHECK$ then return end
  local ctx
  if share then
   -- Escaping children keep a separate locals bank so they cannot retain a
   -- parent context. Childless activations can use its numeric slots directly.
   L.L,L.U,L.K,L.varargs,L.line,L.policy=L,up,p.K,varargs,0,p.policy
   ctx=setmeta(L,contextMeta)
  else
   ctx=own(setmeta({L=L,U=up,K=p.K,varargs=varargs,line=0,policy=p.policy},contextMeta))
  end
  if not $CHECK$ then return end
  $ITERATION_SETUP$
  if #p.children>0 then
   ctx.childFactory=function(id)
    if not $CHECK$ then return STOP end
    local child=p.children[id]
    local policy=child and policies[child]
    if not policy then fail("LUARIS_VM_CHILD") end
    local captures
    if policy.capture_count~=0 then
     captures=own({})
    else
     -- Match own's pre/post checks, including skipping the second on denial.
     if not $CHECK$ then
     elseif not $CHECK$ then
     end
    end
    if not $CHECK$ then return STOP end
    for i=1,#policy.captures do if not $CHECK$ then if captures then clear(captures) end return STOP end local route=policy.captures[i] if route>0 then captures[policy.slots[i]]=L[route] else captures[policy.slots[i]]=up[-route] end end
    if not $CHECK$ then if captures then clear(captures) end return STOP end
    return register(function(...) return $CHILD_INVOKE$ end,false)
   end
  end
  local result,mode
  if p.lines or ownerStop then
   local ok,value,returned=protect(p.execute,ctx)
   if not ok then
    if ownerStop and value==ownerStop then return end
    if p.lines and ctx.line and ctx.line>0 and __cv_own and type_of(value)==__cv_type_string and sub(value,1,#__cv_own+1)==__cv_own..":" then
     local _,e=find(value,"^%d+: ",#__cv_own+2)
     if e then value="Luaris source line "..ctx.line..": "..sub(value,e+1) end
    end
    raise(value,0)
   end
   result=value mode=returned
  else
   result,mode=p.execute(ctx)
  end
  if result==STOP and mode==nil then return end
  if not $CHECK$ then return end
  if mode==one then return result end
  if mode~=nil then fail("LUARIS_VM_RESULT") end
  if type_of(result)~=__cv_type_table or type_of(result.n)~=__cv_type_number then fail("LUARIS_VM_RESULT") end
  return unpack(result,1,result.n)
 end
 local cache=own({})
 cache[-1]=function(bind,external,args,count,...)
  local tail=pack(...)
  for i=1,tail.n do args[count+i]=tail[i] end
  return bind(external,unpack(args,1,count+tail.n))
 end
 return setmeta(cache,{__index=function(_,index)
  if not $CHECK$ then return function() end end
  local builder=builders[index]
  if not builder then builders[index]=nil return fail("LUARIS_VM_ROOT") end
  builders[index]=false
  local p=builder()
  if not $CHECK$ then return function() end end
  if builders[index]~=false then return fail("LUARIS_VM_ROOT") end
  if not prepare(p) then return function() end end
  if not $CHECK$ then return function() end end
  if builders[index]~=false then return fail("LUARIS_VM_ROOT") end
  builders[index]=nil
  local count=policies[p].capture_count
  local slots=policies[p].slots
  local access=policies[p].capture_access
  local bind=function(external,...)
   if not $CHECK$ then return end
   if count>0 and type_of(external)~=__cv_type_function then fail("LUARIS_VM_CAPTURE") end
   local up
   if count~=0 then
    up=own({})
   else
    -- Preserve own's check sequence when the zero-capture map is absent.
    if not $CHECK$ then
    elseif not $CHECK$ then
    end
   end
   if not $CHECK$ then return end
   for i=1,count do
    local slot=i
    local permission=access and access[i]
    if permission~=0 and permission~=1 and permission~=2 and permission~=3 then fail("LUARIS_VM_CAPTURE") end
    local canRead,canWrite=permission%2==1,permission>=2
    local capture=own(setmeta({},{__index=function(_,key) if key==1 and $CHECK$ then if not canRead then return end local value=external(slot,false) if $CHECK$ then return value end end end,__newindex=function(_,key,value) if key==1 and $CHECK$ then if not canWrite then return end external(slot,true,value) if $CHECK$ then end end end,__metatable=false}))
    if not $CHECK$ then return end
    up[slots[i]]=capture
   end
   if not $CHECK$ then if up then clear(up) end return end
   return invoke(p,up,...)
  end
  cache[index]=bind
  return bind
 end,__metatable=false})
end)($PACK$,$UNPACK$,$FLOOR$,pcall,error,next,rawset,setmetatable,select,type,tonumber,string.byte,string.char,string.sub,table.concat,string.find,$READ_CONTEXT$)
