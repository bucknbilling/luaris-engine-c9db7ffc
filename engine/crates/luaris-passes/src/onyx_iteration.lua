   elseif op==59 then
    local exitop,after=read(pc+1,state)
    if exitop~=20 or after<=pc+1 then __onyx_fail("ONYX_ITER") end
    local values=stack[sp] stack[sp]=nil sp=sp-1
    local result,escaped
    local driver=policy.iterators[arg]
    if not driver then __onyx_fail("ONYX_ITER") end
    local cache=frame[4] if not cache then cache=own({}) frame[4]=cache end
    local incoming=cache[arg] if not incoming then incoming=tuple() cache[arg]=incoming end
    local previous=values[0] values[0]=incoming
    -- The binding prologue consumes this private tuple before customer code.
    -- Drivers check revocation before writing; nested drivers restore slot 0.
    driver(values,function(incoming)
     sp=sp+1 stack[sp]=incoming
     local target,returned=dispatch(pc+2,after)
     check()
     if not target then result=returned return true end
     if target~=pc then escaped=target return true end
    end)
    check()
    values[0]=previous
    if result then return nil,result end
    nextpc=escaped or after
