if terminal then
 local n=spare or {} spare=nil __cv_O(n)
 local clear=clear_terminal
 if not __cv_G() then clear(n) return __cv_STOP end
 if not __cv_G() then clear(n) return __cv_STOP end
 if capacity~=1 or depthLimit~=1 or entry~=1 or blockCount~=1 or regionCount~=0 then clear(n) __cv_F('LUARIS_VM_CONTROL',0) end
 local epoch=1
 if not read(ctx,blockRows[entry],n,epoch+invocation+entryChallenge) then clear(n) return __cv_STOP end
 if n.n<5 or n[1]~=__HEADER_ROLE__ or n[5]~=__RETURN_ONE__ or (__CHAIN__ and n[3]~=entryChallenge) then clear(n) __cv_F('LUARIS_VM_CONTROL',0) end
 local packed=n[2] local packedType=__cv_T(packed)
 if not __cv_G() then clear(n) return __cv_STOP end
 if packedType~='number' or packed%1~=0 or packed< -1 or packed>1073741823 then clear(n) __cv_F('LUARIS_VM_CONTROL',0) end
 local line,operationLine,flags,headerSize
 if packed==-1 then
  if n.n<8 then clear(n) __cv_F('LUARIS_VM_RECORD',0) end
  line,operationLine,flags,headerSize=n[6],n[7],n[8],8
  local flagType=__cv_T(flags)
  if not __cv_G() then clear(n) return __cv_STOP end
  if flagType~='number' or flags%1~=0 or flags<0 or flags>63 then clear(n) __cv_F('LUARIS_VM_RECORD',0) end
 else
  flags=packed%64 local lines=(packed-flags)/64
  operationLine=lines%4096 line=(lines-operationLine)/4096 headerSize=5
 end
 local produces=flags%2 local destinationCount=((flags-produces)/2)%2
 local immediateCount=(flags-flags%4)/4
 local row=blockRows[entry]
 local pending,completed,completedRow=0,0,nil
 local result,liveEpoch,destination
 if pending~=0 then clear(n) __cv_F('LUARIS_VM_DATAFLOW',0) end
 destination=destinationCount>0 and position(destinationCount) or 0
 local returnPosition=destination
 if liveEpoch==epoch then clear(n) __cv_F('LUARIS_VM_DATAFLOW',0) end
 ctx.line=operationLine
 __IOLITE_TERMINAL_HANDLERS__
 if n.n~=0 then clear(n) __cv_F('LUARIS_VM_RECORD',0) end
 liveEpoch=epoch completedRow=-epoch completed=completed+1 pending=-epoch
 if completed~=1 or pending~=completedRow then clear(n) __cv_F('LUARIS_VM_DATAFLOW',0) end
 if not __cv_G() then clear(n) return __cv_STOP end
 ctx.line=line
 if returnPosition~=destination or liveEpoch~=epoch then clear(n) __cv_F('LUARIS_VM_DATAFLOW',0) end
 clear(n)
 local scalar=ctx.one
 if scalar then
  local value,mode=scalar(result) result=nil
  if not __cv_G() then clear(n) return __cv_STOP end
  if mode~=scalar or not ctx.one or mode~=ctx.one then clear(n) __cv_F('LUARIS_VM_CONTROL',0) end
  spare=n return value,mode
 end
 local value=__cv_P(result) result=nil
 if not __cv_G() then clear(n) return __cv_STOP end
 if __cv_T(value)~='table' or __cv_T(value.n)~='number' then clear(n) __cv_F('LUARIS_VM_CONTROL',0) end
 spare=n return value
end
