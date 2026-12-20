if terminal then
 local R=spare or {} spare=nil __cv_O(R)
 local clear=clear_terminal
 if not __cv_G() then clear(R) return __cv_STOP end
 if not __cv_G() then clear(R) return __cv_STOP end
 local block=B[entry] local epoch=104729
 if capacity~=1 or depthLimit~=1 or entry~=1 or #B~=1 or #G~=0 or not block or block[3]~=1 then clear(R) __cv_F('SPINEL_CONTROL',0) end
 if not fetch(ctx,block[1],R,__STATE__ and epoch or 0) then clear(R) return __cv_STOP end
 local size=R.n local sizeType=__cv_T(size)
 if not __cv_G() then clear(R) return __cv_STOP end
 if sizeType~='number' or size%1~=0 or size<5 or size>7+__IMMEDIATES__ then clear(R) __cv_F('SPINEL_PACKET',0) end
 local packed=R[2] local packedType=__cv_T(packed)
 if not __cv_G() then clear(R) return __cv_STOP end
 if packedType~='number' or packed%1~=0 or packed< -1 or packed>268435455 then clear(R) __cv_F('SPINEL_PACKET',0) end
 local line,operationLine,headerSize
 if packed==-1 then
  line,operationLine,headerSize=R[6],R[7],7
  local lineType=__cv_T(line) if not __cv_G() then clear(R) return __cv_STOP end
  local operationType=__cv_T(operationLine) if not __cv_G() then clear(R) return __cv_STOP end
  if lineType~='number' or operationType~='number' or line%1~=0 or operationLine%1~=0 or line<0 or operationLine<0 or line>1073741823 or operationLine>1073741823 then clear(R) __cv_F('SPINEL_PACKET',0) end
 else operationLine=packed%16384 line=(packed-operationLine)/16384 headerSize=5 end
 local immediateCount=size-headerSize
 if immediateCount<0 or immediateCount>__IMMEDIATES__ then clear(R) __cv_F('SPINEL_PACKET',0) end
 local output,returned=R[3],R[4] local outputType=__cv_T(output)
 if not __cv_G() then clear(R) return __cv_STOP end
 local returnType=__cv_T(returned)
 if not __cv_G() then clear(R) return __cv_STOP end
 if outputType~='number' or returnType~='number' or output%1~=0 or returned%1~=0 or output<0 or returned<0 or output>1073741823 or returned>1073741823 then clear(R) __cv_F('SPINEL_PACKET',0) end
 local outputPermission,returnPermission=output%4,returned%4
 output=(output-outputPermission)/4 returned=(returned-returnPermission)/4
 local outputAddress,returnAddress=output%4,returned%4
 local outputGeneration,returnGeneration=(output-outputAddress)/4,(returned-returnAddress)/4
 ctx.line=operationLine
 local has=outputPermission==0 and 0 or 1
 local leaseAddress,liveGeneration,rights,memory
 if has==1 then
  if outputAddress~=1 then clear(R) __cv_F('SPINEL_CAPABILITY',0) end
  leaseAddress=outputAddress
  if outputGeneration<1 or outputPermission~=2 or liveGeneration~=nil then clear(R) __cv_F('SPINEL_LIFETIME',0) end
  liveGeneration=outputGeneration+epoch rights=3
 end
 local result
 __SPINEL_TERMINAL_HANDLERS__
 if outputPermission~=2 or liveGeneration~=outputGeneration+epoch or rights~=3 or outputAddress~=leaseAddress then clear(R) __cv_F('SPINEL_CAPABILITY',0) end
 memory=result result=nil
 if not __cv_G() then clear(R) return __cv_STOP end
 ctx.line=line
 if returnAddress~=1 then clear(R) __cv_F('SPINEL_CAPABILITY',0) end
 local slot=returnAddress local generation=returnGeneration
 if generation<1 or returnPermission~=1 or liveGeneration~=generation+epoch or rights~=3 or slot~=leaseAddress then clear(R) __cv_F('SPINEL_CAPABILITY',0) end
 local value=memory memory=nil clear(R)
 local scalar=ctx.one
 if scalar then
  local returned,mode=scalar(value) value=nil
  if not __cv_G() then clear(R) return __cv_STOP end
  if mode~=scalar or not ctx.one or mode~=ctx.one then clear(R) __cv_F('SPINEL_CONTROL',0) end
  spare=R return returned,mode
 end
 local returned=__cv_P(value) value=nil
 if not __cv_G() then clear(R) return __cv_STOP end
 if __cv_T(returned)~='table' or __cv_T(returned.n)~='number' then clear(R) __cv_F('SPINEL_CONTROL',0) end
 spare=R return returned
end
