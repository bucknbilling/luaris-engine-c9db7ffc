if terminal then
 local R=spare or {} spare=nil __cv_O(R)
 local clear=clear_terminal
 if not __cv_G() then clear(R) return __cv_STOP end
 if not __cv_G() then clear(R) return __cv_STOP end
 local block=B[entry] local epoch=65537
 if capacity~=1 or depthLimit~=1 or entry~=1 or #B~=1 or #G~=0 or not block or block[3]~=1 or queueFirstCapacity~=1 or queueSecondCapacity~=1 then clear(R) __cv_F('BERYL_CONTROL',0) end
 -- In a proven one-slot ring, head and tail stay at one; occupancy tracks nil.
 local firstValue,secondValue local firstCount,secondCount=0,0
 if firstCount~=0 or secondCount~=0 then clear(R) __cv_F('BERYL_JOIN_QUEUE',0) end
 if not fetch(ctx,block[1],R,__STATE__ and epoch or 0) then clear(R) return __cv_STOP end
 local size=R.n local sizeType=__cv_T(size)
 if not __cv_G() then clear(R) return __cv_STOP end
 if sizeType~='number' or size%1~=0 or size<4 or size>6+__IMMEDIATES__ then clear(R) __cv_F('BERYL_RECORD',0) end
 local packed=R[2] local packedType=__cv_T(packed)
 if not __cv_G() then clear(R) return __cv_STOP end
 if packedType~='number' or packed%1~=0 or packed< -1 or packed>268435455 then clear(R) __cv_F('BERYL_RECORD',0) end
 local line,operationLine,headerSize
 if packed==-1 then
  line,operationLine,headerSize=R[5],R[6],6
  local lineType=__cv_T(line) if not __cv_G() then clear(R) return __cv_STOP end
  local operationType=__cv_T(operationLine) if not __cv_G() then clear(R) return __cv_STOP end
  if lineType~='number' or operationType~='number' or line%1~=0 or operationLine%1~=0 or line<0 or operationLine<0 or line>1073741823 or operationLine>1073741823 then clear(R) __cv_F('BERYL_RECORD',0) end
 else operationLine=packed%16384 line=(packed-operationLine)/16384 headerSize=4 end
 local immediateCount=size-headerSize
 if immediateCount<0 or immediateCount>__IMMEDIATES__ then clear(R) __cv_F('BERYL_RECORD',0) end
 local route=R[3] local routeType=__cv_T(route)
 if not __cv_G() then clear(R) return __cv_STOP end
 if routeType~='number' or route%1~=0 or route<0 or route>63 then clear(R) __cv_F('BERYL_RECORD',0) end
 local returnHome=route%4 route=(route-returnHome)/4
 local destination=route%4 local queueId=(route-destination)/4
 ctx.line=operationLine
 local has=queueId==0 and 0 or 1
 local outputQueue,outputHome,memory,liveEpoch
 if has==1 then
  outputQueue=queueId if outputQueue~=1 and outputQueue~=2 then clear(R) __cv_F('BERYL_QUEUE',0) end
  if destination~=1 then clear(R) __cv_F('BERYL_HOME',0) end outputHome=destination
 end
 if firstCount~=0 or secondCount~=0 then clear(R) __cv_F('BERYL_QUEUE',0) end
 local result
 __BERYL_TERMINAL_HANDLERS__
 if outputQueue==1 then if firstCount>=1 then __cv_F('BERYL_OVERFLOW',0) end firstValue=result firstCount=firstCount+1
 elseif outputQueue==2 then if secondCount>=1 then __cv_F('BERYL_OVERFLOW',0) end secondValue=result secondCount=secondCount+1
 else __cv_F('BERYL_QUEUE',0) end result=nil
 if liveEpoch==epoch then clear(R) __cv_F('BERYL_LIFETIME',0) end
 if outputQueue==1 then if firstCount<1 then __cv_F('BERYL_UNDERFLOW',0) end memory=firstValue firstValue=nil firstCount=firstCount-1
 elseif outputQueue==2 then if secondCount<1 then __cv_F('BERYL_UNDERFLOW',0) end memory=secondValue secondValue=nil secondCount=secondCount-1
 else __cv_F('BERYL_QUEUE',0) end liveEpoch=epoch
 if firstCount~=0 or secondCount~=0 then clear(R) __cv_F('BERYL_QUEUE',0) end
 clear(R)
 if not __cv_G() then clear(R) return __cv_STOP end
 ctx.line=line
 if returnHome~=1 then clear(R) __cv_F('BERYL_HOME',0) end
 if returnHome~=outputHome or liveEpoch~=epoch then clear(R) __cv_F('BERYL_LIFETIME',0) end
 if firstCount>=1 then __cv_F('BERYL_OVERFLOW',0) end firstValue=memory firstCount=firstCount+1 memory=nil
 if firstCount<1 then __cv_F('BERYL_UNDERFLOW',0) end local value=firstValue firstValue=nil firstCount=firstCount-1 clear(R)
 local scalar=ctx.one
 if scalar then
  local returned,mode=scalar(value) value=nil
  if not __cv_G() then clear(R) return __cv_STOP end
  if mode~=scalar or not ctx.one or mode~=ctx.one then clear(R) __cv_F('BERYL_CONTROL',0) end
  spare=R return returned,mode
 end
 local returned=__cv_P(value) value=nil
 if not __cv_G() then clear(R) return __cv_STOP end
 if __cv_T(returned)~='table' or __cv_T(returned.n)~='number' then clear(R) __cv_F('BERYL_CONTROL',0) end
 spare=R return returned
end
