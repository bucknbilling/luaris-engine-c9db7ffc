if not __cv_G() then return __cv_STOP end
if not terminal then __cv_F('MICA_TERMINAL',0) end
local R=spare or {} spare=nil __cv_O(R)
local wipe=wipe_terminal
if not __cv_G() then wipe(R) return __cv_STOP end
if not fetch(ctx,terminal,R,104729) then wipe(R) return __cv_STOP end
if R.n<4 or R[1]~=terminal_role then wipe(R) __cv_F('MICA_TERMINAL',0) end
local packed=R[2] local packedType=__cv_T(packed)
if not __cv_G() then wipe(R) return __cv_STOP end
if packedType~='number' or packed%1~=0 or packed< -1 or packed>1073741823 then wipe(R) __cv_F('MICA_TERMINAL',0) end
local headerLine,operationLine,headerSize
if packed==-1 then
 if R.n<6 then wipe(R) __cv_F('MICA_TERMINAL',0) end
 headerLine,operationLine,headerSize=R[5],R[6],6
 local headerType=__cv_T(headerLine)
 if not __cv_G() then wipe(R) return __cv_STOP end
 local operationType=__cv_T(operationLine)
 if not __cv_G() then wipe(R) return __cv_STOP end
 if headerType~='number' or operationType~='number' or headerLine%1~=0 or operationLine%1~=0 or headerLine<0 or operationLine<0 or headerLine>1073741823 or operationLine>1073741823 then wipe(R) __cv_F('MICA_TERMINAL',0) end
else
 if packed%4~=0 then wipe(R) __cv_F('MICA_TERMINAL',0) end
 local lines=packed/4 operationLine=lines%16384 headerLine=(lines-operationLine)/16384 headerSize=4
end
if __CHAIN__ and R[3]~=initialChallenge then wipe(R) __cv_F('MICA_CHAIN',0) end
local code=R[4]
local acc
__TERMINAL_HANDLERS__
ctx.line=headerLine
if not __cv_G() then wipe(R) return __cv_STOP end
local one=ctx.one
if one then
 local result,mode=one(acc)
 -- Keep the ownership checkpoints from packed-result validation.
 if not __cv_G() then wipe(R) return __cv_STOP end
 if not __cv_G() then wipe(R) return __cv_STOP end
 if mode~=one then wipe(R) __cv_F('MICA_RETURN',0) end
 if not __cv_G() then wipe(R) return __cv_STOP end
 spare=R return result,mode
end
local result=__cv_P(acc)
if not __cv_G() then wipe(R) return __cv_STOP end
local resultType=__cv_T(result)
if not __cv_G() then wipe(R) return __cv_STOP end
if resultType~='table' or result.n~=1 then __cv_F('MICA_RETURN',0) end
if not __cv_G() then wipe(R) return __cv_STOP end
spare=R return result
