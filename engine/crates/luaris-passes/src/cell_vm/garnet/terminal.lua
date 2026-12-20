if not __cv_G() then return __cv_STOP end
if not terminal then __cv_F('GARNET_TERMINAL',0) end
local R=spare or {} spare=nil __cv_O(R)
local wipe=wipe_terminal
local registerValue,registerLive=nil,false
local windowCount,invokedCount=0,0
if not __cv_G() then wipe(R) return __cv_STOP end
if not fetch(ctx,terminal,R,104729) then wipe(R) return __cv_STOP end
if R.n<7 or R[1]~=terminal_role or registerWindows~=1 or capacity~=2 or windowLimit~=1 then
 wipe(R) __cv_F('GARNET_TERMINAL',0)
end
local gates=R[2] local gateType=__cv_T(gates)
if not __cv_G() then wipe(R) return __cv_STOP end
if gateType~='number' or gates%1~=0 or gates<0 or gates>1073741823 then wipe(R) __cv_F('GARNET_TERMINAL',0) end
local window=gates%64
local destination=((gates-gates%64)/64)%64
local returned=((gates-gates%4096)/4096)%64
local killed=((gates-gates%262144)/262144)%64
local arguments=((gates-gates%16777216)/16777216)%8
local inputs=((gates-gates%134217728)/134217728)%8
if window~=1 or destination~=1 or returned~=destination or killed~=destination or arguments~=0 or inputs~=0 then wipe(R) __cv_F('GARNET_TERMINAL',0) end
if __CHAIN__ and R[5]~=initialChallenge then wipe(R) __cv_F('GARNET_CHAIN',0) end
local headerLine,operationLine,code=R[3],R[4],R[6]
if windowCount~=0 or invokedCount~=0 or registerLive then wipe(R) __cv_F('GARNET_WINDOW',0) end
__TERMINAL_HANDLERS__
-- The native primitive commits into the sole live register of this window.
-- Return reads the register, then kills it; no outgoing call window is opened.
if not __cv_G() then wipe(R) registerValue=nil registerLive=false return __cv_STOP end
if window~=1 or not registerLive or destination~=returned or returned~=killed
 or windowCount~=0 or invokedCount~=0 then
 wipe(R) registerValue=nil registerLive=false __cv_F('GARNET_REGISTER_GATE',0)
end
local value=registerValue
registerValue=nil registerLive=false
ctx.line=headerLine
if not __cv_G() then wipe(R) value=nil return __cv_STOP end
local one=ctx.one
if one then
 local result,mode=one(value) value=nil
 -- Keep the ownership checkpoints from packed-result validation.
 if not __cv_G() then wipe(R) return __cv_STOP end
 if not __cv_G() then wipe(R) return __cv_STOP end
 if mode~=one then wipe(R) __cv_F('GARNET_RETURN',0) end
 if not __cv_G() then wipe(R) return __cv_STOP end
 spare=R return result,mode
end
local result=__cv_P(value) value=nil
if not __cv_G() then wipe(R) return __cv_STOP end
local resultType=__cv_T(result)
if not __cv_G() then wipe(R) return __cv_STOP end
if resultType~='table' or result.n~=1 then wipe(R) __cv_F('GARNET_RETURN',0) end
if not __cv_G() then wipe(R) return __cv_STOP end
spare=R return result
