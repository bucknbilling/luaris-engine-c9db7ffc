(function()
 local classify=math and math.type
 if type(classify)~="function" then return nil end
 local number,floor,ceil=tonumber,math.floor,math.ceil
 local minimum,maximum=math.mininteger,math.maxinteger
 local wraps=false
 local attempts=0
 for index=maximum,maximum do
  attempts=attempts+1
  if attempts==2 then wraps=true break end
 end
 local function prepare(initial,limit,step)
  local index
  -- Native setup owns conversion order, diagnostics and the first iteration.
  for value=initial,limit,step do index=value break end
  if index==nil then return nil end
  limit,step=number(limit),number(step)
  if classify(index)=="integer" then
   if limit~=limit or limit<minimum then
    limit=minimum
   elseif limit>maximum then
    limit=maximum
   elseif step<0 then
    limit=ceil(limit)
   else
    limit=floor(limit)
   end
  else
   limit,step=limit*1.0,step*1.0
  end
  return index,limit,step
 end
 local function advance(index,limit,step)
  local value=index+step
  if step>0 then
   if value<=limit and (wraps or value>=index) then return value end
  else
   if limit<=value and (wraps or value<=index) then return value end
  end
 end
 return {prepare,advance}
end)()
