-- branches, loops, continue, goto, varargs, multiple returns, pcall
local function classify(n)
	if n < 0 then
		return "neg"
	elseif n == 0 then
		return "zero"
	else
		return "pos"
	end
end
print(classify(-2), classify(0), classify(5))

local sum = 0
for i = 1, 20 do
	if i % 3 == 0 then continue end
	if i > 15 then break end
	sum += i
end
print(sum)

local function pack(...)
	local t = { ... }
	return #t, select("#", ...)
end
print(pack(1, nil, 3, nil))

local ok, err = pcall(function() error("boom") end)
print(ok, tostring(err):match("boom") ~= nil)

local i = 0
repeat
	i += 1
until i >= 3
print(i)
