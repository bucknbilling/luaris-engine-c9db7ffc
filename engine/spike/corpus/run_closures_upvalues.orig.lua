-- exercises upvalue capture + shadowing — the cases a renamer must not break
local function counter()
	local n = 0
	return function()
		n = n + 1
		return n
	end
end

local c1 = counter()
local c2 = counter()
print(c1(), c1(), c2(), c1())

local x = 10
do
	local x = x + 5 -- shadows outer x, initialized from it
	print(x)
end
print(x)

local function outer(a)
	local function inner(b)
		return a + b -- a is an upvalue
	end
	return inner
end
print(outer(100)(23))
