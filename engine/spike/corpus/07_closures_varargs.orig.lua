-- shape: closures over loop vars + varargs/select, input-dependent (reads INPUT)
local function sum(...)
	local n = select("#", ...)
	local acc = 0
	for i = 1, n do
		acc = acc + select(i, ...)
	end
	return acc, n
end

local counters = {}
for i = 1, 3 do
	local calls = 0
	counters[i] = function()
		calls = calls + 1
		return i * INPUT + calls
	end
end

local a = counters[1]()
local b = counters[2]()
local total, count = sum(a, b, INPUT, 100)
print(a, b, total, count)
return total
