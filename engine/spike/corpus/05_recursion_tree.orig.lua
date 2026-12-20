-- shape: recursion, input-dependent (reads INPUT)
local function fib(n)
	if n < 2 then return n end
	return fib(n - 1) + fib(n - 2)
end
local t = {}
for i = 1, INPUT do
	t[i] = fib(i)
end
print(table.concat(t, ","))
return fib(INPUT)
