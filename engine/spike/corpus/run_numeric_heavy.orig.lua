-- integer-heavy: exercises NumbersToExpressions across many contexts
local function fib(n)
	if n < 2 then
		return n
	end
	return fib(n - 1) + fib(n - 2)
end

local acc = 0
for i = 1, 15 do
	acc = acc + fib(i) * 2 - 1
end
print(acc)

local grid = {}
for r = 1, 4 do
	grid[r] = {}
	for c = 1, 4 do
		grid[r][c] = r * 10 + c
	end
end
print(grid[1][1], grid[4][4], grid[2][3])
print(255, 1000, 42 % 5, 2 ^ 8, 7 // 2)
