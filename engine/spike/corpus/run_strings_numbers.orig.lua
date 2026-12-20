-- string ops, numeric edge cases, table sort — all deterministic under luau
local parts = {}
for i = 1, 6 do
	parts[i] = string.format("%d:%x", i, i * 17)
end
print(table.concat(parts, ","))

local s = "Hello, World"
print(s:upper(), s:sub(1, 5), #s, s:find("World"))

local nums = { 5, 3, 9, 1, 7, 2 }
table.sort(nums)
print(table.concat(nums, " "))

print(math.floor(3.7), math.max(1, 9, 4), 10 // 3, 2 ^ 10, 7 % 3)
print(0xFF, 1e3, tostring(1 / 0), tostring(-1 / 0))
print(tonumber("42"), tonumber("3.14"), tonumber("z", 36))
