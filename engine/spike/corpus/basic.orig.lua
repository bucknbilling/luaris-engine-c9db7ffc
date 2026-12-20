local function greet(name)
  return "Hello, " .. name .. "!"
end
local total = 0
for i = 1, 5 do
  total = total + i
end
print(greet("world"), total)
return total
