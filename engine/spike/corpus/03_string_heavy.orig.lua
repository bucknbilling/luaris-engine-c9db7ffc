-- shape: string ops, made input-dependent (reads INPUT) so it can't constant-fold
local n = INPUT
local s = string.format("user_%d_data", n)
local digits = s:gsub("%D", "")
local upper = s:upper()
local bar = string.rep("=", n)
print(s, digits, upper, #s, bar, string.byte(s, 1))
return digits
