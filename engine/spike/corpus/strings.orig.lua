local parts = { "alpha", "beta", "gamma" }
local out = ""
for i = 1, #parts do
  out = out .. parts[i] .. ","
end
print("joined:", out)
return out
