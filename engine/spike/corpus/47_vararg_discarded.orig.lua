-- Axis split B: variadic method called from TOP LEVEL, result DISCARDED.
local Players = game:GetService("Players")
local Box = {}
Box.__index = Box
function Box.new() return setmetatable({ log = {} }, Box) end
function Box:record(kind, ...)
  local parts = { ... }
  local out = kind
  for i = 1, #parts do out = out .. "|" .. tostring(parts[i]) end
  self.log[#self.log + 1] = out
  return out
end
local box = Box.new()
for i = 1, 4 do box:record("add", "item_" .. i, i * 3) end
print("log:", #box.log, Players and "svc" or "nosvc")
print(table.concat(box.log, ";"))
