-- Axis split A: variadic method called from INSIDE another method, result USED.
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
function Box:add(name, value)
  local written = self:record("add", name, value)
  return #written
end
local box = Box.new()
local total = 0
for i = 1, 4 do total = total + box:add("item_" .. i, i * 3) end
print("log/total:", #box.log, total, Players and "svc" or "nosvc")
print(table.concat(box.log, ";"))
