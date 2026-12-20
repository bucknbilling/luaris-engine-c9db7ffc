-- Bisect: a VARIADIC method invoked from inside ANOTHER method (42 only called it
-- from top level). This is the shape 10_inventory uses: add() calls self:record().
local Players = game:GetService("Players")
local Box = {}
Box.__index = Box
function Box.new() return setmetatable({ slots = {}, log = {} }, Box) end
function Box:record(kind, ...)
  local parts = { ... }
  local out = kind
  for i = 1, #parts do out = out .. "|" .. tostring(parts[i]) end
  self.log[#self.log + 1] = out
  return out
end
function Box:add(name, value)
  self.slots[#self.slots + 1] = { name = name, value = value }
  self:record("add", name, value)
  return #self.slots
end
local box = Box.new()
for i = 1, 4 do box:add("item_" .. i, i * 3) end
print("slots/log:", #box.slots, #box.log, Players and "svc" or "nosvc")
print(table.concat(box.log, ";"))
