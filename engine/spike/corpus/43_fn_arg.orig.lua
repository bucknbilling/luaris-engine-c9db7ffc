-- Bisect: method taking a function argument + table.sort with a comparator closure.
local Players = game:GetService("Players")
local Box = {}
Box.__index = Box
function Box.new() return setmetatable({ slots = {} }, Box) end
function Box:add(name, value) self.slots[#self.slots + 1] = { name = name, value = value } end
function Box:filter(pred)
  local out = {}
  for i = 1, #self.slots do
    if pred(self.slots[i]) then out[#out + 1] = self.slots[i] end
  end
  return out
end
local box = Box.new()
for i = 1, 5 do box:add("item_" .. i, (i * 7) % 11) end
local big = box:filter(function(s) return s.value > 3 end)
table.sort(big, function(a, b) return a.value > b.value end)
local names = {}
for i = 1, #big do names[#names + 1] = big[i].name .. "=" .. big[i].value end
print("slots/big:", #box.slots, #big, Players and "svc" or "nosvc")
print(table.concat(names, ","))
