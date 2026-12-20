-- Second bisect step for the 10_inventory failure. 40_method_loop proved plain
-- self-mutating methods called from loops lift correctly, so this adds the constructs
-- 10_inventory uses that it does NOT: a vararg method, a method taking a function
-- argument, table.sort with a comparator closure, and pcall around a closure.
local Players = game:GetService("Players")

local Box = {}
Box.__index = Box

function Box.new(owner)
  return setmetatable({ owner = owner, slots = {}, log = {} }, Box)
end

-- vararg method
function Box:record(kind, ...)
  local parts = { ... }
  local out = kind
  for i = 1, #parts do
    out = out .. "|" .. tostring(parts[i])
  end
  self.log[#self.log + 1] = out
  return out
end

function Box:add(name, value)
  self.slots[#self.slots + 1] = { name = name, value = value }
  self:record("add", name, value)
  return #self.slots
end

-- method taking a function argument
function Box:filter(pred)
  local out = {}
  for i = 1, #self.slots do
    if pred(self.slots[i]) then
      out[#out + 1] = self.slots[i]
    end
  end
  return out
end

-- table.sort with a comparator closure
function Box:ranked()
  local copy = self:filter(function(s) return true end)
  table.sort(copy, function(a, b)
    if a.value == b.value then return a.name < b.name end
    return a.value > b.value
  end)
  return copy
end

local box = Box.new("p1")
for i = 1, 5 do
  box:add("item_" .. i, (i * 7) % 11)
end

local big = box:filter(function(s) return s.value > 3 end)
local ranked = box:ranked()

-- pcall around a closure that reads captured state
local ok, err = pcall(function()
  if #big == 0 then error("none") end
  return #big
end)

local names = {}
for i = 1, #ranked do
  names[#names + 1] = ranked[i].name .. "=" .. ranked[i].value
end

print("slots/log:", #box.slots, #box.log)
print("filter/ranked:", #big, #ranked)
print("pcall:", tostring(ok), tostring(err))
print(table.concat(names, ","), Players and "svc" or "nosvc")
print(table.concat(box.log, ";"))
