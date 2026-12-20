-- Minimal repro candidate for the 10_inventory failure: a method that mutates self,
-- invoked from inside a numeric `for`. Kept tiny so the lifted CFG is readable.
local Players = game:GetService("Players")

local Bag = {}
Bag.__index = Bag

function Bag.new()
  return setmetatable({ items = {}, hits = 0 }, Bag)
end

function Bag:add(name)
  self.items[#self.items + 1] = name
  self.hits = self.hits + 1
  return #self.items
end

local bag = Bag.new()
local names = { "a", "b", "c", "d" }

-- (1) method call inside a NUMERIC for
for i = 1, #names do
  bag:add(names[i] .. "_n")
end

-- (2) method call inside a GENERIC for
for _, n in ipairs(names) do
  bag:add(n .. "_g")
end

-- (3) method call straight-line (known to work)
bag:add("direct")

-- (4) plain function call inside a numeric for
local log = {}
local function push(v) log[#log + 1] = v end
for i = 1, #names do
  push(names[i])
end

print("numeric+generic+direct:", #bag.items, bag.hits)
print("plain fn in loop:", #log)
print(table.concat(bag.items, ","), Players and "svc" or "nosvc")
