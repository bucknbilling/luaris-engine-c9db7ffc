-- Inventory system: OOP, closures, string building, sorting, varargs.
local Item = {}
Item.__index = Item

function Item.new(name, kind, value, weight)
  return setmetatable({ name = name, kind = kind, value = value, weight = weight, count = 1 }, Item)
end

function Item:describe()
  return string.format("%s [%s] x%d worth %d (%.1fkg)", self.name, self.kind, self.count, self.value * self.count, self.weight * self.count)
end

function Item:merge(other)
  if other.name ~= self.name then return false end
  self.count = self.count + other.count
  return true
end

local Inventory = setmetatable({}, { __index = Item })
Inventory.__index = Inventory

function Inventory.new(owner, capacity)
  return setmetatable({ owner = owner, capacity = capacity, slots = {}, log = {} }, Inventory)
end

function Inventory:totalWeight()
  local sum = 0
  for i = 1, #self.slots do
    sum = sum + self.slots[i].weight * self.slots[i].count
  end
  return sum
end

function Inventory:record(fmt, ...)
  local parts = { ... }
  local out = fmt
  for i = 1, #parts do
    out = out .. "|" .. tostring(parts[i])
  end
  self.log[#self.log + 1] = out
  return out
end

function Inventory:add(item)
  for i = 1, #self.slots do
    if self.slots[i]:merge(item) then
      self:record("merge", item.name, self.slots[i].count)
      return true
    end
  end
  if #self.slots >= self.capacity then
    self:record("full", item.name)
    return false
  end
  if self:totalWeight() + item.weight > self.capacity * 10 then
    self:record("heavy", item.name)
    return false
  end
  self.slots[#self.slots + 1] = item
  self:record("add", item.name, #self.slots)
  return true
end

function Inventory:remove(name, count)
  count = count or 1
  for i = #self.slots, 1, -1 do
    local slot = self.slots[i]
    if slot.name == name then
      if slot.count > count then
        slot.count = slot.count - count
        self:record("take", name, count)
        return count
      end
      local removed = slot.count
      table.remove(self.slots, i)
      self:record("drop", name, removed)
      return removed
    end
  end
  self:record("miss", name)
  return 0
end

function Inventory:filter(pred)
  local out = {}
  for i = 1, #self.slots do
    if pred(self.slots[i]) then
      out[#out + 1] = self.slots[i]
    end
  end
  return out
end

function Inventory:sortedByValue()
  local copy = self:filter(function(s) return true end)
  table.sort(copy, function(a, b)
    if a.value * a.count == b.value * b.count then
      return a.name < b.name
    end
    return a.value * a.count > b.value * b.count
  end)
  return copy
end

function Inventory:report()
  local lines = { "== " .. self.owner .. " ==" }
  local ranked = self:sortedByValue()
  for i = 1, #ranked do
    lines[#lines + 1] = i .. ". " .. ranked[i]:describe()
  end
  lines[#lines + 1] = string.format("weight %.1f / %d", self:totalWeight(), self.capacity * 10)
  return table.concat(lines, "\n")
end

local function makeStock(seed)
  local kinds = { "ore", "gem", "tool", "food" }
  local stock = {}
  local n = seed % 5 + 4
  for i = 1, n do
    local kind = kinds[(i + seed) % #kinds + 1]
    local value = (i * 7 + seed * 3) % 50 + 5
    local weight = ((i * 3 + seed) % 9 + 1) / 2
    stock[i] = Item.new(kind .. "_" .. i, kind, value, weight)
  end
  return stock
end

local function run(seed)
  local inv = Inventory.new("player_" .. seed, 6)
  local stock = makeStock(seed)
  for i = 1, #stock do
    inv:add(stock[i])
  end
  for i = 1, #stock do
    inv:add(Item.new(stock[i].name, stock[i].kind, stock[i].value, stock[i].weight))
  end
  inv:remove(stock[1].name, 1)
  inv:remove("does_not_exist", 3)
  local valuable = inv:filter(function(s) return s.value > 20 end)
  local ok, err = pcall(function()
    if #valuable == 0 then error("no valuables") end
    return #valuable
  end)
  return inv:report() .. "\n" .. tostring(ok) .. " " .. tostring(err) .. "\n" .. table.concat(inv.log, ";")
end

-- Seed from the game tree rather than an undefined global. Reading `game` keeps the constant
-- fold from collapsing the whole script to its output literal (it only folds programs that are
-- provably input-independent), so this fixture exercises the real reconstruction path.
local Players = game:GetService("Players")
local marker = Instance.new("Folder")
marker.Name = "InventoryProbe"
marker.Parent = Players

local seed = #marker.Name % 7 + 2
print(run(seed))
print(run(seed + 1))
