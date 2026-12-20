-- deterministic, runnable under bare luau (no Roblox API)
local Vec = {}
Vec.__index = Vec
function Vec.new(x, y) return setmetatable({ x = x, y = y }, Vec) end
function Vec.__add(a, b) return Vec.new(a.x + b.x, a.y + b.y) end
function Vec:len2() return self.x * self.x + self.y * self.y end

local a = Vec.new(3, 4)
local b = Vec.new(1, 2)
local c = a + b
print(c.x, c.y, a:len2())

local counter = setmetatable({}, { __index = function() return 0 end })
counter.hits = (counter.hits or 0) + 1
print(counter.hits, counter.missing)
