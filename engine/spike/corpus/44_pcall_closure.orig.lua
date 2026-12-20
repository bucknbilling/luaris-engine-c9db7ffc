-- Bisect: pcall around a closure reading captured state.
local Players = game:GetService("Players")
local Box = {}
Box.__index = Box
function Box.new() return setmetatable({ slots = {} }, Box) end
function Box:add(v) self.slots[#self.slots + 1] = v end
local box = Box.new()
for i = 1, 3 do box:add(i * 2) end
local ok, err = pcall(function()
  if #box.slots == 0 then error("none") end
  return #box.slots
end)
print("slots:", #box.slots, Players and "svc" or "nosvc")
print("pcall:", tostring(ok), tostring(err))
