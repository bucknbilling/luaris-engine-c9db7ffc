-- shape: metatable inheritance, input-dependent (reads INPUT)
local Animal = {}
Animal.__index = Animal
function Animal.new(name, energy) return setmetatable({ name = name, energy = energy }, Animal) end
function Animal:tire(amount) self.energy = self.energy - amount return self.energy end

local Dog = setmetatable({}, { __index = Animal })
Dog.__index = Dog
function Dog.new(name, e) return setmetatable(Animal.new(name, e), Dog) end
function Dog:bark() return self.name .. " barks" end

local d = Dog.new("Rex", INPUT * 10)
print(d:bark(), d:tire(INPUT), d.energy)
return d.energy
