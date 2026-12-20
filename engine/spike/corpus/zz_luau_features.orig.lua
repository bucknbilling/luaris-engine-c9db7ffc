--!strict
-- Luau-only syntax the old Lua-5.1 front-end could not represent.

type Vector = { x: number, y: number }
type Handler = (msg: string, count: number) -> boolean

local function make(x: number, y: number): Vector
	return { x = x, y = y }
end

local v: Vector = make(1, 2)
local name = "world"
local greeting = `hello {name}, x={v.x} sum={v.x + v.y}`
local nested = `outer {`inner {name}`} end`

local total: number = 0
total += 5
total -= 1
total *= 2
total //= 1
total ^= 1
local s = "a"
s ..= "b"

for i = 1, 10 do
	if i % 2 == 0 then
		continue
	end
	total += i
end

local map: { [string]: number } = {}
map[greeting] = total

local cb: Handler = function(msg: string, count: number): boolean
	return #msg > count
end

print(greeting, nested, total, cb("hi", 1))
