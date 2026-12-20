-- OOP with `:` method calls, chaining, varargs, multiple returns — deterministic
local Stack = {}
Stack.__index = Stack

function Stack.new()
	return setmetatable({ items = {}, n = 0 }, Stack)
end

function Stack:push(...)
	for _, v in ipairs({ ... }) do
		self.n = self.n + 1
		self.items[self.n] = v
	end
	return self -- enables chaining
end

function Stack:pop()
	if self.n == 0 then
		return nil
	end
	local v = self.items[self.n]
	self.items[self.n] = nil
	self.n = self.n - 1
	return v
end

function Stack:size()
	return self.n
end

local s = Stack.new()
s:push(1, 2):push(3):push(4, 5)
print(s:size())
print(s:pop(), s:pop())
print(s:size())

-- method call whose object is itself a call result
print(Stack.new():push(9):size())
