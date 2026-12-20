-- shape: deep nested control flow + while/repeat, input-dependent (reads INPUT)
local total = 0
for a = 1, INPUT do
	for b = 1, 3 do
		if (a + b) % 2 == 0 then
			local k = 0
			while k < a do
				total = total + b
				k = k + 1
			end
		else
			total = total - 1
		end
	end
end

local j = 0
repeat
	j = j + 1
	total = total + j
until j >= INPUT

print("total", total)
return total
