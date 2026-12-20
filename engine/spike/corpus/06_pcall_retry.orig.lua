-- shape: pcall / error / retry loop, input-dependent threshold (reads INPUT)
local attempts = 0

local function flaky(threshold)
	attempts = attempts + 1
	if attempts < threshold then
		error("retry " .. attempts)
	end
	return "ok at " .. attempts
end

local function withRetry(fn, target, maxTries)
	for i = 1, maxTries do
		local ok, res = pcall(fn, target)
		if ok then
			return true, res
		end
	end
	return false, "gave up"
end

local ok, msg = withRetry(flaky, INPUT, 10)
print(tostring(ok), msg, attempts)
return attempts
