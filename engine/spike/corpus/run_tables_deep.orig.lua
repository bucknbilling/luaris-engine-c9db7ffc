-- nested tables, string keys, mixed constructors, ipairs/pairs — deterministic
local db = {
	users = {
		{ name = "ada", score = 90, tags = { "admin", "dev" } },
		{ name = "linus", score = 75, tags = { "dev" } },
	},
	meta = { version = "1.2.3", count = 2 },
}

local total = 0
for _, u in ipairs(db.users) do
	total = total + u.score
	local line = u.name .. "=" .. tostring(u.score) .. "[" .. table.concat(u.tags, ",") .. "]"
	print(line)
end
print("total", total, "v", db.meta.version)

local lookup = { ["a b"] = 1, ["c-d"] = 2 }
print(lookup["a b"] + lookup["c-d"])
