local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local State = { log = {}, flags = {}, nums = {} }
local built = 0
local function make(class, props, parent)
  local inst = Instance.new(class)
  built = built + 1
  for k, v in pairs(props) do inst[k] = v end
  if parent then inst.Parent = parent end
  return inst
end
local function push(k, n, v) State.log[#State.log + 1] = k .. ":" .. n .. "=" .. tostring(v) end
local gui = make("ScreenGui", { Name = "BigHub", ResetOnSpawn = false })
local root = make("Frame", { Name = "Root", BackgroundTransparency = 1 }, gui)
local function feature1(enabled, amount)
  local row = make("Frame", { Name = "Feature1", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 1", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f1"] = enabled
  State.nums["f1"] = amount * 1
  btn.MouseButton1Click:Connect(function()
    State.flags["f1"] = not State.flags["f1"]
    label.Text = "Feature 1: " .. tostring(State.flags["f1"])
    push("toggle", "f1", State.flags["f1"])
  end)
  if amount > 2 then push("high", "f1", amount) else push("low", "f1", amount) end
  return row
end
local function feature2(enabled, amount)
  local row = make("Frame", { Name = "Feature2", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 2", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f2"] = enabled
  State.nums["f2"] = amount * 2
  btn.MouseButton1Click:Connect(function()
    State.flags["f2"] = not State.flags["f2"]
    label.Text = "Feature 2: " .. tostring(State.flags["f2"])
    push("toggle", "f2", State.flags["f2"])
  end)
  if amount > 4 then push("high", "f2", amount) else push("low", "f2", amount) end
  return row
end
local function feature3(enabled, amount)
  local row = make("Frame", { Name = "Feature3", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 3", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f3"] = enabled
  State.nums["f3"] = amount * 3
  btn.MouseButton1Click:Connect(function()
    State.flags["f3"] = not State.flags["f3"]
    label.Text = "Feature 3: " .. tostring(State.flags["f3"])
    push("toggle", "f3", State.flags["f3"])
  end)
  if amount > 6 then push("high", "f3", amount) else push("low", "f3", amount) end
  return row
end
local function feature4(enabled, amount)
  local row = make("Frame", { Name = "Feature4", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 4", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f4"] = enabled
  State.nums["f4"] = amount * 4
  btn.MouseButton1Click:Connect(function()
    State.flags["f4"] = not State.flags["f4"]
    label.Text = "Feature 4: " .. tostring(State.flags["f4"])
    push("toggle", "f4", State.flags["f4"])
  end)
  if amount > 8 then push("high", "f4", amount) else push("low", "f4", amount) end
  return row
end
local function feature5(enabled, amount)
  local row = make("Frame", { Name = "Feature5", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 5", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f5"] = enabled
  State.nums["f5"] = amount * 5
  btn.MouseButton1Click:Connect(function()
    State.flags["f5"] = not State.flags["f5"]
    label.Text = "Feature 5: " .. tostring(State.flags["f5"])
    push("toggle", "f5", State.flags["f5"])
  end)
  if amount > 10 then push("high", "f5", amount) else push("low", "f5", amount) end
  return row
end
local function feature6(enabled, amount)
  local row = make("Frame", { Name = "Feature6", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 6", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f6"] = enabled
  State.nums["f6"] = amount * 6
  btn.MouseButton1Click:Connect(function()
    State.flags["f6"] = not State.flags["f6"]
    label.Text = "Feature 6: " .. tostring(State.flags["f6"])
    push("toggle", "f6", State.flags["f6"])
  end)
  if amount > 12 then push("high", "f6", amount) else push("low", "f6", amount) end
  return row
end
local function feature7(enabled, amount)
  local row = make("Frame", { Name = "Feature7", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 7", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f7"] = enabled
  State.nums["f7"] = amount * 7
  btn.MouseButton1Click:Connect(function()
    State.flags["f7"] = not State.flags["f7"]
    label.Text = "Feature 7: " .. tostring(State.flags["f7"])
    push("toggle", "f7", State.flags["f7"])
  end)
  if amount > 14 then push("high", "f7", amount) else push("low", "f7", amount) end
  return row
end
local function feature8(enabled, amount)
  local row = make("Frame", { Name = "Feature8", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 8", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f8"] = enabled
  State.nums["f8"] = amount * 8
  btn.MouseButton1Click:Connect(function()
    State.flags["f8"] = not State.flags["f8"]
    label.Text = "Feature 8: " .. tostring(State.flags["f8"])
    push("toggle", "f8", State.flags["f8"])
  end)
  if amount > 16 then push("high", "f8", amount) else push("low", "f8", amount) end
  return row
end
local function feature9(enabled, amount)
  local row = make("Frame", { Name = "Feature9", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 9", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f9"] = enabled
  State.nums["f9"] = amount * 9
  btn.MouseButton1Click:Connect(function()
    State.flags["f9"] = not State.flags["f9"]
    label.Text = "Feature 9: " .. tostring(State.flags["f9"])
    push("toggle", "f9", State.flags["f9"])
  end)
  if amount > 18 then push("high", "f9", amount) else push("low", "f9", amount) end
  return row
end
local function feature10(enabled, amount)
  local row = make("Frame", { Name = "Feature10", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 10", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f10"] = enabled
  State.nums["f10"] = amount * 10
  btn.MouseButton1Click:Connect(function()
    State.flags["f10"] = not State.flags["f10"]
    label.Text = "Feature 10: " .. tostring(State.flags["f10"])
    push("toggle", "f10", State.flags["f10"])
  end)
  if amount > 20 then push("high", "f10", amount) else push("low", "f10", amount) end
  return row
end
local function feature11(enabled, amount)
  local row = make("Frame", { Name = "Feature11", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 11", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f11"] = enabled
  State.nums["f11"] = amount * 11
  btn.MouseButton1Click:Connect(function()
    State.flags["f11"] = not State.flags["f11"]
    label.Text = "Feature 11: " .. tostring(State.flags["f11"])
    push("toggle", "f11", State.flags["f11"])
  end)
  if amount > 22 then push("high", "f11", amount) else push("low", "f11", amount) end
  return row
end
local function feature12(enabled, amount)
  local row = make("Frame", { Name = "Feature12", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 12", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f12"] = enabled
  State.nums["f12"] = amount * 12
  btn.MouseButton1Click:Connect(function()
    State.flags["f12"] = not State.flags["f12"]
    label.Text = "Feature 12: " .. tostring(State.flags["f12"])
    push("toggle", "f12", State.flags["f12"])
  end)
  if amount > 24 then push("high", "f12", amount) else push("low", "f12", amount) end
  return row
end
local function feature13(enabled, amount)
  local row = make("Frame", { Name = "Feature13", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 13", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f13"] = enabled
  State.nums["f13"] = amount * 13
  btn.MouseButton1Click:Connect(function()
    State.flags["f13"] = not State.flags["f13"]
    label.Text = "Feature 13: " .. tostring(State.flags["f13"])
    push("toggle", "f13", State.flags["f13"])
  end)
  if amount > 26 then push("high", "f13", amount) else push("low", "f13", amount) end
  return row
end
local function feature14(enabled, amount)
  local row = make("Frame", { Name = "Feature14", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 14", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f14"] = enabled
  State.nums["f14"] = amount * 14
  btn.MouseButton1Click:Connect(function()
    State.flags["f14"] = not State.flags["f14"]
    label.Text = "Feature 14: " .. tostring(State.flags["f14"])
    push("toggle", "f14", State.flags["f14"])
  end)
  if amount > 28 then push("high", "f14", amount) else push("low", "f14", amount) end
  return row
end
local function feature15(enabled, amount)
  local row = make("Frame", { Name = "Feature15", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 15", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f15"] = enabled
  State.nums["f15"] = amount * 15
  btn.MouseButton1Click:Connect(function()
    State.flags["f15"] = not State.flags["f15"]
    label.Text = "Feature 15: " .. tostring(State.flags["f15"])
    push("toggle", "f15", State.flags["f15"])
  end)
  if amount > 30 then push("high", "f15", amount) else push("low", "f15", amount) end
  return row
end
local function feature16(enabled, amount)
  local row = make("Frame", { Name = "Feature16", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 16", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f16"] = enabled
  State.nums["f16"] = amount * 16
  btn.MouseButton1Click:Connect(function()
    State.flags["f16"] = not State.flags["f16"]
    label.Text = "Feature 16: " .. tostring(State.flags["f16"])
    push("toggle", "f16", State.flags["f16"])
  end)
  if amount > 32 then push("high", "f16", amount) else push("low", "f16", amount) end
  return row
end
local function feature17(enabled, amount)
  local row = make("Frame", { Name = "Feature17", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 17", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f17"] = enabled
  State.nums["f17"] = amount * 17
  btn.MouseButton1Click:Connect(function()
    State.flags["f17"] = not State.flags["f17"]
    label.Text = "Feature 17: " .. tostring(State.flags["f17"])
    push("toggle", "f17", State.flags["f17"])
  end)
  if amount > 34 then push("high", "f17", amount) else push("low", "f17", amount) end
  return row
end
local function feature18(enabled, amount)
  local row = make("Frame", { Name = "Feature18", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 18", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f18"] = enabled
  State.nums["f18"] = amount * 18
  btn.MouseButton1Click:Connect(function()
    State.flags["f18"] = not State.flags["f18"]
    label.Text = "Feature 18: " .. tostring(State.flags["f18"])
    push("toggle", "f18", State.flags["f18"])
  end)
  if amount > 36 then push("high", "f18", amount) else push("low", "f18", amount) end
  return row
end
local function feature19(enabled, amount)
  local row = make("Frame", { Name = "Feature19", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 19", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f19"] = enabled
  State.nums["f19"] = amount * 19
  btn.MouseButton1Click:Connect(function()
    State.flags["f19"] = not State.flags["f19"]
    label.Text = "Feature 19: " .. tostring(State.flags["f19"])
    push("toggle", "f19", State.flags["f19"])
  end)
  if amount > 38 then push("high", "f19", amount) else push("low", "f19", amount) end
  return row
end
local function feature20(enabled, amount)
  local row = make("Frame", { Name = "Feature20", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 20", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f20"] = enabled
  State.nums["f20"] = amount * 20
  btn.MouseButton1Click:Connect(function()
    State.flags["f20"] = not State.flags["f20"]
    label.Text = "Feature 20: " .. tostring(State.flags["f20"])
    push("toggle", "f20", State.flags["f20"])
  end)
  if amount > 40 then push("high", "f20", amount) else push("low", "f20", amount) end
  return row
end
local function feature21(enabled, amount)
  local row = make("Frame", { Name = "Feature21", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 21", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f21"] = enabled
  State.nums["f21"] = amount * 21
  btn.MouseButton1Click:Connect(function()
    State.flags["f21"] = not State.flags["f21"]
    label.Text = "Feature 21: " .. tostring(State.flags["f21"])
    push("toggle", "f21", State.flags["f21"])
  end)
  if amount > 42 then push("high", "f21", amount) else push("low", "f21", amount) end
  return row
end
local function feature22(enabled, amount)
  local row = make("Frame", { Name = "Feature22", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 22", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f22"] = enabled
  State.nums["f22"] = amount * 22
  btn.MouseButton1Click:Connect(function()
    State.flags["f22"] = not State.flags["f22"]
    label.Text = "Feature 22: " .. tostring(State.flags["f22"])
    push("toggle", "f22", State.flags["f22"])
  end)
  if amount > 44 then push("high", "f22", amount) else push("low", "f22", amount) end
  return row
end
local function feature23(enabled, amount)
  local row = make("Frame", { Name = "Feature23", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 23", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f23"] = enabled
  State.nums["f23"] = amount * 23
  btn.MouseButton1Click:Connect(function()
    State.flags["f23"] = not State.flags["f23"]
    label.Text = "Feature 23: " .. tostring(State.flags["f23"])
    push("toggle", "f23", State.flags["f23"])
  end)
  if amount > 46 then push("high", "f23", amount) else push("low", "f23", amount) end
  return row
end
local function feature24(enabled, amount)
  local row = make("Frame", { Name = "Feature24", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 24", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f24"] = enabled
  State.nums["f24"] = amount * 24
  btn.MouseButton1Click:Connect(function()
    State.flags["f24"] = not State.flags["f24"]
    label.Text = "Feature 24: " .. tostring(State.flags["f24"])
    push("toggle", "f24", State.flags["f24"])
  end)
  if amount > 48 then push("high", "f24", amount) else push("low", "f24", amount) end
  return row
end
local rows = {}
rows[#rows + 1] = feature1(false, 3)
rows[#rows + 1] = feature2(true, 6)
rows[#rows + 1] = feature3(false, 9)
rows[#rows + 1] = feature4(true, 12)
rows[#rows + 1] = feature5(false, 15)
rows[#rows + 1] = feature6(true, 18)
rows[#rows + 1] = feature7(false, 21)
rows[#rows + 1] = feature8(true, 24)
rows[#rows + 1] = feature9(false, 27)
rows[#rows + 1] = feature10(true, 30)
rows[#rows + 1] = feature11(false, 33)
rows[#rows + 1] = feature12(true, 36)
rows[#rows + 1] = feature13(false, 39)
rows[#rows + 1] = feature14(true, 42)
rows[#rows + 1] = feature15(false, 45)
rows[#rows + 1] = feature16(true, 48)
rows[#rows + 1] = feature17(false, 51)
rows[#rows + 1] = feature18(true, 54)
rows[#rows + 1] = feature19(false, 57)
rows[#rows + 1] = feature20(true, 60)
rows[#rows + 1] = feature21(false, 63)
rows[#rows + 1] = feature22(true, 66)
rows[#rows + 1] = feature23(false, 69)
rows[#rows + 1] = feature24(true, 72)
table.sort(State.log)
print("BigHub", built, #State.log, #rows)
print(table.concat(State.log, " | "))
