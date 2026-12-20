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
local function feature25(enabled, amount)
  local row = make("Frame", { Name = "Feature25", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 25", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f25"] = enabled
  State.nums["f25"] = amount * 25
  btn.MouseButton1Click:Connect(function()
    State.flags["f25"] = not State.flags["f25"]
    label.Text = "Feature 25: " .. tostring(State.flags["f25"])
    push("toggle", "f25", State.flags["f25"])
  end)
  if amount > 50 then push("high", "f25", amount) else push("low", "f25", amount) end
  return row
end
local function feature26(enabled, amount)
  local row = make("Frame", { Name = "Feature26", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 26", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f26"] = enabled
  State.nums["f26"] = amount * 26
  btn.MouseButton1Click:Connect(function()
    State.flags["f26"] = not State.flags["f26"]
    label.Text = "Feature 26: " .. tostring(State.flags["f26"])
    push("toggle", "f26", State.flags["f26"])
  end)
  if amount > 52 then push("high", "f26", amount) else push("low", "f26", amount) end
  return row
end
local function feature27(enabled, amount)
  local row = make("Frame", { Name = "Feature27", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 27", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f27"] = enabled
  State.nums["f27"] = amount * 27
  btn.MouseButton1Click:Connect(function()
    State.flags["f27"] = not State.flags["f27"]
    label.Text = "Feature 27: " .. tostring(State.flags["f27"])
    push("toggle", "f27", State.flags["f27"])
  end)
  if amount > 54 then push("high", "f27", amount) else push("low", "f27", amount) end
  return row
end
local function feature28(enabled, amount)
  local row = make("Frame", { Name = "Feature28", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 28", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f28"] = enabled
  State.nums["f28"] = amount * 28
  btn.MouseButton1Click:Connect(function()
    State.flags["f28"] = not State.flags["f28"]
    label.Text = "Feature 28: " .. tostring(State.flags["f28"])
    push("toggle", "f28", State.flags["f28"])
  end)
  if amount > 56 then push("high", "f28", amount) else push("low", "f28", amount) end
  return row
end
local function feature29(enabled, amount)
  local row = make("Frame", { Name = "Feature29", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 29", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f29"] = enabled
  State.nums["f29"] = amount * 29
  btn.MouseButton1Click:Connect(function()
    State.flags["f29"] = not State.flags["f29"]
    label.Text = "Feature 29: " .. tostring(State.flags["f29"])
    push("toggle", "f29", State.flags["f29"])
  end)
  if amount > 58 then push("high", "f29", amount) else push("low", "f29", amount) end
  return row
end
local function feature30(enabled, amount)
  local row = make("Frame", { Name = "Feature30", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 30", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f30"] = enabled
  State.nums["f30"] = amount * 30
  btn.MouseButton1Click:Connect(function()
    State.flags["f30"] = not State.flags["f30"]
    label.Text = "Feature 30: " .. tostring(State.flags["f30"])
    push("toggle", "f30", State.flags["f30"])
  end)
  if amount > 60 then push("high", "f30", amount) else push("low", "f30", amount) end
  return row
end
local function feature31(enabled, amount)
  local row = make("Frame", { Name = "Feature31", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 31", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f31"] = enabled
  State.nums["f31"] = amount * 31
  btn.MouseButton1Click:Connect(function()
    State.flags["f31"] = not State.flags["f31"]
    label.Text = "Feature 31: " .. tostring(State.flags["f31"])
    push("toggle", "f31", State.flags["f31"])
  end)
  if amount > 62 then push("high", "f31", amount) else push("low", "f31", amount) end
  return row
end
local function feature32(enabled, amount)
  local row = make("Frame", { Name = "Feature32", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 32", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f32"] = enabled
  State.nums["f32"] = amount * 32
  btn.MouseButton1Click:Connect(function()
    State.flags["f32"] = not State.flags["f32"]
    label.Text = "Feature 32: " .. tostring(State.flags["f32"])
    push("toggle", "f32", State.flags["f32"])
  end)
  if amount > 64 then push("high", "f32", amount) else push("low", "f32", amount) end
  return row
end
local function feature33(enabled, amount)
  local row = make("Frame", { Name = "Feature33", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 33", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f33"] = enabled
  State.nums["f33"] = amount * 33
  btn.MouseButton1Click:Connect(function()
    State.flags["f33"] = not State.flags["f33"]
    label.Text = "Feature 33: " .. tostring(State.flags["f33"])
    push("toggle", "f33", State.flags["f33"])
  end)
  if amount > 66 then push("high", "f33", amount) else push("low", "f33", amount) end
  return row
end
local function feature34(enabled, amount)
  local row = make("Frame", { Name = "Feature34", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 34", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f34"] = enabled
  State.nums["f34"] = amount * 34
  btn.MouseButton1Click:Connect(function()
    State.flags["f34"] = not State.flags["f34"]
    label.Text = "Feature 34: " .. tostring(State.flags["f34"])
    push("toggle", "f34", State.flags["f34"])
  end)
  if amount > 68 then push("high", "f34", amount) else push("low", "f34", amount) end
  return row
end
local function feature35(enabled, amount)
  local row = make("Frame", { Name = "Feature35", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 35", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f35"] = enabled
  State.nums["f35"] = amount * 35
  btn.MouseButton1Click:Connect(function()
    State.flags["f35"] = not State.flags["f35"]
    label.Text = "Feature 35: " .. tostring(State.flags["f35"])
    push("toggle", "f35", State.flags["f35"])
  end)
  if amount > 70 then push("high", "f35", amount) else push("low", "f35", amount) end
  return row
end
local function feature36(enabled, amount)
  local row = make("Frame", { Name = "Feature36", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 36", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f36"] = enabled
  State.nums["f36"] = amount * 36
  btn.MouseButton1Click:Connect(function()
    State.flags["f36"] = not State.flags["f36"]
    label.Text = "Feature 36: " .. tostring(State.flags["f36"])
    push("toggle", "f36", State.flags["f36"])
  end)
  if amount > 72 then push("high", "f36", amount) else push("low", "f36", amount) end
  return row
end
local function feature37(enabled, amount)
  local row = make("Frame", { Name = "Feature37", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 37", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f37"] = enabled
  State.nums["f37"] = amount * 37
  btn.MouseButton1Click:Connect(function()
    State.flags["f37"] = not State.flags["f37"]
    label.Text = "Feature 37: " .. tostring(State.flags["f37"])
    push("toggle", "f37", State.flags["f37"])
  end)
  if amount > 74 then push("high", "f37", amount) else push("low", "f37", amount) end
  return row
end
local function feature38(enabled, amount)
  local row = make("Frame", { Name = "Feature38", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 38", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f38"] = enabled
  State.nums["f38"] = amount * 38
  btn.MouseButton1Click:Connect(function()
    State.flags["f38"] = not State.flags["f38"]
    label.Text = "Feature 38: " .. tostring(State.flags["f38"])
    push("toggle", "f38", State.flags["f38"])
  end)
  if amount > 76 then push("high", "f38", amount) else push("low", "f38", amount) end
  return row
end
local function feature39(enabled, amount)
  local row = make("Frame", { Name = "Feature39", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 39", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f39"] = enabled
  State.nums["f39"] = amount * 39
  btn.MouseButton1Click:Connect(function()
    State.flags["f39"] = not State.flags["f39"]
    label.Text = "Feature 39: " .. tostring(State.flags["f39"])
    push("toggle", "f39", State.flags["f39"])
  end)
  if amount > 78 then push("high", "f39", amount) else push("low", "f39", amount) end
  return row
end
local function feature40(enabled, amount)
  local row = make("Frame", { Name = "Feature40", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 40", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f40"] = enabled
  State.nums["f40"] = amount * 40
  btn.MouseButton1Click:Connect(function()
    State.flags["f40"] = not State.flags["f40"]
    label.Text = "Feature 40: " .. tostring(State.flags["f40"])
    push("toggle", "f40", State.flags["f40"])
  end)
  if amount > 80 then push("high", "f40", amount) else push("low", "f40", amount) end
  return row
end
local function feature41(enabled, amount)
  local row = make("Frame", { Name = "Feature41", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 41", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f41"] = enabled
  State.nums["f41"] = amount * 41
  btn.MouseButton1Click:Connect(function()
    State.flags["f41"] = not State.flags["f41"]
    label.Text = "Feature 41: " .. tostring(State.flags["f41"])
    push("toggle", "f41", State.flags["f41"])
  end)
  if amount > 82 then push("high", "f41", amount) else push("low", "f41", amount) end
  return row
end
local function feature42(enabled, amount)
  local row = make("Frame", { Name = "Feature42", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 42", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f42"] = enabled
  State.nums["f42"] = amount * 42
  btn.MouseButton1Click:Connect(function()
    State.flags["f42"] = not State.flags["f42"]
    label.Text = "Feature 42: " .. tostring(State.flags["f42"])
    push("toggle", "f42", State.flags["f42"])
  end)
  if amount > 84 then push("high", "f42", amount) else push("low", "f42", amount) end
  return row
end
local function feature43(enabled, amount)
  local row = make("Frame", { Name = "Feature43", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 43", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f43"] = enabled
  State.nums["f43"] = amount * 43
  btn.MouseButton1Click:Connect(function()
    State.flags["f43"] = not State.flags["f43"]
    label.Text = "Feature 43: " .. tostring(State.flags["f43"])
    push("toggle", "f43", State.flags["f43"])
  end)
  if amount > 86 then push("high", "f43", amount) else push("low", "f43", amount) end
  return row
end
local function feature44(enabled, amount)
  local row = make("Frame", { Name = "Feature44", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 44", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f44"] = enabled
  State.nums["f44"] = amount * 44
  btn.MouseButton1Click:Connect(function()
    State.flags["f44"] = not State.flags["f44"]
    label.Text = "Feature 44: " .. tostring(State.flags["f44"])
    push("toggle", "f44", State.flags["f44"])
  end)
  if amount > 88 then push("high", "f44", amount) else push("low", "f44", amount) end
  return row
end
local function feature45(enabled, amount)
  local row = make("Frame", { Name = "Feature45", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 45", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f45"] = enabled
  State.nums["f45"] = amount * 45
  btn.MouseButton1Click:Connect(function()
    State.flags["f45"] = not State.flags["f45"]
    label.Text = "Feature 45: " .. tostring(State.flags["f45"])
    push("toggle", "f45", State.flags["f45"])
  end)
  if amount > 90 then push("high", "f45", amount) else push("low", "f45", amount) end
  return row
end
local function feature46(enabled, amount)
  local row = make("Frame", { Name = "Feature46", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 46", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f46"] = enabled
  State.nums["f46"] = amount * 46
  btn.MouseButton1Click:Connect(function()
    State.flags["f46"] = not State.flags["f46"]
    label.Text = "Feature 46: " .. tostring(State.flags["f46"])
    push("toggle", "f46", State.flags["f46"])
  end)
  if amount > 92 then push("high", "f46", amount) else push("low", "f46", amount) end
  return row
end
local function feature47(enabled, amount)
  local row = make("Frame", { Name = "Feature47", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 47", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f47"] = enabled
  State.nums["f47"] = amount * 47
  btn.MouseButton1Click:Connect(function()
    State.flags["f47"] = not State.flags["f47"]
    label.Text = "Feature 47: " .. tostring(State.flags["f47"])
    push("toggle", "f47", State.flags["f47"])
  end)
  if amount > 94 then push("high", "f47", amount) else push("low", "f47", amount) end
  return row
end
local function feature48(enabled, amount)
  local row = make("Frame", { Name = "Feature48", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 48", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f48"] = enabled
  State.nums["f48"] = amount * 48
  btn.MouseButton1Click:Connect(function()
    State.flags["f48"] = not State.flags["f48"]
    label.Text = "Feature 48: " .. tostring(State.flags["f48"])
    push("toggle", "f48", State.flags["f48"])
  end)
  if amount > 96 then push("high", "f48", amount) else push("low", "f48", amount) end
  return row
end
local function feature49(enabled, amount)
  local row = make("Frame", { Name = "Feature49", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 49", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f49"] = enabled
  State.nums["f49"] = amount * 49
  btn.MouseButton1Click:Connect(function()
    State.flags["f49"] = not State.flags["f49"]
    label.Text = "Feature 49: " .. tostring(State.flags["f49"])
    push("toggle", "f49", State.flags["f49"])
  end)
  if amount > 98 then push("high", "f49", amount) else push("low", "f49", amount) end
  return row
end
local function feature50(enabled, amount)
  local row = make("Frame", { Name = "Feature50", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 50", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f50"] = enabled
  State.nums["f50"] = amount * 50
  btn.MouseButton1Click:Connect(function()
    State.flags["f50"] = not State.flags["f50"]
    label.Text = "Feature 50: " .. tostring(State.flags["f50"])
    push("toggle", "f50", State.flags["f50"])
  end)
  if amount > 100 then push("high", "f50", amount) else push("low", "f50", amount) end
  return row
end
local function feature51(enabled, amount)
  local row = make("Frame", { Name = "Feature51", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 51", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f51"] = enabled
  State.nums["f51"] = amount * 51
  btn.MouseButton1Click:Connect(function()
    State.flags["f51"] = not State.flags["f51"]
    label.Text = "Feature 51: " .. tostring(State.flags["f51"])
    push("toggle", "f51", State.flags["f51"])
  end)
  if amount > 102 then push("high", "f51", amount) else push("low", "f51", amount) end
  return row
end
local function feature52(enabled, amount)
  local row = make("Frame", { Name = "Feature52", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 52", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f52"] = enabled
  State.nums["f52"] = amount * 52
  btn.MouseButton1Click:Connect(function()
    State.flags["f52"] = not State.flags["f52"]
    label.Text = "Feature 52: " .. tostring(State.flags["f52"])
    push("toggle", "f52", State.flags["f52"])
  end)
  if amount > 104 then push("high", "f52", amount) else push("low", "f52", amount) end
  return row
end
local function feature53(enabled, amount)
  local row = make("Frame", { Name = "Feature53", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 53", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f53"] = enabled
  State.nums["f53"] = amount * 53
  btn.MouseButton1Click:Connect(function()
    State.flags["f53"] = not State.flags["f53"]
    label.Text = "Feature 53: " .. tostring(State.flags["f53"])
    push("toggle", "f53", State.flags["f53"])
  end)
  if amount > 106 then push("high", "f53", amount) else push("low", "f53", amount) end
  return row
end
local function feature54(enabled, amount)
  local row = make("Frame", { Name = "Feature54", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 54", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f54"] = enabled
  State.nums["f54"] = amount * 54
  btn.MouseButton1Click:Connect(function()
    State.flags["f54"] = not State.flags["f54"]
    label.Text = "Feature 54: " .. tostring(State.flags["f54"])
    push("toggle", "f54", State.flags["f54"])
  end)
  if amount > 108 then push("high", "f54", amount) else push("low", "f54", amount) end
  return row
end
local function feature55(enabled, amount)
  local row = make("Frame", { Name = "Feature55", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 55", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f55"] = enabled
  State.nums["f55"] = amount * 55
  btn.MouseButton1Click:Connect(function()
    State.flags["f55"] = not State.flags["f55"]
    label.Text = "Feature 55: " .. tostring(State.flags["f55"])
    push("toggle", "f55", State.flags["f55"])
  end)
  if amount > 110 then push("high", "f55", amount) else push("low", "f55", amount) end
  return row
end
local function feature56(enabled, amount)
  local row = make("Frame", { Name = "Feature56", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 56", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f56"] = enabled
  State.nums["f56"] = amount * 56
  btn.MouseButton1Click:Connect(function()
    State.flags["f56"] = not State.flags["f56"]
    label.Text = "Feature 56: " .. tostring(State.flags["f56"])
    push("toggle", "f56", State.flags["f56"])
  end)
  if amount > 112 then push("high", "f56", amount) else push("low", "f56", amount) end
  return row
end
local function feature57(enabled, amount)
  local row = make("Frame", { Name = "Feature57", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 57", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f57"] = enabled
  State.nums["f57"] = amount * 57
  btn.MouseButton1Click:Connect(function()
    State.flags["f57"] = not State.flags["f57"]
    label.Text = "Feature 57: " .. tostring(State.flags["f57"])
    push("toggle", "f57", State.flags["f57"])
  end)
  if amount > 114 then push("high", "f57", amount) else push("low", "f57", amount) end
  return row
end
local function feature58(enabled, amount)
  local row = make("Frame", { Name = "Feature58", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 58", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f58"] = enabled
  State.nums["f58"] = amount * 58
  btn.MouseButton1Click:Connect(function()
    State.flags["f58"] = not State.flags["f58"]
    label.Text = "Feature 58: " .. tostring(State.flags["f58"])
    push("toggle", "f58", State.flags["f58"])
  end)
  if amount > 116 then push("high", "f58", amount) else push("low", "f58", amount) end
  return row
end
local function feature59(enabled, amount)
  local row = make("Frame", { Name = "Feature59", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 59", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f59"] = enabled
  State.nums["f59"] = amount * 59
  btn.MouseButton1Click:Connect(function()
    State.flags["f59"] = not State.flags["f59"]
    label.Text = "Feature 59: " .. tostring(State.flags["f59"])
    push("toggle", "f59", State.flags["f59"])
  end)
  if amount > 118 then push("high", "f59", amount) else push("low", "f59", amount) end
  return row
end
local function feature60(enabled, amount)
  local row = make("Frame", { Name = "Feature60", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 60", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f60"] = enabled
  State.nums["f60"] = amount * 60
  btn.MouseButton1Click:Connect(function()
    State.flags["f60"] = not State.flags["f60"]
    label.Text = "Feature 60: " .. tostring(State.flags["f60"])
    push("toggle", "f60", State.flags["f60"])
  end)
  if amount > 120 then push("high", "f60", amount) else push("low", "f60", amount) end
  return row
end
local function feature61(enabled, amount)
  local row = make("Frame", { Name = "Feature61", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 61", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f61"] = enabled
  State.nums["f61"] = amount * 61
  btn.MouseButton1Click:Connect(function()
    State.flags["f61"] = not State.flags["f61"]
    label.Text = "Feature 61: " .. tostring(State.flags["f61"])
    push("toggle", "f61", State.flags["f61"])
  end)
  if amount > 122 then push("high", "f61", amount) else push("low", "f61", amount) end
  return row
end
local function feature62(enabled, amount)
  local row = make("Frame", { Name = "Feature62", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 62", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f62"] = enabled
  State.nums["f62"] = amount * 62
  btn.MouseButton1Click:Connect(function()
    State.flags["f62"] = not State.flags["f62"]
    label.Text = "Feature 62: " .. tostring(State.flags["f62"])
    push("toggle", "f62", State.flags["f62"])
  end)
  if amount > 124 then push("high", "f62", amount) else push("low", "f62", amount) end
  return row
end
local function feature63(enabled, amount)
  local row = make("Frame", { Name = "Feature63", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 63", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f63"] = enabled
  State.nums["f63"] = amount * 63
  btn.MouseButton1Click:Connect(function()
    State.flags["f63"] = not State.flags["f63"]
    label.Text = "Feature 63: " .. tostring(State.flags["f63"])
    push("toggle", "f63", State.flags["f63"])
  end)
  if amount > 126 then push("high", "f63", amount) else push("low", "f63", amount) end
  return row
end
local function feature64(enabled, amount)
  local row = make("Frame", { Name = "Feature64", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 64", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f64"] = enabled
  State.nums["f64"] = amount * 64
  btn.MouseButton1Click:Connect(function()
    State.flags["f64"] = not State.flags["f64"]
    label.Text = "Feature 64: " .. tostring(State.flags["f64"])
    push("toggle", "f64", State.flags["f64"])
  end)
  if amount > 128 then push("high", "f64", amount) else push("low", "f64", amount) end
  return row
end
local function feature65(enabled, amount)
  local row = make("Frame", { Name = "Feature65", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 65", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f65"] = enabled
  State.nums["f65"] = amount * 65
  btn.MouseButton1Click:Connect(function()
    State.flags["f65"] = not State.flags["f65"]
    label.Text = "Feature 65: " .. tostring(State.flags["f65"])
    push("toggle", "f65", State.flags["f65"])
  end)
  if amount > 130 then push("high", "f65", amount) else push("low", "f65", amount) end
  return row
end
local function feature66(enabled, amount)
  local row = make("Frame", { Name = "Feature66", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 66", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f66"] = enabled
  State.nums["f66"] = amount * 66
  btn.MouseButton1Click:Connect(function()
    State.flags["f66"] = not State.flags["f66"]
    label.Text = "Feature 66: " .. tostring(State.flags["f66"])
    push("toggle", "f66", State.flags["f66"])
  end)
  if amount > 132 then push("high", "f66", amount) else push("low", "f66", amount) end
  return row
end
local function feature67(enabled, amount)
  local row = make("Frame", { Name = "Feature67", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 67", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f67"] = enabled
  State.nums["f67"] = amount * 67
  btn.MouseButton1Click:Connect(function()
    State.flags["f67"] = not State.flags["f67"]
    label.Text = "Feature 67: " .. tostring(State.flags["f67"])
    push("toggle", "f67", State.flags["f67"])
  end)
  if amount > 134 then push("high", "f67", amount) else push("low", "f67", amount) end
  return row
end
local function feature68(enabled, amount)
  local row = make("Frame", { Name = "Feature68", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 68", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f68"] = enabled
  State.nums["f68"] = amount * 68
  btn.MouseButton1Click:Connect(function()
    State.flags["f68"] = not State.flags["f68"]
    label.Text = "Feature 68: " .. tostring(State.flags["f68"])
    push("toggle", "f68", State.flags["f68"])
  end)
  if amount > 136 then push("high", "f68", amount) else push("low", "f68", amount) end
  return row
end
local function feature69(enabled, amount)
  local row = make("Frame", { Name = "Feature69", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 69", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f69"] = enabled
  State.nums["f69"] = amount * 69
  btn.MouseButton1Click:Connect(function()
    State.flags["f69"] = not State.flags["f69"]
    label.Text = "Feature 69: " .. tostring(State.flags["f69"])
    push("toggle", "f69", State.flags["f69"])
  end)
  if amount > 138 then push("high", "f69", amount) else push("low", "f69", amount) end
  return row
end
local function feature70(enabled, amount)
  local row = make("Frame", { Name = "Feature70", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 70", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f70"] = enabled
  State.nums["f70"] = amount * 70
  btn.MouseButton1Click:Connect(function()
    State.flags["f70"] = not State.flags["f70"]
    label.Text = "Feature 70: " .. tostring(State.flags["f70"])
    push("toggle", "f70", State.flags["f70"])
  end)
  if amount > 140 then push("high", "f70", amount) else push("low", "f70", amount) end
  return row
end
local function feature71(enabled, amount)
  local row = make("Frame", { Name = "Feature71", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 71", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f71"] = enabled
  State.nums["f71"] = amount * 71
  btn.MouseButton1Click:Connect(function()
    State.flags["f71"] = not State.flags["f71"]
    label.Text = "Feature 71: " .. tostring(State.flags["f71"])
    push("toggle", "f71", State.flags["f71"])
  end)
  if amount > 142 then push("high", "f71", amount) else push("low", "f71", amount) end
  return row
end
local function feature72(enabled, amount)
  local row = make("Frame", { Name = "Feature72", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 72", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f72"] = enabled
  State.nums["f72"] = amount * 72
  btn.MouseButton1Click:Connect(function()
    State.flags["f72"] = not State.flags["f72"]
    label.Text = "Feature 72: " .. tostring(State.flags["f72"])
    push("toggle", "f72", State.flags["f72"])
  end)
  if amount > 144 then push("high", "f72", amount) else push("low", "f72", amount) end
  return row
end
local function feature73(enabled, amount)
  local row = make("Frame", { Name = "Feature73", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 73", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f73"] = enabled
  State.nums["f73"] = amount * 73
  btn.MouseButton1Click:Connect(function()
    State.flags["f73"] = not State.flags["f73"]
    label.Text = "Feature 73: " .. tostring(State.flags["f73"])
    push("toggle", "f73", State.flags["f73"])
  end)
  if amount > 146 then push("high", "f73", amount) else push("low", "f73", amount) end
  return row
end
local function feature74(enabled, amount)
  local row = make("Frame", { Name = "Feature74", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 74", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f74"] = enabled
  State.nums["f74"] = amount * 74
  btn.MouseButton1Click:Connect(function()
    State.flags["f74"] = not State.flags["f74"]
    label.Text = "Feature 74: " .. tostring(State.flags["f74"])
    push("toggle", "f74", State.flags["f74"])
  end)
  if amount > 148 then push("high", "f74", amount) else push("low", "f74", amount) end
  return row
end
local function feature75(enabled, amount)
  local row = make("Frame", { Name = "Feature75", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 75", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f75"] = enabled
  State.nums["f75"] = amount * 75
  btn.MouseButton1Click:Connect(function()
    State.flags["f75"] = not State.flags["f75"]
    label.Text = "Feature 75: " .. tostring(State.flags["f75"])
    push("toggle", "f75", State.flags["f75"])
  end)
  if amount > 150 then push("high", "f75", amount) else push("low", "f75", amount) end
  return row
end
local function feature76(enabled, amount)
  local row = make("Frame", { Name = "Feature76", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 76", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f76"] = enabled
  State.nums["f76"] = amount * 76
  btn.MouseButton1Click:Connect(function()
    State.flags["f76"] = not State.flags["f76"]
    label.Text = "Feature 76: " .. tostring(State.flags["f76"])
    push("toggle", "f76", State.flags["f76"])
  end)
  if amount > 152 then push("high", "f76", amount) else push("low", "f76", amount) end
  return row
end
local function feature77(enabled, amount)
  local row = make("Frame", { Name = "Feature77", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 77", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f77"] = enabled
  State.nums["f77"] = amount * 77
  btn.MouseButton1Click:Connect(function()
    State.flags["f77"] = not State.flags["f77"]
    label.Text = "Feature 77: " .. tostring(State.flags["f77"])
    push("toggle", "f77", State.flags["f77"])
  end)
  if amount > 154 then push("high", "f77", amount) else push("low", "f77", amount) end
  return row
end
local function feature78(enabled, amount)
  local row = make("Frame", { Name = "Feature78", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 78", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f78"] = enabled
  State.nums["f78"] = amount * 78
  btn.MouseButton1Click:Connect(function()
    State.flags["f78"] = not State.flags["f78"]
    label.Text = "Feature 78: " .. tostring(State.flags["f78"])
    push("toggle", "f78", State.flags["f78"])
  end)
  if amount > 156 then push("high", "f78", amount) else push("low", "f78", amount) end
  return row
end
local function feature79(enabled, amount)
  local row = make("Frame", { Name = "Feature79", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 79", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f79"] = enabled
  State.nums["f79"] = amount * 79
  btn.MouseButton1Click:Connect(function()
    State.flags["f79"] = not State.flags["f79"]
    label.Text = "Feature 79: " .. tostring(State.flags["f79"])
    push("toggle", "f79", State.flags["f79"])
  end)
  if amount > 158 then push("high", "f79", amount) else push("low", "f79", amount) end
  return row
end
local function feature80(enabled, amount)
  local row = make("Frame", { Name = "Feature80", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 80", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f80"] = enabled
  State.nums["f80"] = amount * 80
  btn.MouseButton1Click:Connect(function()
    State.flags["f80"] = not State.flags["f80"]
    label.Text = "Feature 80: " .. tostring(State.flags["f80"])
    push("toggle", "f80", State.flags["f80"])
  end)
  if amount > 160 then push("high", "f80", amount) else push("low", "f80", amount) end
  return row
end
local function feature81(enabled, amount)
  local row = make("Frame", { Name = "Feature81", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 81", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f81"] = enabled
  State.nums["f81"] = amount * 81
  btn.MouseButton1Click:Connect(function()
    State.flags["f81"] = not State.flags["f81"]
    label.Text = "Feature 81: " .. tostring(State.flags["f81"])
    push("toggle", "f81", State.flags["f81"])
  end)
  if amount > 162 then push("high", "f81", amount) else push("low", "f81", amount) end
  return row
end
local function feature82(enabled, amount)
  local row = make("Frame", { Name = "Feature82", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 82", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f82"] = enabled
  State.nums["f82"] = amount * 82
  btn.MouseButton1Click:Connect(function()
    State.flags["f82"] = not State.flags["f82"]
    label.Text = "Feature 82: " .. tostring(State.flags["f82"])
    push("toggle", "f82", State.flags["f82"])
  end)
  if amount > 164 then push("high", "f82", amount) else push("low", "f82", amount) end
  return row
end
local function feature83(enabled, amount)
  local row = make("Frame", { Name = "Feature83", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 83", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f83"] = enabled
  State.nums["f83"] = amount * 83
  btn.MouseButton1Click:Connect(function()
    State.flags["f83"] = not State.flags["f83"]
    label.Text = "Feature 83: " .. tostring(State.flags["f83"])
    push("toggle", "f83", State.flags["f83"])
  end)
  if amount > 166 then push("high", "f83", amount) else push("low", "f83", amount) end
  return row
end
local function feature84(enabled, amount)
  local row = make("Frame", { Name = "Feature84", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 84", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f84"] = enabled
  State.nums["f84"] = amount * 84
  btn.MouseButton1Click:Connect(function()
    State.flags["f84"] = not State.flags["f84"]
    label.Text = "Feature 84: " .. tostring(State.flags["f84"])
    push("toggle", "f84", State.flags["f84"])
  end)
  if amount > 168 then push("high", "f84", amount) else push("low", "f84", amount) end
  return row
end
local function feature85(enabled, amount)
  local row = make("Frame", { Name = "Feature85", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 85", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f85"] = enabled
  State.nums["f85"] = amount * 85
  btn.MouseButton1Click:Connect(function()
    State.flags["f85"] = not State.flags["f85"]
    label.Text = "Feature 85: " .. tostring(State.flags["f85"])
    push("toggle", "f85", State.flags["f85"])
  end)
  if amount > 170 then push("high", "f85", amount) else push("low", "f85", amount) end
  return row
end
local function feature86(enabled, amount)
  local row = make("Frame", { Name = "Feature86", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 86", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f86"] = enabled
  State.nums["f86"] = amount * 86
  btn.MouseButton1Click:Connect(function()
    State.flags["f86"] = not State.flags["f86"]
    label.Text = "Feature 86: " .. tostring(State.flags["f86"])
    push("toggle", "f86", State.flags["f86"])
  end)
  if amount > 172 then push("high", "f86", amount) else push("low", "f86", amount) end
  return row
end
local function feature87(enabled, amount)
  local row = make("Frame", { Name = "Feature87", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 87", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f87"] = enabled
  State.nums["f87"] = amount * 87
  btn.MouseButton1Click:Connect(function()
    State.flags["f87"] = not State.flags["f87"]
    label.Text = "Feature 87: " .. tostring(State.flags["f87"])
    push("toggle", "f87", State.flags["f87"])
  end)
  if amount > 174 then push("high", "f87", amount) else push("low", "f87", amount) end
  return row
end
local function feature88(enabled, amount)
  local row = make("Frame", { Name = "Feature88", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 88", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f88"] = enabled
  State.nums["f88"] = amount * 88
  btn.MouseButton1Click:Connect(function()
    State.flags["f88"] = not State.flags["f88"]
    label.Text = "Feature 88: " .. tostring(State.flags["f88"])
    push("toggle", "f88", State.flags["f88"])
  end)
  if amount > 176 then push("high", "f88", amount) else push("low", "f88", amount) end
  return row
end
local function feature89(enabled, amount)
  local row = make("Frame", { Name = "Feature89", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 89", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f89"] = enabled
  State.nums["f89"] = amount * 89
  btn.MouseButton1Click:Connect(function()
    State.flags["f89"] = not State.flags["f89"]
    label.Text = "Feature 89: " .. tostring(State.flags["f89"])
    push("toggle", "f89", State.flags["f89"])
  end)
  if amount > 178 then push("high", "f89", amount) else push("low", "f89", amount) end
  return row
end
local function feature90(enabled, amount)
  local row = make("Frame", { Name = "Feature90", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 90", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f90"] = enabled
  State.nums["f90"] = amount * 90
  btn.MouseButton1Click:Connect(function()
    State.flags["f90"] = not State.flags["f90"]
    label.Text = "Feature 90: " .. tostring(State.flags["f90"])
    push("toggle", "f90", State.flags["f90"])
  end)
  if amount > 180 then push("high", "f90", amount) else push("low", "f90", amount) end
  return row
end
local function feature91(enabled, amount)
  local row = make("Frame", { Name = "Feature91", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 91", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f91"] = enabled
  State.nums["f91"] = amount * 91
  btn.MouseButton1Click:Connect(function()
    State.flags["f91"] = not State.flags["f91"]
    label.Text = "Feature 91: " .. tostring(State.flags["f91"])
    push("toggle", "f91", State.flags["f91"])
  end)
  if amount > 182 then push("high", "f91", amount) else push("low", "f91", amount) end
  return row
end
local function feature92(enabled, amount)
  local row = make("Frame", { Name = "Feature92", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 92", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f92"] = enabled
  State.nums["f92"] = amount * 92
  btn.MouseButton1Click:Connect(function()
    State.flags["f92"] = not State.flags["f92"]
    label.Text = "Feature 92: " .. tostring(State.flags["f92"])
    push("toggle", "f92", State.flags["f92"])
  end)
  if amount > 184 then push("high", "f92", amount) else push("low", "f92", amount) end
  return row
end
local function feature93(enabled, amount)
  local row = make("Frame", { Name = "Feature93", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 93", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f93"] = enabled
  State.nums["f93"] = amount * 93
  btn.MouseButton1Click:Connect(function()
    State.flags["f93"] = not State.flags["f93"]
    label.Text = "Feature 93: " .. tostring(State.flags["f93"])
    push("toggle", "f93", State.flags["f93"])
  end)
  if amount > 186 then push("high", "f93", amount) else push("low", "f93", amount) end
  return row
end
local function feature94(enabled, amount)
  local row = make("Frame", { Name = "Feature94", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 94", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f94"] = enabled
  State.nums["f94"] = amount * 94
  btn.MouseButton1Click:Connect(function()
    State.flags["f94"] = not State.flags["f94"]
    label.Text = "Feature 94: " .. tostring(State.flags["f94"])
    push("toggle", "f94", State.flags["f94"])
  end)
  if amount > 188 then push("high", "f94", amount) else push("low", "f94", amount) end
  return row
end
local function feature95(enabled, amount)
  local row = make("Frame", { Name = "Feature95", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 95", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f95"] = enabled
  State.nums["f95"] = amount * 95
  btn.MouseButton1Click:Connect(function()
    State.flags["f95"] = not State.flags["f95"]
    label.Text = "Feature 95: " .. tostring(State.flags["f95"])
    push("toggle", "f95", State.flags["f95"])
  end)
  if amount > 190 then push("high", "f95", amount) else push("low", "f95", amount) end
  return row
end
local function feature96(enabled, amount)
  local row = make("Frame", { Name = "Feature96", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 96", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f96"] = enabled
  State.nums["f96"] = amount * 96
  btn.MouseButton1Click:Connect(function()
    State.flags["f96"] = not State.flags["f96"]
    label.Text = "Feature 96: " .. tostring(State.flags["f96"])
    push("toggle", "f96", State.flags["f96"])
  end)
  if amount > 192 then push("high", "f96", amount) else push("low", "f96", amount) end
  return row
end
local function feature97(enabled, amount)
  local row = make("Frame", { Name = "Feature97", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 97", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f97"] = enabled
  State.nums["f97"] = amount * 97
  btn.MouseButton1Click:Connect(function()
    State.flags["f97"] = not State.flags["f97"]
    label.Text = "Feature 97: " .. tostring(State.flags["f97"])
    push("toggle", "f97", State.flags["f97"])
  end)
  if amount > 194 then push("high", "f97", amount) else push("low", "f97", amount) end
  return row
end
local function feature98(enabled, amount)
  local row = make("Frame", { Name = "Feature98", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 98", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f98"] = enabled
  State.nums["f98"] = amount * 98
  btn.MouseButton1Click:Connect(function()
    State.flags["f98"] = not State.flags["f98"]
    label.Text = "Feature 98: " .. tostring(State.flags["f98"])
    push("toggle", "f98", State.flags["f98"])
  end)
  if amount > 196 then push("high", "f98", amount) else push("low", "f98", amount) end
  return row
end
local function feature99(enabled, amount)
  local row = make("Frame", { Name = "Feature99", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 99", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f99"] = enabled
  State.nums["f99"] = amount * 99
  btn.MouseButton1Click:Connect(function()
    State.flags["f99"] = not State.flags["f99"]
    label.Text = "Feature 99: " .. tostring(State.flags["f99"])
    push("toggle", "f99", State.flags["f99"])
  end)
  if amount > 198 then push("high", "f99", amount) else push("low", "f99", amount) end
  return row
end
local function feature100(enabled, amount)
  local row = make("Frame", { Name = "Feature100", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 100", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f100"] = enabled
  State.nums["f100"] = amount * 100
  btn.MouseButton1Click:Connect(function()
    State.flags["f100"] = not State.flags["f100"]
    label.Text = "Feature 100: " .. tostring(State.flags["f100"])
    push("toggle", "f100", State.flags["f100"])
  end)
  if amount > 200 then push("high", "f100", amount) else push("low", "f100", amount) end
  return row
end
local function feature101(enabled, amount)
  local row = make("Frame", { Name = "Feature101", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 101", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f101"] = enabled
  State.nums["f101"] = amount * 101
  btn.MouseButton1Click:Connect(function()
    State.flags["f101"] = not State.flags["f101"]
    label.Text = "Feature 101: " .. tostring(State.flags["f101"])
    push("toggle", "f101", State.flags["f101"])
  end)
  if amount > 202 then push("high", "f101", amount) else push("low", "f101", amount) end
  return row
end
local function feature102(enabled, amount)
  local row = make("Frame", { Name = "Feature102", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 102", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f102"] = enabled
  State.nums["f102"] = amount * 102
  btn.MouseButton1Click:Connect(function()
    State.flags["f102"] = not State.flags["f102"]
    label.Text = "Feature 102: " .. tostring(State.flags["f102"])
    push("toggle", "f102", State.flags["f102"])
  end)
  if amount > 204 then push("high", "f102", amount) else push("low", "f102", amount) end
  return row
end
local function feature103(enabled, amount)
  local row = make("Frame", { Name = "Feature103", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 103", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f103"] = enabled
  State.nums["f103"] = amount * 103
  btn.MouseButton1Click:Connect(function()
    State.flags["f103"] = not State.flags["f103"]
    label.Text = "Feature 103: " .. tostring(State.flags["f103"])
    push("toggle", "f103", State.flags["f103"])
  end)
  if amount > 206 then push("high", "f103", amount) else push("low", "f103", amount) end
  return row
end
local function feature104(enabled, amount)
  local row = make("Frame", { Name = "Feature104", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 104", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f104"] = enabled
  State.nums["f104"] = amount * 104
  btn.MouseButton1Click:Connect(function()
    State.flags["f104"] = not State.flags["f104"]
    label.Text = "Feature 104: " .. tostring(State.flags["f104"])
    push("toggle", "f104", State.flags["f104"])
  end)
  if amount > 208 then push("high", "f104", amount) else push("low", "f104", amount) end
  return row
end
local function feature105(enabled, amount)
  local row = make("Frame", { Name = "Feature105", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 105", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f105"] = enabled
  State.nums["f105"] = amount * 105
  btn.MouseButton1Click:Connect(function()
    State.flags["f105"] = not State.flags["f105"]
    label.Text = "Feature 105: " .. tostring(State.flags["f105"])
    push("toggle", "f105", State.flags["f105"])
  end)
  if amount > 210 then push("high", "f105", amount) else push("low", "f105", amount) end
  return row
end
local function feature106(enabled, amount)
  local row = make("Frame", { Name = "Feature106", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 106", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f106"] = enabled
  State.nums["f106"] = amount * 106
  btn.MouseButton1Click:Connect(function()
    State.flags["f106"] = not State.flags["f106"]
    label.Text = "Feature 106: " .. tostring(State.flags["f106"])
    push("toggle", "f106", State.flags["f106"])
  end)
  if amount > 212 then push("high", "f106", amount) else push("low", "f106", amount) end
  return row
end
local function feature107(enabled, amount)
  local row = make("Frame", { Name = "Feature107", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 107", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f107"] = enabled
  State.nums["f107"] = amount * 107
  btn.MouseButton1Click:Connect(function()
    State.flags["f107"] = not State.flags["f107"]
    label.Text = "Feature 107: " .. tostring(State.flags["f107"])
    push("toggle", "f107", State.flags["f107"])
  end)
  if amount > 214 then push("high", "f107", amount) else push("low", "f107", amount) end
  return row
end
local function feature108(enabled, amount)
  local row = make("Frame", { Name = "Feature108", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 108", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f108"] = enabled
  State.nums["f108"] = amount * 108
  btn.MouseButton1Click:Connect(function()
    State.flags["f108"] = not State.flags["f108"]
    label.Text = "Feature 108: " .. tostring(State.flags["f108"])
    push("toggle", "f108", State.flags["f108"])
  end)
  if amount > 216 then push("high", "f108", amount) else push("low", "f108", amount) end
  return row
end
local function feature109(enabled, amount)
  local row = make("Frame", { Name = "Feature109", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 109", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f109"] = enabled
  State.nums["f109"] = amount * 109
  btn.MouseButton1Click:Connect(function()
    State.flags["f109"] = not State.flags["f109"]
    label.Text = "Feature 109: " .. tostring(State.flags["f109"])
    push("toggle", "f109", State.flags["f109"])
  end)
  if amount > 218 then push("high", "f109", amount) else push("low", "f109", amount) end
  return row
end
local function feature110(enabled, amount)
  local row = make("Frame", { Name = "Feature110", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 110", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f110"] = enabled
  State.nums["f110"] = amount * 110
  btn.MouseButton1Click:Connect(function()
    State.flags["f110"] = not State.flags["f110"]
    label.Text = "Feature 110: " .. tostring(State.flags["f110"])
    push("toggle", "f110", State.flags["f110"])
  end)
  if amount > 220 then push("high", "f110", amount) else push("low", "f110", amount) end
  return row
end
local function feature111(enabled, amount)
  local row = make("Frame", { Name = "Feature111", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 111", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f111"] = enabled
  State.nums["f111"] = amount * 111
  btn.MouseButton1Click:Connect(function()
    State.flags["f111"] = not State.flags["f111"]
    label.Text = "Feature 111: " .. tostring(State.flags["f111"])
    push("toggle", "f111", State.flags["f111"])
  end)
  if amount > 222 then push("high", "f111", amount) else push("low", "f111", amount) end
  return row
end
local function feature112(enabled, amount)
  local row = make("Frame", { Name = "Feature112", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 112", TextSize = 14, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f112"] = enabled
  State.nums["f112"] = amount * 112
  btn.MouseButton1Click:Connect(function()
    State.flags["f112"] = not State.flags["f112"]
    label.Text = "Feature 112: " .. tostring(State.flags["f112"])
    push("toggle", "f112", State.flags["f112"])
  end)
  if amount > 224 then push("high", "f112", amount) else push("low", "f112", amount) end
  return row
end
local function feature113(enabled, amount)
  local row = make("Frame", { Name = "Feature113", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 113", TextSize = 15, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f113"] = enabled
  State.nums["f113"] = amount * 113
  btn.MouseButton1Click:Connect(function()
    State.flags["f113"] = not State.flags["f113"]
    label.Text = "Feature 113: " .. tostring(State.flags["f113"])
    push("toggle", "f113", State.flags["f113"])
  end)
  if amount > 226 then push("high", "f113", amount) else push("low", "f113", amount) end
  return row
end
local function feature114(enabled, amount)
  local row = make("Frame", { Name = "Feature114", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 114", TextSize = 16, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f114"] = enabled
  State.nums["f114"] = amount * 114
  btn.MouseButton1Click:Connect(function()
    State.flags["f114"] = not State.flags["f114"]
    label.Text = "Feature 114: " .. tostring(State.flags["f114"])
    push("toggle", "f114", State.flags["f114"])
  end)
  if amount > 228 then push("high", "f114", amount) else push("low", "f114", amount) end
  return row
end
local function feature115(enabled, amount)
  local row = make("Frame", { Name = "Feature115", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 115", TextSize = 17, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f115"] = enabled
  State.nums["f115"] = amount * 115
  btn.MouseButton1Click:Connect(function()
    State.flags["f115"] = not State.flags["f115"]
    label.Text = "Feature 115: " .. tostring(State.flags["f115"])
    push("toggle", "f115", State.flags["f115"])
  end)
  if amount > 230 then push("high", "f115", amount) else push("low", "f115", amount) end
  return row
end
local function feature116(enabled, amount)
  local row = make("Frame", { Name = "Feature116", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 116", TextSize = 18, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f116"] = enabled
  State.nums["f116"] = amount * 116
  btn.MouseButton1Click:Connect(function()
    State.flags["f116"] = not State.flags["f116"]
    label.Text = "Feature 116: " .. tostring(State.flags["f116"])
    push("toggle", "f116", State.flags["f116"])
  end)
  if amount > 232 then push("high", "f116", amount) else push("low", "f116", amount) end
  return row
end
local function feature117(enabled, amount)
  local row = make("Frame", { Name = "Feature117", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 117", TextSize = 10, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f117"] = enabled
  State.nums["f117"] = amount * 117
  btn.MouseButton1Click:Connect(function()
    State.flags["f117"] = not State.flags["f117"]
    label.Text = "Feature 117: " .. tostring(State.flags["f117"])
    push("toggle", "f117", State.flags["f117"])
  end)
  if amount > 234 then push("high", "f117", amount) else push("low", "f117", amount) end
  return row
end
local function feature118(enabled, amount)
  local row = make("Frame", { Name = "Feature118", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 118", TextSize = 11, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f118"] = enabled
  State.nums["f118"] = amount * 118
  btn.MouseButton1Click:Connect(function()
    State.flags["f118"] = not State.flags["f118"]
    label.Text = "Feature 118: " .. tostring(State.flags["f118"])
    push("toggle", "f118", State.flags["f118"])
  end)
  if amount > 236 then push("high", "f118", amount) else push("low", "f118", amount) end
  return row
end
local function feature119(enabled, amount)
  local row = make("Frame", { Name = "Feature119", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 119", TextSize = 12, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f119"] = enabled
  State.nums["f119"] = amount * 119
  btn.MouseButton1Click:Connect(function()
    State.flags["f119"] = not State.flags["f119"]
    label.Text = "Feature 119: " .. tostring(State.flags["f119"])
    push("toggle", "f119", State.flags["f119"])
  end)
  if amount > 238 then push("high", "f119", amount) else push("low", "f119", amount) end
  return row
end
local function feature120(enabled, amount)
  local row = make("Frame", { Name = "Feature120", BorderSizePixel = 0 }, root)
  local label = make("TextLabel", { Text = "Feature 120", TextSize = 13, BackgroundTransparency = 1 }, row)
  local btn = make("TextButton", { Text = "Toggle", AutoButtonColor = true }, row)
  State.flags["f120"] = enabled
  State.nums["f120"] = amount * 120
  btn.MouseButton1Click:Connect(function()
    State.flags["f120"] = not State.flags["f120"]
    label.Text = "Feature 120: " .. tostring(State.flags["f120"])
    push("toggle", "f120", State.flags["f120"])
  end)
  if amount > 240 then push("high", "f120", amount) else push("low", "f120", amount) end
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
rows[#rows + 1] = feature25(false, 75)
rows[#rows + 1] = feature26(true, 78)
rows[#rows + 1] = feature27(false, 81)
rows[#rows + 1] = feature28(true, 84)
rows[#rows + 1] = feature29(false, 87)
rows[#rows + 1] = feature30(true, 90)
rows[#rows + 1] = feature31(false, 93)
rows[#rows + 1] = feature32(true, 96)
rows[#rows + 1] = feature33(false, 99)
rows[#rows + 1] = feature34(true, 102)
rows[#rows + 1] = feature35(false, 105)
rows[#rows + 1] = feature36(true, 108)
rows[#rows + 1] = feature37(false, 111)
rows[#rows + 1] = feature38(true, 114)
rows[#rows + 1] = feature39(false, 117)
rows[#rows + 1] = feature40(true, 120)
rows[#rows + 1] = feature41(false, 123)
rows[#rows + 1] = feature42(true, 126)
rows[#rows + 1] = feature43(false, 129)
rows[#rows + 1] = feature44(true, 132)
rows[#rows + 1] = feature45(false, 135)
rows[#rows + 1] = feature46(true, 138)
rows[#rows + 1] = feature47(false, 141)
rows[#rows + 1] = feature48(true, 144)
rows[#rows + 1] = feature49(false, 147)
rows[#rows + 1] = feature50(true, 150)
rows[#rows + 1] = feature51(false, 153)
rows[#rows + 1] = feature52(true, 156)
rows[#rows + 1] = feature53(false, 159)
rows[#rows + 1] = feature54(true, 162)
rows[#rows + 1] = feature55(false, 165)
rows[#rows + 1] = feature56(true, 168)
rows[#rows + 1] = feature57(false, 171)
rows[#rows + 1] = feature58(true, 174)
rows[#rows + 1] = feature59(false, 177)
rows[#rows + 1] = feature60(true, 180)
rows[#rows + 1] = feature61(false, 183)
rows[#rows + 1] = feature62(true, 186)
rows[#rows + 1] = feature63(false, 189)
rows[#rows + 1] = feature64(true, 192)
rows[#rows + 1] = feature65(false, 195)
rows[#rows + 1] = feature66(true, 198)
rows[#rows + 1] = feature67(false, 201)
rows[#rows + 1] = feature68(true, 204)
rows[#rows + 1] = feature69(false, 207)
rows[#rows + 1] = feature70(true, 210)
rows[#rows + 1] = feature71(false, 213)
rows[#rows + 1] = feature72(true, 216)
rows[#rows + 1] = feature73(false, 219)
rows[#rows + 1] = feature74(true, 222)
rows[#rows + 1] = feature75(false, 225)
rows[#rows + 1] = feature76(true, 228)
rows[#rows + 1] = feature77(false, 231)
rows[#rows + 1] = feature78(true, 234)
rows[#rows + 1] = feature79(false, 237)
rows[#rows + 1] = feature80(true, 240)
rows[#rows + 1] = feature81(false, 243)
rows[#rows + 1] = feature82(true, 246)
rows[#rows + 1] = feature83(false, 249)
rows[#rows + 1] = feature84(true, 252)
rows[#rows + 1] = feature85(false, 255)
rows[#rows + 1] = feature86(true, 258)
rows[#rows + 1] = feature87(false, 261)
rows[#rows + 1] = feature88(true, 264)
rows[#rows + 1] = feature89(false, 267)
rows[#rows + 1] = feature90(true, 270)
rows[#rows + 1] = feature91(false, 273)
rows[#rows + 1] = feature92(true, 276)
rows[#rows + 1] = feature93(false, 279)
rows[#rows + 1] = feature94(true, 282)
rows[#rows + 1] = feature95(false, 285)
rows[#rows + 1] = feature96(true, 288)
rows[#rows + 1] = feature97(false, 291)
rows[#rows + 1] = feature98(true, 294)
rows[#rows + 1] = feature99(false, 297)
rows[#rows + 1] = feature100(true, 300)
rows[#rows + 1] = feature101(false, 303)
rows[#rows + 1] = feature102(true, 306)
rows[#rows + 1] = feature103(false, 309)
rows[#rows + 1] = feature104(true, 312)
rows[#rows + 1] = feature105(false, 315)
rows[#rows + 1] = feature106(true, 318)
rows[#rows + 1] = feature107(false, 321)
rows[#rows + 1] = feature108(true, 324)
rows[#rows + 1] = feature109(false, 327)
rows[#rows + 1] = feature110(true, 330)
rows[#rows + 1] = feature111(false, 333)
rows[#rows + 1] = feature112(true, 336)
rows[#rows + 1] = feature113(false, 339)
rows[#rows + 1] = feature114(true, 342)
rows[#rows + 1] = feature115(false, 345)
rows[#rows + 1] = feature116(true, 348)
rows[#rows + 1] = feature117(false, 351)
rows[#rows + 1] = feature118(true, 354)
rows[#rows + 1] = feature119(false, 357)
rows[#rows + 1] = feature120(true, 360)
table.sort(State.log)
print("BigHub", built, #State.log, #rows)
print(table.concat(State.log, " | "))
