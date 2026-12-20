-- Realistic Roblox hub script: services, GUI construction, config table,
-- connections, tabs, a settings store and a scanning loop.
local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local TweenService = game:GetService("TweenService")
local UserInputService = game:GetService("UserInputService")

local LocalPlayer = Players.LocalPlayer

local Config = {
  Name = "Nova Hub",
  Version = "2.4.1",
  Accent = Color3.fromRGB(255, 90, 165),
  Background = Color3.fromRGB(18, 16, 20),
  Width = 520,
  Height = 340,
  Keybind = Enum.KeyCode.RightShift
}

local State = {
  open = true,
  activeTab = "Main",
  toggles = {},
  sliders = {},
  log = {}
}

local function push(kind, name, value)
  State.log[#State.log + 1] = kind .. ":" .. name .. "=" .. tostring(value)
end

-- Deliberately no :GetChildren() walk anywhere in this script: the verification shim
-- answers every child lookup, so a reflective traversal would never terminate.
local built = 0

local function make(class, props, parent)
  local inst = Instance.new(class)
  built = built + 1
  for key, value in pairs(props) do
    inst[key] = value
  end
  if parent then
    inst.Parent = parent
  end
  return inst
end

local screenGui = make("ScreenGui", {
  Name = Config.Name,
  ResetOnSpawn = false,
  ZIndexBehavior = Enum.ZIndexBehavior.Sibling
})

local main = make("Frame", {
  Name = "Main",
  Size = UDim2.new(0, Config.Width, 0, Config.Height),
  Position = UDim2.new(0.5, -Config.Width / 2, 0.5, -Config.Height / 2),
  BackgroundColor3 = Config.Background,
  BorderSizePixel = 0
}, screenGui)

make("UICorner", { CornerRadius = UDim.new(0, 10) }, main)

local header = make("Frame", {
  Name = "Header",
  Size = UDim2.new(1, 0, 0, 40),
  BackgroundColor3 = Config.Accent,
  BorderSizePixel = 0
}, main)

local title = make("TextLabel", {
  Name = "Title",
  Size = UDim2.new(1, -20, 1, 0),
  Position = UDim2.new(0, 12, 0, 0),
  BackgroundTransparency = 1,
  Text = Config.Name .. " v" .. Config.Version,
  TextColor3 = Color3.fromRGB(255, 255, 255),
  TextXAlignment = Enum.TextXAlignment.Left,
  TextSize = 16
}, header)

local tabHolder = make("Frame", {
  Name = "Tabs",
  Size = UDim2.new(0, 130, 1, -40),
  Position = UDim2.new(0, 0, 0, 40),
  BackgroundTransparency = 1
}, main)

local pageHolder = make("Frame", {
  Name = "Pages",
  Size = UDim2.new(1, -130, 1, -40),
  Position = UDim2.new(0, 130, 0, 40),
  BackgroundTransparency = 1
}, main)

local pages = {}

local function addTab(name, order)
  local button = make("TextButton", {
    Name = name,
    Size = UDim2.new(1, -12, 0, 30),
    Position = UDim2.new(0, 6, 0, 6 + (order - 1) * 34),
    BackgroundColor3 = Color3.fromRGB(30, 27, 32),
    Text = name,
    TextColor3 = Color3.fromRGB(220, 220, 220),
    TextSize = 13,
    BorderSizePixel = 0
  }, tabHolder)

  local page = make("Frame", {
    Name = name .. "Page",
    Size = UDim2.new(1, 0, 1, 0),
    BackgroundTransparency = 1,
    Visible = name == State.activeTab
  }, pageHolder)

  pages[name] = page

  button.MouseButton1Click:Connect(function()
    State.activeTab = name
    for other, frame in pairs(pages) do
      frame.Visible = other == name
    end
    push("tab", name, true)
  end)

  return page
end

local function addToggle(page, name, default, order)
  State.toggles[name] = default

  local row = make("TextButton", {
    Name = name,
    Size = UDim2.new(1, -20, 0, 28),
    Position = UDim2.new(0, 10, 0, 10 + (order - 1) * 32),
    BackgroundColor3 = Color3.fromRGB(26, 24, 28),
    Text = "",
    BorderSizePixel = 0
  }, page)

  local label = make("TextLabel", {
    Size = UDim2.new(1, -50, 1, 0),
    Position = UDim2.new(0, 10, 0, 0),
    BackgroundTransparency = 1,
    Text = name,
    TextColor3 = Color3.fromRGB(210, 210, 210),
    TextXAlignment = Enum.TextXAlignment.Left,
    TextSize = 13
  }, row)

  local pip = make("Frame", {
    Size = UDim2.new(0, 18, 0, 18),
    Position = UDim2.new(1, -28, 0.5, -9),
    BackgroundColor3 = default and Config.Accent or Color3.fromRGB(60, 56, 62),
    BorderSizePixel = 0
  }, row)

  row.MouseButton1Click:Connect(function()
    State.toggles[name] = not State.toggles[name]
    pip.BackgroundColor3 = State.toggles[name] and Config.Accent or Color3.fromRGB(60, 56, 62)
    push("toggle", name, State.toggles[name])
  end)

  return label
end

local function addSlider(page, name, min, max, default, order)
  State.sliders[name] = default

  local row = make("Frame", {
    Name = name,
    Size = UDim2.new(1, -20, 0, 34),
    Position = UDim2.new(0, 10, 0, 10 + (order - 1) * 32),
    BackgroundColor3 = Color3.fromRGB(26, 24, 28),
    BorderSizePixel = 0
  }, page)

  local fill = make("Frame", {
    Size = UDim2.new((default - min) / (max - min), 0, 1, 0),
    BackgroundColor3 = Config.Accent,
    BorderSizePixel = 0
  }, row)

  local function setValue(value)
    if value < min then value = min end
    if value > max then value = max end
    State.sliders[name] = value
    fill.Size = UDim2.new((value - min) / (max - min), 0, 1, 0)
    push("slider", name, value)
    return value
  end

  return setValue
end

local mainPage = addTab("Main", 1)
local visualsPage = addTab("Visuals", 2)
addTab("Settings", 3)

addToggle(mainPage, "Auto Farm", false, 1)
addToggle(mainPage, "Auto Collect", true, 2)
addToggle(mainPage, "Kill Aura", false, 3)
addToggle(visualsPage, "ESP", false, 1)
addToggle(visualsPage, "Tracers", false, 2)

local setSpeed = addSlider(mainPage, "WalkSpeed", 16, 200, 16, 5)
local setFov = addSlider(visualsPage, "FOV", 40, 120, 70, 4)

setSpeed(85)
setFov(110)
setSpeed(500)


UserInputService.InputBegan:Connect(function(input, processed)
  if processed then return end
  if input.KeyCode == Config.Keybind then
    State.open = not State.open
    main.Visible = State.open
    push("keybind", "toggle", State.open)
  end
end)

local ticks = 0
local connection
connection = RunService.RenderStepped:Connect(function(delta)
  ticks = ticks + 1
  if ticks > 3 then
    connection:Disconnect()
    push("loop", "stopped", ticks)
  end
end)

for name, value in pairs(State.toggles) do
  push("init", name, value)
end

table.sort(State.log)
print(Config.Name, built, #State.log)
print(table.concat(State.log, " | "))
