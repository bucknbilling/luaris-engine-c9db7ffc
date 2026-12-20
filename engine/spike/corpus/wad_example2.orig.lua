local huifunc = get_hidden_gui or gethui

local ScreenGui = Instance.new("ScreenGui", (huifunc and huifunc()) or game.CoreGui)
ScreenGui.ZIndexBehavior = Enum.ZIndexBehavior.Sibling
ScreenGui.IgnoreGuiInset = true

local MainFrame = Instance.new("Frame", ScreenGui)
MainFrame.BorderSizePixel = 0
MainFrame.BackgroundColor3 = Color3.fromRGB(0, 0, 0)
MainFrame.AnchorPoint = Vector2.new(0.5, 0.5)
MainFrame.Size = UDim2.new(0.52033, 0, 0.2963, 0)
MainFrame.Position = UDim2.new(0.5, 0, 0.5, 0)
MainFrame.BorderColor3 = Color3.fromRGB(0, 0, 0)

local LavaBucketIcon = Instance.new("ImageLabel", MainFrame)
LavaBucketIcon.BorderSizePixel = 0
LavaBucketIcon.BackgroundColor3 = Color3.fromRGB(255, 255, 255)
LavaBucketIcon.Image = "rbxassetid://139760870693773"
LavaBucketIcon.Size = UDim2.new(0.08681, 0, 0.1875, 0)
LavaBucketIcon.BackgroundTransparency = 1
LavaBucketIcon.Position = UDim2.new(0.91224, 0, 0.78522, 0)

local TopText = Instance.new("TextLabel", MainFrame)
TopText.TextWrapped = true
TopText.TextScaled = true
TopText.BackgroundColor3 = Color3.fromRGB(255, 255, 255)
TopText.FontFace = Font.new("rbxassetid://11702779409", Enum.FontWeight.Bold, Enum.FontStyle.Normal)
TopText.TextColor3 = Color3.fromRGB(255, 255, 255)
TopText.BackgroundTransparency = 1
TopText.Size = UDim2.new(0.10069, 0, 0.10547, 0)
TopText.Text = "lava"
TopText.Position = UDim2.new(0.81018, 0, 0.79646, 0)

local KeySystemText = Instance.new("TextLabel", MainFrame)
KeySystemText.TextScaled = true
KeySystemText.Text = "Key System"
KeySystemText.Position = UDim2.new(0.00196, 0, 0.05796, 0)

local MainFrameUICorner = Instance.new("UICorner", MainFrame)
MainFrameUICorner.CornerRadius = UDim.new(0, 20)

local KeySystemInput = Instance.new("TextBox", MainFrame)
KeySystemInput.PlaceholderColor3 = Color3.fromRGB(255, 255, 255)
KeySystemInput.TextScaled = true
KeySystemInput.BackgroundColor3 = Color3.fromRGB(21, 21, 21)
KeySystemInput.PlaceholderText = "Enter key here.."
KeySystemInput.Size = UDim2.new(0.45833, 0, 0.26953, 0)
KeySystemInput.Position = UDim2.new(0.03684, 0, 0.35807, 0)
KeySystemInput.Text = ""

local GetKeyButton = Instance.new("TextButton", MainFrame)
GetKeyButton.TextScaled = true
GetKeyButton.BackgroundColor3 = Color3.fromRGB(21, 21, 21)
GetKeyButton.Text = "Get Key"
GetKeyButton.Position = UDim2.new(0.03684, 0, 0.70301, 0)

local SubmitButton = Instance.new("TextButton", MainFrame)
SubmitButton.TextScaled = true
SubmitButton.BackgroundColor3 = Color3.fromRGB(255, 120, 0)
SubmitButton.Text = "Submit"
SubmitButton.Position = UDim2.new(0.26947, 0, 0.70301, 0)

local DiscordButton = Instance.new("TextButton", MainFrame)
DiscordButton.TextScaled = true
DiscordButton.BackgroundColor3 = Color3.fromRGB(21, 21, 21)
DiscordButton.Text = "Discord"
DiscordButton.Position = UDim2.new(0.61242, 0, 0.53301, 0)

local WebsiteButton = Instance.new("TextButton", MainFrame)
WebsiteButton.TextScaled = true
WebsiteButton.BackgroundColor3 = Color3.fromRGB(21, 21, 21)
WebsiteButton.Text = "Website"
WebsiteButton.Position = UDim2.new(0.61242, 0, 0.29721, 0)

local Background = Instance.new("Frame", ScreenGui)
Background.ZIndex = 0
Background.BackgroundColor3 = Color3.fromRGB(0, 0, 0)
Background.Size = UDim2.new(1, 0, 1, 0)
Background.Position = UDim2.new(0.5, 0, 0.5, 0)
Background.BackgroundTransparency = 0.3

function doCopyButton(button, text)
	local delay = 0
	local origtext = button.Text
	button.MouseButton1Click:Connect(function()
		if tick() > delay then
			delay = tick()+1
			setclipboard(text)
			button.Text = "Copied to clipboard!"
			task.wait(0.9)
			button.Text = origtext
		end
	end)
end

doCopyButton(GetKeyButton, "https://getlava.cc/free/")
doCopyButton(DiscordButton, "https://discord.gg/A5srRPBhqu")
doCopyButton(WebsiteButton, "https://getlava.cc/")
