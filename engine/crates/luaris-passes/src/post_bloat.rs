//! Size-bounded, profile-aware Roblox-looking bait emitted around the Rust
//! core. Every generated statement is held behind a seeded opaque-false gate.

use std::collections::HashSet;

use crate::shell_rng::{base36, ShellRng};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BloatDensity {
    Low,
    Balanced,
    #[default]
    High,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BloatProfile {
    #[default]
    Mixed,
    Ui,
    Runtime,
    Loader,
}

#[derive(Clone, Copy, Debug)]
pub struct PostBloatOptions {
    pub seed: u64,
    pub input_bytes: usize,
    pub density: BloatDensity,
    pub profile: BloatProfile,
}

impl PostBloatOptions {
    pub fn new(seed: u64, input_bytes: usize) -> Self {
        Self {
            seed,
            input_bytes,
            density: BloatDensity::High,
            profile: BloatProfile::Mixed,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PostBloatResult {
    pub code: String,
    pub bytes: usize,
}

pub fn build_bloat(options: PostBloatOptions) -> Result<PostBloatResult, String> {
    let mut context = Context::new(options.seed ^ 0x000B_10A7_BABE);
    let (ratio, floor, cap) = match options.density {
        BloatDensity::Low => (0.025, 520, 9_000),
        BloatDensity::Balanced => (0.06, 800, 24_000),
        BloatDensity::High => (0.1, 1_400, 42_000),
    };
    let budget = ((options.input_bytes as f64 * ratio).floor() as usize).clamp(floor, cap);
    let predicate = context.predicate();
    let emitters = emitters(options.profile);
    let mut lines = vec![predicate.0];
    let mut written = 0usize;
    let mut index = 0usize;
    while written < budget {
        let chunk = context.emit(emitters[index % emitters.len()]);
        written += chunk.len();
        lines.push(chunk);
        index += 1;
        if index > emitters.len() * 8 {
            break;
        }
    }
    lines.push(predicate.1);
    let code = format!("{}\n", lines.join("\n"));
    luaris_ast::parse(&code)
        .map_err(|errors| format!("Rust bloat generator produced invalid Luau: {errors:#?}"))?;
    Ok(PostBloatResult {
        bytes: code.len(),
        code,
    })
}

#[derive(Clone, Copy)]
enum Emitter {
    InstanceTree,
    Gui,
    Library,
    Properties,
    Handler,
    Signals,
    Data,
    Loader,
    Auth,
    Remote,
}

const UI_EMITTERS: [Emitter; 4] = [
    Emitter::InstanceTree,
    Emitter::Gui,
    Emitter::Library,
    Emitter::Properties,
];
const RUNTIME_EMITTERS: [Emitter; 4] = [
    Emitter::Handler,
    Emitter::Signals,
    Emitter::Data,
    Emitter::Remote,
];
const LOADER_EMITTERS: [Emitter; 4] = [
    Emitter::Loader,
    Emitter::Auth,
    Emitter::Remote,
    Emitter::Properties,
];
const MIXED_EMITTERS: [Emitter; 10] = [
    Emitter::InstanceTree,
    Emitter::Gui,
    Emitter::Library,
    Emitter::Properties,
    Emitter::Handler,
    Emitter::Signals,
    Emitter::Data,
    Emitter::Loader,
    Emitter::Auth,
    Emitter::Remote,
];

fn emitters(profile: BloatProfile) -> &'static [Emitter] {
    match profile {
        BloatProfile::Ui => &UI_EMITTERS,
        BloatProfile::Runtime => &RUNTIME_EMITTERS,
        BloatProfile::Loader => &LOADER_EMITTERS,
        BloatProfile::Mixed => &MIXED_EMITTERS,
    }
}

struct Context {
    rng: ShellRng,
    used: HashSet<String>,
}

impl Context {
    fn new(seed: u64) -> Self {
        Self {
            rng: ShellRng::new(seed),
            used: HashSet::new(),
        }
    }

    fn emit(&mut self, emitter: Emitter) -> String {
        match emitter {
            Emitter::InstanceTree => self.instance_tree(),
            Emitter::Gui => self.gui(),
            Emitter::Library => self.library(),
            Emitter::Properties => self.properties(),
            Emitter::Handler => self.handler(),
            Emitter::Signals => self.signals(),
            Emitter::Data => self.data(),
            Emitter::Loader => self.loader(),
            Emitter::Auth => self.auth(),
            Emitter::Remote => self.remote(),
        }
    }

    fn predicate(&mut self) -> (String, String) {
        match self.rng.pick(5) {
            0 => (
                "if _VERSION == \"Lua 5.0\" or _VERSION == \"Lua 4.9\" then".to_owned(),
                "end".to_owned(),
            ),
            1 => {
                let flag = self.ident();
                (
                    format!("local {flag}=false\nif {flag} and game and game:GetService(\"RunService\"):IsStudio() then"),
                    "end".to_owned(),
                )
            }
            2 => {
                let state = self.ident();
                let seed = 1_000 + self.rng.pick(50_000);
                let multiplier = 17 + self.rng.pick(73);
                let addend = 31 + self.rng.pick(997);
                let expected = (seed * multiplier + addend) % 65_521;
                let impossible = (expected + 1 + self.rng.pick(65_519)) % 65_521;
                (
                    format!("local {state}=({seed}*{multiplier}+{addend})%65521\nif {state}=={impossible} then"),
                    "end".to_owned(),
                )
            }
            3 => (
                format!(
                    "if game and workspace and workspace.Name == \"{}\" then",
                    self.hex(16)
                ),
                "end".to_owned(),
            ),
            _ => {
                let flags = self.ident();
                (
                    format!("local {flags}={{debug=false,telemetry=false,dev=false}}\nif {flags}.debug and {flags}.dev then"),
                    "end".to_owned(),
                )
            }
        }
    }

    fn instance_tree(&mut self) -> String {
        let class = self.choose(INSTANCE_CLASSES);
        let parent = self.ident();
        let child = self.ident();
        let grandchild = self.ident();
        let parent_name = self.choose(OBJECT_NAMES);
        let service = self.choose(SERVICES);
        let child_class = self.choose(INSTANCE_CLASSES);
        let child_name = self.choose(OBJECT_NAMES);
        let grandchild_name = self.choose(OBJECT_NAMES);
        let mut lines = vec![
            format!("  local {parent}=Instance.new(\"{class}\")"),
            format!("  {parent}.Name=\"{parent_name}\""),
            format!("  {parent}.Parent=game:GetService(\"{service}\")"),
            format!("  local {child}=Instance.new(\"{child_class}\",{parent})"),
            format!("  {child}.Name=\"{child_name}\""),
        ];
        let mut properties = (0..INSTANCE_PROPERTY_COUNT).collect::<Vec<_>>();
        self.rng.shuffle(&mut properties);
        for property in properties.into_iter().take(3) {
            let (name, value) = self.instance_property(property);
            lines.push(format!("  {child}.{name}={value}"));
        }
        lines.push(format!(
            "  local {grandchild}=Instance.new(\"Folder\",{child})"
        ));
        lines.push(format!("  {grandchild}.Name=\"{grandchild_name}\""));
        lines.join("\n")
    }

    fn gui(&mut self) -> String {
        let screen = self.ident();
        let frame = self.ident();
        let label = self.ident();
        let button = self.ident();
        let screen_name = self.choose(GUI_NAMES);
        let label_text = self.choose(LABELS);
        let button_text = self.choose(LABELS);
        let font = self.choose(FONTS);
        let (fw, fh) = (self.rng.pick(800) + 200, self.rng.pick(600) + 100);
        let (fx, fy) = (
            self.rng.pick(200) as isize - 100,
            self.rng.pick(200) as isize - 100,
        );
        let color = self.rgb();
        let text_color = self.rgb();
        [
            format!("  local {screen}=Instance.new(\"ScreenGui\")"),
            format!("  {screen}.Name=\"{screen_name}\""),
            format!("  {screen}.IgnoreGuiInset=true"),
            format!("  {screen}.ResetOnSpawn=false"),
            format!("  {screen}.ZIndexBehavior=Enum.ZIndexBehavior.Sibling"),
            format!("  {screen}.Parent=game:GetService(\"Players\").LocalPlayer:WaitForChild(\"PlayerGui\")"),
            format!("  local {frame}=Instance.new(\"Frame\",{screen})"),
            format!("  {frame}.Size=UDim2.new(0,{fw},0,{fh})"),
            format!("  {frame}.Position=UDim2.new(0.5,{fx},0.5,{fy})"),
            format!("  {frame}.AnchorPoint=Vector2.new(0.5,0.5)"),
            format!("  {frame}.BackgroundColor3={color}"),
            format!("  {frame}.BorderSizePixel=0"),
            format!("  local {label}=Instance.new(\"TextLabel\",{frame})"),
            format!("  {label}.Text=\"{label_text}\""),
            format!("  {label}.Font=Enum.Font.{font}"),
            format!("  {label}.TextSize={}", 14 + self.rng.pick(20)),
            format!("  {label}.Size=UDim2.new(1,0,0,{})", self.rng.pick(40) + 20),
            format!("  {label}.BackgroundTransparency=1"),
            format!("  {label}.TextColor3={text_color}"),
            format!("  local {button}=Instance.new(\"TextButton\",{frame})"),
            format!("  {button}.Text=\"{button_text}\""),
            format!("  {button}.AutoButtonColor=true"),
            format!("  {button}.Size=UDim2.new(0,{},0,{})", self.rng.pick(120) + 80, self.rng.pick(30) + 20),
            format!("  {button}.Position=UDim2.new(0,{},1,-{})", self.rng.pick(50), self.rng.pick(50) + 30),
        ]
        .join("\n")
    }

    fn library(&mut self) -> String {
        let library = self.ident();
        let constructor = self.ident();
        let window = self.ident();
        let tab = self.ident();
        let object_name = self.choose(OBJECT_NAMES);
        let gui_name = self.choose(GUI_NAMES);
        let version = format!(
            "{}.{}.{}",
            self.rng.pick(9) + 1,
            self.rng.pick(20),
            self.rng.pick(50)
        );
        let asset = self.rng.pick(9_999_999) + 1_000_000;
        [
            format!("  local {library}={{}}"),
            format!("  {library}.__index={library}"),
            format!("  {library}.Version=\"{version}\""),
            format!("  {library}.Theme={{Background=Color3.fromRGB({},{},{}),Accent=Color3.fromRGB({},{},{}),Text=Color3.fromRGB(255,255,255)}}", self.rng.pick(40), self.rng.pick(40), self.rng.pick(40), self.rng.pick(120)+100, self.rng.pick(120), self.rng.pick(120)+50),
            format!("  {library}.Flags={{}}"),
            format!("  {library}.Windows={{}}"),
            format!("  function {library}.{constructor}(_,cfg)"),
            format!("    local self=setmetatable({{}},{library})"),
            format!("    self.Name=cfg and cfg.Name or \"{object_name}\""),
            format!("    self.Size=cfg and cfg.Size or UDim2.new(0,{},0,{})", self.rng.pick(400)+400, self.rng.pick(300)+300),
            "    self.Tabs={}".to_owned(),
            format!("    table.insert({library}.Windows,self)"),
            "    return self".to_owned(),
            "  end".to_owned(),
            format!("  function {library}:AddTab(name,icon)"),
            format!("    local {tab}={{Name=name,Icon=icon,Sections={{}}}}"),
            format!("    table.insert(self.Tabs,{tab})"),
            format!("    return {tab}"),
            "  end".to_owned(),
            format!("  function {library}:Toggle(flag,default)"),
            format!("    {library}.Flags[flag]=default and true or false"),
            format!("    return {library}.Flags[flag]"),
            "  end".to_owned(),
            format!("  function {library}:Notify(text,duration) duration=duration or 3 end"),
            format!("  local {window}={library}.{constructor}({library},{{Name=\"{gui_name}\"}})"),
            format!("  {window}:AddTab(\"Main\",\"rbxassetid://{asset}\")"),
        ]
        .join("\n")
    }

    fn properties(&mut self) -> String {
        let table = self.ident();
        let count = 6 + self.rng.pick(6);
        let mut lines = vec![format!("  local {table}={{")];
        for _ in 0..count {
            let key = self.choose(PROPERTY_KEYS);
            let value = self.property_value();
            lines.push(format!("    {key}={value},"));
        }
        let object_name = self.choose(OBJECT_NAMES);
        lines.push(format!(
            "    [{}]=\"{object_name}\",",
            self.rng.pick(1000) + 1
        ));
        lines.push(format!(
            "    [{}]={},",
            self.rng.pick(1000) + 1,
            self.boolean()
        ));
        lines.push("  }".to_owned());
        lines.join("\n")
    }

    fn handler(&mut self) -> String {
        let function = self.ident();
        let first = self.ident();
        let second = self.ident();
        let values = self.ident();
        let suffix = base36(self.rng.next_u32())
            .chars()
            .take(4)
            .collect::<String>();
        vec![
            format!("  local function {function}({first},{second})"),
            format!("    if not {first} then return end"),
            format!("    local {values}=type({first})==\"table\" and {first} or {{{first}}}"),
            format!("    for i=1,#{values} do"),
            format!("      local v={values}[i]"),
            "      if typeof and typeof(v)==\"Instance\" then".to_owned(),
            format!("        v.Name=tostring({second} or v.Name)..\"_{suffix}\""),
            "      elseif type(v)==\"string\" then".to_owned(),
            format!("        {values}[i]=string.upper(v)"),
            "      end".to_owned(),
            "    end".to_owned(),
            format!("    return {values},#{values},{}", self.rng.pick(1000)),
            "  end".to_owned(),
        ]
        .join("\n")
    }

    fn signals(&mut self) -> String {
        let player = self.ident();
        let first_connection = self.ident();
        let second_connection = self.ident();
        vec![
            format!("  local {player}=game:GetService(\"Players\").LocalPlayer"),
            format!("  local {first_connection}={player}.CharacterAdded:Connect(function(char)"),
            "    local hum=char:WaitForChild(\"Humanoid\")".to_owned(),
            format!("    hum.WalkSpeed={}", self.rng.pick(50) + 16),
            format!("    hum.JumpPower={}", self.rng.pick(60) + 30),
            format!("    hum.MaxHealth={}", self.rng.pick(900) + 100),
            "    hum.Health=hum.MaxHealth".to_owned(),
            "  end)".to_owned(),
            format!("  local {second_connection}=game:GetService(\"RunService\").Heartbeat:Connect(function(dt)"),
            "    local t=tick()".to_owned(),
            format!("    if t%{}<dt then", self.rng.pick(20) + 5),
            format!("      {player}:Move(Vector3.new({},0,{}))", self.rng.pick(10) as isize - 5, self.rng.pick(10) as isize - 5),
            "    end".to_owned(),
            "  end)".to_owned(),
        ]
        .join("\n")
    }

    fn data(&mut self) -> String {
        let module = self.ident();
        let author = self.choose(AUTHORS);
        let version = format!(
            "{}.{}.{}",
            self.rng.pick(9) + 1,
            self.rng.pick(20),
            self.rng.pick(50)
        );
        let build = self.rng.next_u32();
        let count = 4 + self.rng.pick(6);
        let mut lines = vec![
            format!("  local {module}={{}}"),
            format!("  {module}.Version=\"{version}\""),
            format!("  {module}.Author=\"{author}\""),
            format!("  {module}.Build={build}"),
            format!("  {module}.Items={{}}"),
        ];
        for _ in 0..count {
            let name = self.choose(OBJECT_NAMES);
            let rarity = self.choose(RARITIES);
            lines.push(format!("  {module}.Items[#{module}.Items+1]={{id={},name=\"{name}\",rarity=\"{rarity}\",price={}}}", self.rng.pick(10_000), self.rng.pick(100_000)));
        }
        lines.extend([
            format!("  function {module}:Get(id)"),
            "    for _,it in ipairs(self.Items) do if it.id==id then return it end end".to_owned(),
            "    return nil".to_owned(),
            "  end".to_owned(),
            format!("  function {module}:Count() return #self.Items end"),
        ]);
        lines.join("\n")
    }

    fn loader(&mut self) -> String {
        let url = self.ident();
        let source = self.ident();
        let function = self.ident();
        let key = self.ident();
        let path_a = base36(self.rng.next_u32());
        let path_b = base36(self.rng.next_u32())
            .chars()
            .take(6)
            .collect::<String>();
        let host = self.choose(HOSTS);
        let key_value = self.hex(24);
        [
            format!("  local {url}=\"https://{host}/raw/{path_a}/{path_b}\""),
            format!("  local {key}=\"{key_value}\""),
            format!("  local _ok,{source}=pcall(function()"),
            format!("    if game and game.HttpGet then return game:HttpGet({url},true)"),
            format!("    elseif syn and syn.request then local r=syn.request({{Url={url},Method=\"GET\",Headers={{[\"X-Auth\"]={key}}}}}) return r and r.Body or \"\""),
            format!("    elseif request then local r=request({{Url={url},Method=\"GET\"}}) return r and r.Body or \"\" end"),
            "    return \"\"".to_owned(),
            "  end)".to_owned(),
            format!("  if _ok and {source} and #{source}>0 then"),
            format!("    local {function}=(loadstring or load)({source})"),
            format!("    if {function} then local _runOk,_runErr=pcall({function}) if not _runOk then warn(\"loader failed: \"..tostring(_runErr)) end end"),
            "  end".to_owned(),
        ]
        .join("\n")
    }

    fn auth(&mut self) -> String {
        let session = self.ident();
        let hardware = self.ident();
        let authenticate = self.ident();
        let token = self.ident();
        let fallback_hardware = self.hex(32);
        let session_id = self.hex(16);
        let expiry = self.rng.pick(86_400) + 3_600;
        let multiplier = self.rng.pick(63) + 1;
        [
            format!("  local {hardware}=(game and game.GetService and game:GetService(\"RbxAnalyticsService\") and game:GetService(\"RbxAnalyticsService\"):GetClientId())or\"{fallback_hardware}\""),
            format!("  local {session}={{id=\"{session_id}\",hwid={hardware},ts=tick and tick()or os.time(),expires=(os.time and os.time()or 0)+{expiry}}}"),
            format!("  local function {authenticate}({token})"),
            format!("    if type({token})~=\"string\" or #{token}<16 then return false,\"invalid token\" end"),
            format!("    if {session}.expires<(os.time and os.time()or 0) then return false,\"expired\" end"),
            "    local sum=0".to_owned(),
            format!("    for i=1,#{token} do sum=(sum+string.byte({token},i)*{multiplier})%4294967296 end"),
            "    return sum%2==0,sum".to_owned(),
            "  end".to_owned(),
            format!("  local _ok,_why={authenticate}({session}.id..{session}.hwid)"),
            "  if not _ok then warn(\"auth check failed: \"..tostring(_why)) end".to_owned(),
        ]
        .join("\n")
    }

    fn remote(&mut self) -> String {
        let remotes = self.ident();
        let network = self.ident();
        let handler = self.ident();
        let count = 4 + self.rng.pick(4);
        let mut names = REMOTE_NAMES.to_vec();
        self.rng.shuffle(&mut names);
        let mut lines = vec![
            format!("  local {remotes}={{}}"),
            format!("  local {network}={{}}"),
            format!("  {network}.__index={network}"),
            format!("  function {network}:Register(name,kind)"),
            "    local r=Instance.new(kind or \"RemoteEvent\")".to_owned(),
            "    r.Name=name".to_owned(),
            "    r.Parent=game:GetService(\"ReplicatedStorage\"):FindFirstChild(\"Remotes\")or game:GetService(\"ReplicatedStorage\")".to_owned(),
            format!("    {remotes}[name]=r"),
            "    return r".to_owned(),
            "  end".to_owned(),
            format!("  function {network}:Fire(name,... ) local r={remotes}[name] if r and r.FireServer then r:FireServer(...)end end"),
            format!("  function {network}:On(name,{handler}) local r={remotes}[name] if r and r.OnClientEvent then return r.OnClientEvent:Connect({handler})end end"),
        ];
        for name in names.into_iter().take(count) {
            let kind = if self.rng.pick(2) == 0 {
                "RemoteEvent"
            } else {
                "RemoteFunction"
            };
            lines.push(format!("  {network}:Register(\"{name}\",\"{kind}\")"));
        }
        lines.join("\n")
    }

    fn ident(&mut self) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        loop {
            let length = 6 + self.rng.pick(5);
            let mut identifier = String::with_capacity(length + 7);
            for _ in 0..length {
                identifier.push(ALPHABET[self.rng.pick(ALPHABET.len())] as char);
            }
            identifier.extend(base36(self.rng.next_u32()).chars().take(3));
            if !is_keyword(&identifier) && self.used.insert(identifier.clone()) {
                return identifier;
            }
        }
    }

    fn choose(&mut self, values: &'static [&'static str]) -> &'static str {
        values[self.rng.pick(values.len())]
    }

    fn boolean(&mut self) -> &'static str {
        if self.rng.pick(2) == 0 {
            "true"
        } else {
            "false"
        }
    }

    fn hex(&mut self, length: usize) -> String {
        const HEX: &[u8] = b"0123456789abcdef";
        (0..length)
            .map(|_| HEX[self.rng.pick(HEX.len())] as char)
            .collect()
    }

    fn rgb(&mut self) -> String {
        format!(
            "Color3.fromRGB({},{},{})",
            self.rng.pick(256),
            self.rng.pick(256),
            self.rng.pick(256)
        )
    }

    fn property_value(&mut self) -> String {
        match self.rng.pick(6) {
            0 => self.rng.pick(10_000).to_string(),
            1 => self.boolean().to_owned(),
            2 => format!("\"{}\"", self.choose(OBJECT_NAMES)),
            3 => format!("{:.2}", self.rng.pick(1000) as f64 / 100.0),
            4 => format!(
                "Vector3.new({},{},{})",
                self.rng.pick(100),
                self.rng.pick(100),
                self.rng.pick(100)
            ),
            _ => self.rgb(),
        }
    }

    fn instance_property(&mut self, index: usize) -> (&'static str, String) {
        match index {
            0 => (
                "Transparency",
                format!("{:.2}", self.rng.pick(100) as f64 / 100.0),
            ),
            1 => ("CanCollide", self.boolean().to_owned()),
            2 => ("Anchored", self.boolean().to_owned()),
            3 => (
                "Material",
                format!("Enum.Material.{}", self.choose(MATERIALS)),
            ),
            4 => (
                "BrickColor",
                format!("BrickColor.new(\"{}\")", self.choose(BRICK_COLORS)),
            ),
            5 => (
                "Size",
                format!(
                    "Vector3.new({},{},{})",
                    self.rng.pick(20) + 1,
                    self.rng.pick(20) + 1,
                    self.rng.pick(20) + 1
                ),
            ),
            _ => (
                "Position",
                format!(
                    "Vector3.new({},{},{})",
                    self.rng.pick(200) as isize - 100,
                    self.rng.pick(200),
                    self.rng.pick(200) as isize - 100
                ),
            ),
        }
    }
}

fn is_keyword(value: &str) -> bool {
    matches!(
        value,
        "and"
            | "break"
            | "continue"
            | "do"
            | "else"
            | "elseif"
            | "end"
            | "false"
            | "for"
            | "function"
            | "goto"
            | "if"
            | "in"
            | "local"
            | "nil"
            | "not"
            | "or"
            | "repeat"
            | "return"
            | "then"
            | "true"
            | "until"
            | "while"
    )
}

const INSTANCE_PROPERTY_COUNT: usize = 7;
const INSTANCE_CLASSES: &[&str] = &[
    "Folder",
    "Part",
    "MeshPart",
    "Model",
    "Sound",
    "ParticleEmitter",
    "BillboardGui",
    "Attachment",
    "Configuration",
    "StringValue",
    "IntValue",
    "BoolValue",
    "NumberValue",
    "ObjectValue",
    "BindableEvent",
    "RemoteEvent",
    "RemoteFunction",
    "Animation",
    "Decal",
    "Beam",
];
const SERVICES: &[&str] = &[
    "Workspace",
    "ReplicatedStorage",
    "StarterGui",
    "StarterPack",
    "ServerStorage",
    "Lighting",
    "SoundService",
    "TweenService",
    "RunService",
    "Players",
    "UserInputService",
];
const OBJECT_NAMES: &[&str] = &[
    "MainFrame",
    "PlayerData",
    "GameConfig",
    "WeaponHolder",
    "EnemySpawn",
    "CombatHandler",
    "StatsPanel",
    "InventoryRoot",
    "AudioController",
    "CameraRig",
    "EffectsBin",
    "NetworkClient",
    "SaveSlot",
    "QuestBoard",
    "ShopWindow",
    "ChatHUD",
    "NotifyQueue",
    "BadgeTracker",
    "TutorialStep",
];
const GUI_NAMES: &[&str] = &[
    "MainHUD",
    "CombatOverlay",
    "InventoryUI",
    "ShopMenu",
    "SettingsPanel",
    "PauseMenu",
    "LoadingScreen",
    "ChatBubbles",
    "KillFeed",
    "Minimap",
    "RomazHub",
    "NovaUI",
    "LuarisPanel",
    "EtherealHub",
    "PhantomLib",
];
const LABELS: &[&str] = &[
    "Loading...",
    "Welcome",
    "Click to Play",
    "Confirm",
    "Cancel",
    "Settings",
    "Inventory",
    "Equip",
    "Buy",
    "Sell",
    "OK",
    "Continue",
    "Back",
    "Next",
    "Resume",
    "Quit",
    "Score: 0",
    "Health: 100",
    "Mana: 50",
    "Level 1",
];
const FONTS: &[&str] = &[
    "Gotham",
    "GothamBold",
    "GothamMedium",
    "SourceSans",
    "SourceSansBold",
    "Roboto",
    "RobotoMono",
    "Code",
    "Arcade",
    "Antique",
];
const PROPERTY_KEYS: &[&str] = &[
    "health",
    "maxHealth",
    "speed",
    "damage",
    "cooldown",
    "duration",
    "range",
    "accuracy",
    "critChance",
    "critMultiplier",
    "reloadTime",
    "magazineSize",
    "recoil",
    "spread",
    "price",
    "rarity",
    "level",
    "experience",
    "requiredLevel",
    "unlocked",
    "equipped",
    "icon",
    "description",
    "category",
    "tags",
];
const AUTHORS: &[&str] = &[
    "studio",
    "team_alpha",
    "core_dev",
    "lead_eng",
    "gameplay",
    "platform",
];
const RARITIES: &[&str] = &["Common", "Uncommon", "Rare", "Epic", "Legendary", "Mythic"];
const HOSTS: &[&str] = &[
    "raw.githubusercontent.com",
    "pastebin.com",
    "paste.fo",
    "gist.githubusercontent.com",
    "cdn.jsdelivr.net",
    "rscripts.net",
    "scriptblox.com",
];
const REMOTE_NAMES: &[&str] = &[
    "CombatHit",
    "InventoryUpdate",
    "TradeRequest",
    "ShopPurchase",
    "DamageEvent",
    "StateSync",
    "PlayerJoin",
    "PlayerLeave",
    "QuestComplete",
    "BadgeAward",
    "ChatMessage",
    "PartyInvite",
    "TeleportRequest",
    "KillFeed",
    "NotifyClient",
    "ServerHeartbeat",
];
const MATERIALS: &[&str] = &["Plastic", "Wood", "Metal", "Neon", "SmoothPlastic", "Glass"];
const BRICK_COLORS: &[&str] = &[
    "Bright red",
    "Bright blue",
    "Bright green",
    "Really black",
    "Institutional white",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_output_is_valid_deterministic_and_inert_by_construction() {
        for seed in 1..=32 {
            let options = PostBloatOptions::new(seed, 4_096);
            let first = build_bloat(options).unwrap();
            let second = build_bloat(options).unwrap();
            assert_eq!(first, second);
            assert_eq!(first.bytes, first.code.len());
            assert!(luaris_ast::parse(&first.code).is_ok());
            assert!(!first.code.contains("if false then"));
            assert!(!first.code.contains("type(0) == \"string\""));
        }
    }

    #[test]
    fn density_is_floored_capped_and_monotonic() {
        let low = build_bloat(PostBloatOptions {
            density: BloatDensity::Low,
            ..PostBloatOptions::new(1, 80 * 1_024)
        })
        .unwrap();
        let high = build_bloat(PostBloatOptions::new(1, 80 * 1_024)).unwrap();
        let huge = build_bloat(PostBloatOptions::new(1, 600 * 1_024)).unwrap();
        let tiny = build_bloat(PostBloatOptions::new(1, 200)).unwrap();
        assert!(high.bytes > low.bytes);
        assert!(huge.bytes < 50_000);
        assert!(tiny.bytes > 800);
    }

    #[test]
    fn profiles_emit_the_expected_high_credibility_markers() {
        let loader = build_bloat(PostBloatOptions {
            profile: BloatProfile::Loader,
            ..PostBloatOptions::new(4, 32 * 1_024)
        })
        .unwrap();
        assert!(loader.code.contains("HttpGet") || loader.code.contains("X-Auth"));

        let mixed = build_bloat(PostBloatOptions::new(1, 8_192)).unwrap();
        assert!(mixed.code.contains("Instance.new"));
        assert!(mixed.code.contains("game:GetService"));
        assert!(mixed.code.contains("UDim2.new") || mixed.code.contains("Vector3.new"));
    }

    #[test]
    fn generated_syntax_stays_lua_51_compatible() {
        let output = build_bloat(PostBloatOptions::new(19, 8_192)).unwrap();
        assert!(!output.code.contains(" // "));
        assert!(!output.code.contains(" goto "));
        assert!(!output.code.contains(" continue "));
    }
}
