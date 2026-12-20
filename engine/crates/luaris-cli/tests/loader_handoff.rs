//! A `max` loader must hand its payload the same world the plain loader does.
//!
//! Regression for a customer loader (`loadstring(game:HttpGet(url))()`) whose
//! payload runs strict startup probes. The harness stubs a Roblox-like `game`
//! whose unknown members error, gives `getgenv()` a real (empty) table and a
//! cooperative `task` scheduler, then runs the plain and the protected loader.
//! The payload checks that `game["HttpGet\0"]` still errors, that globals,
//! `getgenv()` and the `game` metatable are untouched, that no build thread is
//! alive, and that its stack depth equals the plain loader's.

use std::process::Command;

const LOADER: &str = r#"local SCRIPTS = { [1359573625] = "2e931257a724643da802adc779b921d6", [3935399597] = "2e931257a724643da802adc779b921d6" }
local id = SCRIPTS[game.GameId]
if not id then pcall(function() game:GetService("StarterGui"):SetCore("SendNotification", { Title = "Katalyst", Text = "This game isn't supported yet. See discord.gg/katalyst", Duration = 10 }) end) return end
loadstring(game:HttpGet("https://api.luarmor.net/files/v3/loaders/" .. id .. ".lua"))()
"#;

const HARNESS: &str = r#"
local PAYLOAD = [[
local leaked = pcall(function() local _ = game["HttpGet\0"] end)
local depth = 0
while debug.info(depth + 1, "f") do depth = depth + 1 end
__harness_report(leaked, depth)
]]
local game_id = 1359573625
local index_log = {}
local game = newproxy(true)
local game_mt = getmetatable(game)
local members = {
  HttpGet = function(self, url) assert(self == game) return PAYLOAD end,
  GetService = function(self, name) error("GetService unavailable: " .. name) end,
}
game_mt.__index = function(self, key)
  index_log[#index_log + 1] = key
  if key == "GameId" then return game_id end
  local value = members[key]
  if value == nil then error(tostring(key) .. " is not a valid member of DataModel \"Game\"", 2) end
  return value
end
game_mt.__newindex = function(self, key) error("cannot assign " .. tostring(key), 2) end
game_mt.__tostring = function() return "Game" end
game_mt.__metatable = "The metatable is locked"

local threads = {}
local G = getfenv(0)
local genv = {}
G.game = game
G.getgenv = function() return genv end
G.task = {
  spawn = function(fn, ...)
    local thread = coroutine.create(fn)
    threads[#threads + 1] = thread
    coroutine.resume(thread, ...)
    return thread
  end,
  defer = function(fn, ...) return G.task.spawn(fn, ...) end,
  wait = function() return coroutine.yield() end,
  cancel = function(thread) coroutine.close(thread) end,
}
local result = nil
local before = nil
local function snapshot(t) local s = {} for k, v in pairs(t) do s[k] = v end return s end
local function changes()
  local out = {}
  local now = {G = snapshot(G), genv = snapshot(genv), mt = snapshot(game_mt)}
  for name, old in pairs(before) do
    for k, v in pairs(now[name]) do if old[k] ~= v then out[#out + 1] = name .. "." .. tostring(k) end end
    for k in pairs(old) do if now[name][k] == nil then out[#out + 1] = name .. "-" .. tostring(k) end end
  end
  return table.concat(out, ",")
end
local function live_threads()
  local count = 0
  for _, thread in ipairs(threads) do
    if coroutine.status(thread) ~= "dead" then count = count + 1 end
  end
  return count
end
G.__harness_report = function(leaked, depth)
  result = {leaked = leaked, depth = depth, changes = changes(), live = live_threads(), spawned = #threads, indexes = #index_log}
end
before = {G = snapshot(G), genv = snapshot(genv), mt = snapshot(game_mt)}

local function run(label, source)
  result, index_log, threads = nil, {}, {}
  local fn = assert(loadstring(source, "=" .. label))
  local ok, err = pcall(fn)
  assert(ok, label .. " failed: " .. tostring(err))
  -- Give any surviving build thread a few scheduler ticks: none may touch game.
  for _ = 1, 3 do
    for _, thread in ipairs(threads) do
      if coroutine.status(thread) == "suspended" then coroutine.resume(thread) end
    end
  end
  assert(changes() == "", label .. " changed the environment: " .. changes())
  return result
end

local plain = run("plain", [==========[@PLAIN@]==========])
assert(plain and not plain.leaked and plain.changes == "" and plain.live == 0, "plain baseline")
local protected = run("protected", [==========[@PROTECTED@]==========])
assert(protected, "protected loader never reached the payload")
assert(not protected.leaked, "game[\"HttpGet\\0\"] resolved inside the payload")
assert(protected.changes == "", "environment changed before payload: " .. protected.changes)
assert(protected.spawned > 0, "AntiExecutor monitor never started; harness is not exercising it")
assert(protected.live == 0, protected.live .. " build thread(s) alive under the payload")
assert(protected.depth == plain.depth,
  "payload depth " .. protected.depth .. " differs from plain " .. plain.depth)
assert(#index_log == protected.indexes, "game indexed after handoff")

game_id = 1
assert(run("plain-unsupported", [==========[@PLAIN@]==========]) == nil)
assert(run("protected-unsupported", [==========[@PROTECTED@]==========]) == nil)
print("HANDOFF_OK depth=" .. plain.depth)
"#;

fn protect(seed: u64) -> String {
    protect_source(LOADER, seed)
}

fn protect_source(source: &str, seed: u64) -> String {
    let path = std::env::temp_dir().join(format!(
        "luaris-handoff-source-{}-{seed}-{}.lua",
        std::process::id(),
        source.len()
    ));
    std::fs::write(&path, source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_luaris"))
        .args(["--seed", &seed.to_string()])
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(path);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn max_loader_hands_payload_a_plain_environment_and_stack() {
    for seed in [1u64, 7, 42, 0xC0FFEE] {
        let protected = protect(seed);
        assert!(!protected.contains("]==========]"));
        let script = HARNESS
            .replace("@PLAIN@", LOADER)
            .replace("@PROTECTED@", &protected);
        let path = std::env::temp_dir().join(format!(
            "luaris-handoff-harness-{}-{seed}.luau",
            std::process::id()
        ));
        std::fs::write(&path, script).unwrap();
        let output = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".into()))
            .arg(&path)
            .output()
            .expect("the loader handoff regression requires luau or LUARIS_LUAU_BIN");
        let _ = std::fs::remove_file(&path);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("HANDOFF_OK"),
            "seed {seed}:\n{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn run_luau(script: &str, name: &str) -> String {
    let path = std::env::temp_dir().join(format!("luaris-handoff-{name}-{}.luau", std::process::id()));
    std::fs::write(&path, script).unwrap();
    let output = Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".into()))
        .arg(&path)
        .output()
        .expect("the loader handoff regression requires luau or LUARIS_LUAU_BIN");
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n")
}

#[test]
fn shell_keeps_plain_tuples_and_return_mode_handoff_results() {
    let cases = [
        ("return 1, nil, 3\n", "3\t1\tnil\t3\n"),
        ("return loadstring(\"return ...\")(7, nil)\n", "2\t7\tnil\n"),
    ];
    for (source, expected) in cases {
        let protected = protect_source(source, 11);
        let script = format!(
            "getgenv = function() return {{}} end\n\
             local f = assert(loadstring([==========[{protected}]==========]))\n\
             local function show(...) print(select(\"#\", ...), ...) end\n\
             show(f())\n"
        );
        assert_eq!(run_luau(&script, "tuple"), expected, "{source}");
    }
}
