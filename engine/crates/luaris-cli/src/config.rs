use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use luaris_ast::Transform;
use luaris_passes::{
    addvararg::AddVararg,
    anti_executor::{AntiExecutor, AntiExecutorConfig, AntiExecutorStrength},
    anti_tamper::{AntiTamper, AntiTamperConfig},
    bloat::Bloat,
    bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation},
    constant_array::{ConstantArray, ConstantArrayConfig, ConstantArrayEncoding},
    control_flow::{ControlFlowConfig, ControlFlowFlatten},
    global_proxy::GlobalProxy,
    mba::{MbaConfig, MbaConfigured},
    method_proxy::MethodProxyConfigured,
    namegen::NameGenerator,
    numbers::{NumbersToExpressionsConfig, NumbersToExpressionsConfigured},
    omit_regions::{OmitRegions, RestoreOmitRegions},
    peephole_optimize::PeepholeOptimize,
    proxify_locals::{ProxifyLiteralType, ProxifyLocals, ProxifyLocalsConfig},
    rename::RenameConfigured,
    split_strings::{
        SplitConcatenationType, SplitCustomFunctionType, SplitStrings, SplitStringsConfig,
    },
    string_encrypt::{SharedStringPool, SharedStringPoolConfig},
    vmify::Vmify,
    wrap::{Lua51Wrapper, WrapInFunction},
};
use serde::de::{value::MapDeserializer, DeserializeOwned};
use serde::Deserialize;
use serde_json::Value;

pub const PROTOCOL_VERSION: u32 = 2;
pub const MAX_SOURCE_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_STEPS: usize = 64;
const MAX_STEP_SETTINGS: usize = 32;
pub const MAX_ID_BYTES: usize = 512;
pub const MAX_CLEANUP_KEY_BYTES: usize = 256;
pub const MAX_KICK_REASON_BYTES: usize = 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct JsonRequest {
    pub protocol_version: u32,
    pub source: String,
    pub config: PipelineConfig,
    pub build: BuildConfig,
}

/// Configuration for the native pre-processing and protected outer shell.
///
/// Every field is required at the JSON boundary. This intentionally makes a
/// stale TypeScript mapper fail closed instead of silently disabling a new
/// protection when the protocol evolves.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BuildConfig {
    pub output_mode: OutputMode,
    pub source_optimization: SourceOptimizationMode,
    pub auto_jit_macros: bool,
    pub auto_inline_small_helpers: bool,
    pub key_id: String,
    pub build_id: String,
    pub enable_checksum: bool,
    pub hardcode_globals: bool,
    #[serde(default)]
    pub static_environment: bool,
    #[serde(default = "default_optimization_level")]
    pub optimization_level: u8,
    #[serde(default)]
    pub gc_fixes: bool,
    #[serde(default)]
    pub vm_compression: bool,
    #[serde(default)]
    pub disable_line_information: bool,
    #[serde(default)]
    pub use_debug_library: bool,
    pub fragment_long_strings: bool,
    pub swizzle_lookups: bool,
    pub silent_launch: bool,
    pub branding: bool,
    pub external_compatibility: bool,
    pub guard_environment: bool,
    pub anti_executor_strength: BuildStrength,
    pub cleanup_key: Option<String>,
    pub needs_bit32: bool,
    pub bloat: bool,
    pub bloat_density: BuildBloatDensity,
    pub bloat_profile: BuildBloatProfile,
    pub decoy_facade: bool,
    #[serde(default)]
    pub counter_analysis: bool,
    pub loader_layers: u8,
    pub allow_luau_underscores: bool,
    /// Anti-format: emit lexer-desync traps on the shipped surface to break
    /// beautifiers and lexer-based dumpers. Optional so existing requests
    /// (which omit it) keep building unchanged.
    #[serde(default)]
    pub anti_format: bool,
    /// Full builds default to locked callable entry; diagnostic modes have no shell.
    #[serde(default)]
    pub entry_wrapper: Option<EntryWrapper>,
    /// Source dialect to normalize before parsing. Optional so existing requests
    /// (which omit it) keep building as standard Lua.
    #[serde(default)]
    pub dialect: Dialect,
    #[serde(default)]
    pub lua51_source: bool,
    /// Roblox clients can require an ordinary module but cannot compile source strings.
    #[serde(default)]
    pub static_module: bool,
    #[serde(default)]
    pub lua_lexical_env: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EntryWrapper {
    Method,
    Callable,
    CallableLocked,
}

fn default_optimization_level() -> u8 { 2 }
fn default_true() -> bool { true }

/// Non-standard Lua dialect of the submitted source. `glua` (GMod) and `cfx`
/// (FiveM) are normalized to standard Lua before the pipeline runs.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    #[default]
    Standard,
    Glua,
    Cfx,
}

impl Dialect {
    pub fn to_pass(self) -> luaris_passes::dialect::Dialect {
        match self {
            Self::Standard => luaris_passes::dialect::Dialect::Standard,
            Self::Glua => luaris_passes::dialect::Dialect::Glua,
            Self::Cfx => luaris_passes::dialect::Dialect::Cfx,
        }
    }
}

/// Selects how much of the native pipeline is emitted.
///
/// `core` is intentionally diagnostic-only: it still runs native preprocessing
/// and every configured AST pass, then validates and bounds that output. `full`
/// additionally applies the complete protected outer shell used in production.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OutputMode {
    Full,
    Core,
    Optimize,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SourceOptimizationMode {
    Off,
    Standard,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BuildStrength {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BuildBloatDensity {
    Low,
    Balanced,
    High,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BuildBloatProfile {
    Mixed,
    Ui,
    Runtime,
    Loader,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PipelineConfig {
    pub target: Target,
    #[serde(deserialize_with = "deserialize_seed")]
    pub seed: u64,
    #[serde(deserialize_with = "deserialize_steps")]
    pub steps: Vec<StepConfig>,
    #[serde(default)]
    pub step_seed_indices: Option<Vec<usize>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Target {
    #[serde(rename = "LuaU")]
    Luau,
    #[serde(rename = "Lua51")]
    Lua51,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StepConfig {
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_settings")]
    pub settings: BTreeMap<String, Value>,
}

fn deserialize_steps<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<StepConfig>, D::Error> {
    struct Steps;
    impl<'de> serde::de::Visitor<'de> for Steps {
        type Value = Vec<StepConfig>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a bounded pipeline step list")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut sequence: A) -> Result<Self::Value, A::Error> {
            let mut steps = Vec::new();
            while let Some(step) = sequence.next_element()? {
                if steps.len() == MAX_STEPS {
                    return Err(serde::de::Error::custom("too many pipeline steps"));
                }
                steps.push(step);
            }
            Ok(steps)
        }
    }
    deserializer.deserialize_seq(Steps)
}

fn deserialize_settings<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<BTreeMap<String, Value>, D::Error> {
    struct Settings;
    impl<'de> serde::de::Visitor<'de> for Settings {
        type Value = BTreeMap<String, Value>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a bounded map of unique pipeline settings")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut settings = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                // Reject ambiguity before Value conversion can overwrite it.
                if settings.len() == MAX_STEP_SETTINGS || settings.contains_key(&key) {
                    return Err(serde::de::Error::custom("too many or duplicate pipeline settings"));
                }
                settings.insert(key, map.next_value()?);
            }
            Ok(settings)
        }
    }
    deserializer.deserialize_map(Settings)
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub path: String,
    pub message: String,
}

impl ConfigError {
    pub(crate) fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

pub fn validate_request(request: &JsonRequest) -> Result<(), ConfigError> {
    if request.build.hardcode_globals && request.config.steps.iter().any(|step| step.name == "global_proxy") {
        return Err(ConfigError::new("build.hardcodeGlobals", "Hardcode Globals requires direct global accesses; remove the global_proxy pass"));
    }
    if request.build.static_environment {
        if request.config.steps.iter().any(|step| step.name == "global_proxy") {
            return Err(ConfigError::new("build.staticEnvironment", "Static Environment conflicts with the dynamic GlobalProxy pass"));
        }
        if request.config.target == Target::Luau
            && (request.build.guard_environment || request.config.steps.iter().any(|step| step.name == "anti_executor"))
        {
            return Err(ConfigError::new("build.staticEnvironment", "Static Environment cannot preserve Luau safe-environment status with the selected environment/HTTP lifecycle guards; disable Static Environment or target a compatible Lua host"));
        }
    }
    if request.build.gc_fixes && !request.config.steps.iter().any(|step| step.name == "omit_regions") {
        return Err(ConfigError::new("build.gcFixes", "GC Fixes requires the omit_regions closure-conversion pass"));
    }
    if request.protocol_version != PROTOCOL_VERSION {
        return Err(ConfigError::new(
            "protocolVersion",
            "unsupported luaris JSON protocol version",
        ));
    }
    if request.source.len() > MAX_SOURCE_BYTES {
        return Err(ConfigError::new(
            "source",
            "source exceeds the 12 MiB engine limit",
        ));
    }
    if request.config.steps.len() > MAX_STEPS {
        return Err(ConfigError::new(
            "config.steps",
            format!("at most {MAX_STEPS} steps are allowed"),
        ));
    }
    if request.build.output_mode == OutputMode::Optimize && !request.config.steps.is_empty() {
        return Err(ConfigError::new(
            "config.steps",
            "optimize mode does not accept protection steps",
        ));
    }
    validate_build(&request.build, request.config.target)?;
    if request.build.output_mode != OutputMode::Full && matches!(request.build.entry_wrapper, Some(EntryWrapper::Callable | EntryWrapper::CallableLocked)) {
        return Err(ConfigError::new("build.entryWrapper", "callable entry wrappers require full output mode"));
    }
    if request.build.output_mode == OutputMode::Full {
        validate_full_build_security(request)?;
    }
    if request.build.output_mode != OutputMode::Optimize {
        for (index, step) in request.config.steps.iter().enumerate() {
            if step.name != "bytecode_vm" && step.name != "vmify" { continue; }
            let settings: BytecodeVmSettings = parse_settings(step, index)?;
            if settings.static_environment != request.build.static_environment {
                return Err(ConfigError::new("build.staticEnvironment", "The source and VM Static Environment settings must match"));
            }
            if request.build.disable_line_information && settings.error_handling {
                return Err(ConfigError::new("build.disableLineInformation", "Disable Line Information requires VM error handling to be disabled"));
            }
        }
    }
    Ok(())
}

/// Validate the duplicated security metadata at the production boundary.
///
/// The build shell, lifecycle macros, VM revocation bridge, and AntiExecutor
/// pass consume parts of the same plan. Keeping the fields explicit makes the
/// protocol auditable, but a stale or hand-written mapper must never be able to
/// make those consumers disagree and silently strand teardown callbacks.
fn validate_full_build_security(request: &JsonRequest) -> Result<(), ConfigError> {
    let mut anti_executor: Option<(usize, AntiExecutorSettings)> = None;
    let mut anti_tamper_count = 0usize;
    let mut vm_security = Vec::new();

    for (index, step) in request.config.steps.iter().enumerate() {
        match step.name.as_str() {
            "anti_executor" => {
                if anti_executor.is_some() {
                    return Err(ConfigError::new(
                        format!("config.steps[{index}].name"),
                        "a full build may contain only one anti_executor step",
                    ));
                }
                let settings: AntiExecutorSettings = parse_settings(step, index)?;
                if settings.kick_reason.len() > MAX_KICK_REASON_BYTES {
                    return Err(ConfigError::new(
                        format!("config.steps[{index}].settings.kickReason"),
                        format!(
                            "kick reason must contain at most {MAX_KICK_REASON_BYTES} UTF-8 bytes"
                        ),
                    ));
                }
                validate_optional_security_key(
                    &settings.cleanup_key,
                    &format!("config.steps[{index}].settings.cleanupKey"),
                )?;
                validate_optional_security_key(
                    &settings.revocation_key,
                    &format!("config.steps[{index}].settings.revocationKey"),
                )?;
                validate_optional_security_key(
                    &settings.revocation_sink_key,
                    &format!("config.steps[{index}].settings.revocationSinkKey"),
                )?;
                anti_executor = Some((index, settings));
            }
            "anti_tamper" => anti_tamper_count += 1,
            "bytecode_vm" => {
                let settings: BytecodeVmSettings = parse_settings(step, index)?;
                validate_optional_security_key(
                    &settings.revocation_key,
                    &format!("config.steps[{index}].settings.revocationKey"),
                )?;
                validate_optional_security_key(
                    &settings.revocation_sink_key,
                    &format!("config.steps[{index}].settings.revocationSinkKey"),
                )?;
                if !settings.revocation_key.is_empty() || !settings.revocation_sink_key.is_empty() {
                    vm_security.push((
                        index,
                        settings.revocation_key,
                        settings.revocation_sink_key,
                    ));
                }
            }
            _ => {}
        }
    }

    let build_cleanup = request.build.cleanup_key.as_deref();
    let Some((index, settings)) = anti_executor else {
        if request.build.guard_environment {
            return Err(ConfigError::new(
                "build.guardEnvironment",
                "the environment guard requires a matching anti_executor step",
            ));
        }
        if build_cleanup.is_some() {
            return Err(ConfigError::new(
                "build.cleanupKey",
                "a lifecycle cleanup key requires a matching anti_executor step",
            ));
        }
        if let Some((vm_index, _, _)) = vm_security.first() {
            return Err(ConfigError::new(
                format!("config.steps[{vm_index}].settings.revocationKey"),
                "VM revocation requires a matching anti_executor consumer",
            ));
        }
        return Ok(());
    };

    let settings_path = format!("config.steps[{index}].settings");
    let guard_enabled = settings.instrumentation_guard || settings.http_spy_guard;
    if !guard_enabled {
        return Err(ConfigError::new(
            format!("{settings_path}.instrumentationGuard"),
            "anti_executor must enable instrumentationGuard or httpSpyGuard",
        ));
    }
    if request.build.guard_environment != guard_enabled {
        return Err(ConfigError::new(
            "build.guardEnvironment",
            "the environment guard must match the active anti_executor protections",
        ));
    }
    if request.build.anti_executor_strength != settings.strength {
        return Err(ConfigError::new(
            "build.antiExecutorStrength",
            "attestation and anti_executor strength must match",
        ));
    }
    if request.build.external_compatibility != settings.compatibility_mode {
        return Err(ConfigError::new(
            "build.externalCompatibility",
            "outer-shell and anti_executor compatibility modes must match",
        ));
    }
    if settings.heartbeat && !settings.instrumentation_guard {
        return Err(ConfigError::new(
            format!("{settings_path}.heartbeat"),
            "heartbeat requires instrumentationGuard",
        ));
    }

    let step_cleanup = nonempty_ref(&settings.cleanup_key);
    if build_cleanup != step_cleanup {
        return Err(ConfigError::new(
            "build.cleanupKey",
            "macro and anti_executor cleanup keys must match",
        ));
    }
    if (step_cleanup.is_some()
        || !settings.revocation_key.is_empty()
        || !settings.revocation_sink_key.is_empty())
        && !settings.http_spy_guard
    {
        return Err(ConfigError::new(
            format!("{settings_path}.httpSpyGuard"),
            "lifecycle cleanup and VM revocation require httpSpyGuard",
        ));
    }
    if !settings.http_spy_guard {
        for (enabled, key) in [
            (settings.preboot_hook_guard, "prebootHookGuard"),
            (settings.dump_guard, "dumpGuard"),
            (settings.http_exfil_guard, "httpExfilGuard"),
        ] {
            if enabled == Some(true) {
                return Err(ConfigError::new(
                    format!("{settings_path}.{key}"),
                    "tamper detections reuse the httpSpyGuard teardown and require httpSpyGuard",
                ));
            }
        }
    }
    if settings.http_spy_guard && anti_tamper_count == 0 {
        return Err(ConfigError::new(
            format!("{settings_path}.httpSpyGuard"),
            "httpSpyGuard requires the anti_tamper step",
        ));
    }

    let has_revocation_key = !settings.revocation_key.is_empty();
    let has_revocation_sink = !settings.revocation_sink_key.is_empty();
    if has_revocation_key != has_revocation_sink {
        return Err(ConfigError::new(
            format!("{settings_path}.revocationSinkKey"),
            "revocationKey and revocationSinkKey must be enabled together",
        ));
    }
    if has_revocation_key {
        if vm_security.len() != 1 {
            return Err(ConfigError::new(
                format!("{settings_path}.revocationKey"),
                "anti_executor revocation requires exactly one matching bytecode_vm bridge",
            ));
        }
        let (vm_index, vm_key, vm_sink) = &vm_security[0];
        if vm_key != &settings.revocation_key || vm_sink != &settings.revocation_sink_key {
            return Err(ConfigError::new(
                format!("config.steps[{vm_index}].settings.revocationKey"),
                "bytecode_vm and anti_executor revocation keys must match",
            ));
        }
    } else if let Some((vm_index, _, _)) = vm_security.first() {
        return Err(ConfigError::new(
            format!("config.steps[{vm_index}].settings.revocationKey"),
            "bytecode_vm revocation requires matching anti_executor keys",
        ));
    }

    Ok(())
}

fn nonempty_ref(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

fn validate_optional_security_key(value: &str, path: &str) -> Result<(), ConfigError> {
    if value.len() > MAX_CLEANUP_KEY_BYTES {
        return Err(ConfigError::new(
            path,
            format!("security key must contain at most {MAX_CLEANUP_KEY_BYTES} UTF-8 bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(ConfigError::new(
            path,
            "security key must not contain control characters",
        ));
    }
    Ok(())
}

pub fn validate_build(build: &BuildConfig, target: Target) -> Result<(), ConfigError> {
    if build.lua_lexical_env && (target != Target::Lua51 || build.lua51_source) {
        return Err(ConfigError::new("build.luaLexicalEnv", "Lexical environments require a Lua 5.2 or newer host"));
    }
    if build.lua51_source && (target != Target::Lua51 || build.dialect != Dialect::Standard) {
        return Err(ConfigError::new("build.lua51Source", "Lua 5.1 source semantics require the standard Lua target"));
    }
    if !(1..=3).contains(&build.optimization_level) {
        return Err(ConfigError::new("build.optimizationLevel", "optimization level must be 1, 2, or 3"));
    }
    if target == Target::Luau && (build.gc_fixes || build.use_debug_library) {
        return Err(ConfigError::new(if build.gc_fixes { "build.gcFixes" } else { "build.useDebugLibrary" },
            "LuaU does not provide standard table finalizers or the complete Lua debug library; disable this option or select a supported Lua host"));
    }
    validate_bounded_id(&build.key_id, "build.keyId")?;
    validate_bounded_id(&build.build_id, "build.buildId")?;
    if let Some(cleanup_key) = &build.cleanup_key {
        if cleanup_key.is_empty() || cleanup_key.len() > MAX_CLEANUP_KEY_BYTES {
            return Err(ConfigError::new(
                "build.cleanupKey",
                format!("cleanup key must contain 1 to {MAX_CLEANUP_KEY_BYTES} UTF-8 bytes"),
            ));
        }
        if cleanup_key.chars().any(char::is_control) {
            return Err(ConfigError::new(
                "build.cleanupKey",
                "cleanup key must not contain control characters",
            ));
        }
    }
    if build.loader_layers > 3 {
        return Err(ConfigError::new(
            "build.loaderLayers",
            "loader layers must be between 0 and 3",
        ));
    }
    if target == Target::Lua51 && build.allow_luau_underscores {
        return Err(ConfigError::new(
            "build.allowLuauUnderscores",
            "numeric underscore separators require the LuaU target",
        ));
    }
    if target == Target::Lua51 && build.guard_environment {
        return Err(ConfigError::new(
            "build.guardEnvironment",
            "the Roblox runtime environment guard requires the LuaU target",
        ));
    }
    Ok(())
}

fn validate_bounded_id(value: &str, path: &str) -> Result<(), ConfigError> {
    if value.is_empty() || value.len() > MAX_ID_BYTES {
        return Err(ConfigError::new(
            path,
            format!("identifier must contain 1 to {MAX_ID_BYTES} UTF-8 bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(ConfigError::new(
            path,
            "identifier must not contain control characters",
        ));
    }
    Ok(())
}

fn deserialize_seed<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    value
        .parse::<u64>()
        .map_err(|_| serde::de::Error::custom("seed must be a decimal u64 string"))
}

fn require_no_settings(step: &StepConfig, index: usize) -> Result<(), ConfigError> {
    if step.settings.is_empty() {
        return Ok(());
    }
    Err(ConfigError::new(
        format!("config.steps[{index}].settings"),
        "this Rust step does not accept settings",
    ))
}

fn parse_settings<T: DeserializeOwned>(step: &StepConfig, index: usize) -> Result<T, ConfigError> {
    let fields = step.settings.iter().map(|(key, value)| (key.as_str(), value));
    T::deserialize(MapDeserializer::<_, serde_json::Error>::new(fields)).map_err(|_| {
        ConfigError::new(
            format!("config.steps[{index}].settings"),
            "step settings do not match the supported Rust schema",
        )
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AntiExecutorSettings {
    strength: BuildStrength,
    kick_reason: String,
    heartbeat: bool,
    compatibility_mode: bool,
    instrumentation_guard: bool,
    http_spy_guard: bool,
    cleanup_key: String,
    revocation_key: String,
    revocation_sink_key: String,
    // Absent means enabled with httpSpyGuard: the TypeScript mapper sends only
    // opt-outs, so a default request stays readable by older engines.
    #[serde(default)]
    preboot_hook_guard: Option<bool>,
    #[serde(default)]
    dump_guard: Option<bool>,
    #[serde(default)]
    http_exfil_guard: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AntiTamperSettings {
    runtime_guard: bool,
    use_debug: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ControlFlowSettings {
    threshold: f64,
    min_run_length: usize,
    max_run_length: usize,
    opaque_predicates: bool,
    /// Flatten loop-body statement runs. Absent (the default) skips them, so hot
    /// loops keep their VM protection without re-running a flattening state
    /// machine each iteration; `TRANSFORM(CONTROL_FLOW)` overrides per function.
    #[serde(default)]
    flatten_loops: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct NumbersToExpressionsSettings {
    threshold: f64,
    internal_threshold: f64,
    hoist: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MbaSettings {
    threshold: f64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BytecodeVmSettings {
    #[serde(default)]
    intense_structure: bool,
    #[serde(default = "default_true")]
    error_handling: bool,
    #[serde(default)]
    static_environment: bool,
    #[serde(default)]
    implementation: VmImplementationSetting,
    decoy_block_count: u8,
    poison_decoys: bool,
    state_chaining: bool,
    dispatch_lanes: u8,
    sparse_upvalues: bool,
    anti_emulation: bool,
    revocation_key: String,
    revocation_sink_key: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum VmImplementationSetting {
    #[default]
    Mixed,
    Opal,
    Onyx,
    Quartz,
    Mica,
    Garnet,
    Spinel,
    Iolite,
    Beryl,
}

impl From<VmImplementationSetting> for VmImplementation {
    fn from(value: VmImplementationSetting) -> Self {
        match value {
            VmImplementationSetting::Mixed => Self::Mixed,
            VmImplementationSetting::Opal => Self::Opal,
            VmImplementationSetting::Onyx => Self::Onyx,
            VmImplementationSetting::Quartz => Self::Quartz,
            VmImplementationSetting::Mica => Self::Mica,
            VmImplementationSetting::Garnet => Self::Garnet,
            VmImplementationSetting::Spinel => Self::Spinel,
            VmImplementationSetting::Iolite => Self::Iolite,
            VmImplementationSetting::Beryl => Self::Beryl,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SplitConcatenationSetting {
    Strcat,
    Table,
    Custom,
}

impl From<SplitConcatenationSetting> for SplitConcatenationType {
    fn from(value: SplitConcatenationSetting) -> Self {
        match value {
            SplitConcatenationSetting::Strcat => Self::Strcat,
            SplitConcatenationSetting::Table => Self::Table,
            SplitConcatenationSetting::Custom => Self::Custom,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SplitCustomFunctionSetting {
    Global,
    Local,
    Inline,
}

impl From<SplitCustomFunctionSetting> for SplitCustomFunctionType {
    fn from(value: SplitCustomFunctionSetting) -> Self {
        match value {
            SplitCustomFunctionSetting::Global => Self::Global,
            SplitCustomFunctionSetting::Local => Self::Local,
            SplitCustomFunctionSetting::Inline => Self::Inline,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SplitStringsSettings {
    threshold: f64,
    min_length: usize,
    max_length: usize,
    concatenation_type: SplitConcatenationSetting,
    custom_function_type: SplitCustomFunctionSetting,
    custom_local_functions_count: usize,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConstantArrayEncodingSetting {
    None,
    Base64,
}

impl From<ConstantArrayEncodingSetting> for ConstantArrayEncoding {
    fn from(value: ConstantArrayEncodingSetting) -> Self {
        match value {
            ConstantArrayEncodingSetting::None => Self::None,
            ConstantArrayEncodingSetting::Base64 => Self::Base64,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ConstantArraySettings {
    threshold: f64,
    strings_only: bool,
    shuffle: bool,
    rotate: bool,
    local_wrapper_threshold: f64,
    local_wrapper_count: usize,
    local_wrapper_arg_count: usize,
    max_wrapper_offset: i64,
    encoding: ConstantArrayEncodingSetting,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ProxifyLiteralSetting {
    Dictionary,
    Number,
    String,
    Any,
}

impl From<ProxifyLiteralSetting> for ProxifyLiteralType {
    fn from(value: ProxifyLiteralSetting) -> Self {
        match value {
            ProxifyLiteralSetting::Dictionary => Self::Dictionary,
            ProxifyLiteralSetting::Number => Self::Number,
            ProxifyLiteralSetting::String => Self::String,
            ProxifyLiteralSetting::Any => Self::Any,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ProxifyLocalsSettings {
    literal_type: ProxifyLiteralSetting,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RenameSettings {
    name_generator: NameGeneratorSetting,
}

#[derive(Clone, Copy, Debug, Deserialize)]
enum NameGeneratorSetting {
    MangledShuffled,
    Mangled,
    Confuse,
    Number,
    Il,
}

impl From<NameGeneratorSetting> for NameGenerator {
    fn from(value: NameGeneratorSetting) -> Self {
        match value {
            NameGeneratorSetting::MangledShuffled => Self::MangledShuffled,
            NameGeneratorSetting::Mangled => Self::Mangled,
            NameGeneratorSetting::Confuse => Self::Confuse,
            NameGeneratorSetting::Number => Self::Number,
            NameGeneratorSetting::Il => Self::Il,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum PeepholePhase {
    Pre,
    Post,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PeepholeSettings {
    phase: PeepholePhase,
    #[serde(default = "default_optimization_level")]
    optimization_level: u8,
}

impl From<BuildStrength> for AntiExecutorStrength {
    fn from(value: BuildStrength) -> Self {
        match value {
            BuildStrength::Low => Self::Low,
            BuildStrength::Medium => Self::Medium,
            BuildStrength::High => Self::High,
        }
    }
}

fn nonempty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn step_seed(seed: u64, index: usize, name: &str) -> u64 {
    // Stable FNV-1a + golden-ratio index mixing. This deliberately avoids
    // DefaultHasher, whose algorithm is not a cross-release contract.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    seed ^ hash ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Build exactly the ordered pass chain requested by TypeScript.
///
/// A pass with settings that its Rust implementation cannot express is rejected
/// instead of silently weakening or changing a customer option.
/// Convenience wrapper returning only the passes. The production path uses
/// `build_pipeline_with_warnings`; this is kept for the config tests that assert
/// pass composition and do not care about the warnings sink.
#[cfg(test)]
pub fn build_pipeline(config: &PipelineConfig) -> Result<Vec<Box<dyn Transform>>, ConfigError> {
    build_pipeline_with_warnings(config).map(|(passes, _warnings)| passes)
}

/// Like `build_pipeline`, but also returns the shared warnings sink that runtime
/// passes (currently `omit_regions`) write to. The production caller drains it
/// after the pipeline runs so build warnings reach the JSON response. The sink is
/// The protocol's final `minify` step: scrub failure tags, compact local names,
/// then strip trivia. One step and one reported pass, so retained planners need
/// no new step name. Tag codes derive from this step's seed.
struct FinalMinify {
    seed: u64,
    compact: luaris_passes::compact_locals::CompactLocals,
}

impl Transform for FinalMinify {
    fn name(&self) -> &'static str {
        "minify"
    }
    fn apply(&self, ast: luaris_ast::Ast) -> luaris_ast::Ast {
        let ast = luaris_passes::scrub_tags::ScrubTags { seed: self.seed }.apply(ast);
        luaris_passes::minify::Minify.apply(self.compact.apply(ast))
    }
    fn skipped_reason(&self) -> Option<&'static str> {
        self.compact.skipped_reason()
    }
}

/// empty unless the pipeline includes a pass that emits warnings.
#[cfg(test)]
fn build_pipeline_with_warnings(
    config: &PipelineConfig,
) -> Result<(Vec<Box<dyn Transform>>, Arc<Mutex<Vec<String>>>), ConfigError> {
    build_pipeline_with_loader_key(config, None, false)
}

pub fn build_pipeline_with_loader_key(
    config: &PipelineConfig,
    loader_key: Option<Arc<luaris_passes::loader_guard::LoaderKey>>,
    lua51_source: bool,
) -> Result<(Vec<Box<dyn Transform>>, Arc<Mutex<Vec<String>>>), ConfigError> {
    // Keep the validated target available at the pass boundary. All currently
    // registered emitters are portable across both accepted targets; future
    // target-specific settings must branch here and fail at their exact path.
    let _target = config.target;
    let mut warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    if config.steps.len() > MAX_STEPS {
        return Err(ConfigError::new(
            "config.steps",
            format!("at most {MAX_STEPS} steps are allowed"),
        ));
    }

    let mut passes: Vec<Box<dyn Transform>> = Vec::with_capacity(config.steps.len() + 1);
    let mut omit_restore: Option<RestoreOmitRegions> = None;
    let mut omit_registry_name: Option<String> = None;
    let mut saw_peephole_pre = false;
    let mut saw_peephole_post = false;
    // The customer cleanup slot (LUARIS_ON_UNLOAD / LUARIS_TRACK) is configured on
    // the anti_executor step. Surface it so the VM integrity-failure path can run
    // that bounded cleanup on teardown, matching the graceful-unload path.
    let vm_cleanup_key = config
        .steps
        .iter()
        .find(|step| step.name == "anti_executor")
        .and_then(|step| step.settings.get("cleanupKey"))
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if let Some(indices) = &config.step_seed_indices {
        if indices.len() != config.steps.len() || indices.iter().any(|index| *index >= MAX_STEPS) {
            return Err(ConfigError::new("config.stepSeedIndices", "expected one bounded seed index per step"));
        }
    }
    for (index, step) in config.steps.iter().enumerate() {
        let seed_index = config.step_seed_indices.as_ref().map_or(index, |indices| indices[index]);
        let seed = step_seed(config.seed, seed_index, &step.name);
        match step.name.as_str() {
            "rename" => {
                let settings: RenameSettings = parse_settings(step, index)?;
                passes.push(Box::new(RenameConfigured {
                    seed,
                    name_generator: settings.name_generator.into(),
                }));
            }
            "minify" => {
                require_no_settings(step, index)?;
                // Swap internal failure tags for numeric codes, compact local names, then minify.
                passes.push(Box::new(FinalMinify { seed, compact: luaris_passes::compact_locals::CompactLocals::new(seed) }));
            }
            "split_strings" => {
                let settings: SplitStringsSettings = parse_settings(step, index)?;
                let pass = SplitStrings::with_config(
                    seed,
                    SplitStringsConfig {
                        threshold: settings.threshold,
                        min_length: settings.min_length,
                        max_length: settings.max_length,
                        concatenation_type: settings.concatenation_type.into(),
                        custom_function_type: settings.custom_function_type.into(),
                        custom_local_functions_count: settings.custom_local_functions_count,
                    },
                )
                .map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(pass));
            }
            "method_proxy" => {
                require_no_settings(step, index)?;
                passes.push(Box::new(MethodProxyConfigured {
                    seed,
                    lua51: config.target == Target::Lua51,
                }));
            }
            "global_proxy" => {
                require_no_settings(step, index)?;
                passes.push(Box::new(GlobalProxy { seed }));
            }
            "string_encrypt" => {
                require_no_settings(step, index)?;
                let pass = SharedStringPool::with_config(
                    seed,
                    SharedStringPoolConfig {
                        inline_threshold: 3,
                    },
                )
                .map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?
                .for_lua51(config.target == Target::Lua51);
                passes.push(Box::new(pass));
            }
            "numbers_to_expressions" => {
                let settings: NumbersToExpressionsSettings = parse_settings(step, index)?;
                let numbers_config = NumbersToExpressionsConfig {
                    threshold: settings.threshold,
                    internal_threshold: settings.internal_threshold,
                    hoist: settings.hoist,
                };
                numbers_config.validate().map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(NumbersToExpressionsConfigured {
                    seed,
                    config: numbers_config,
                }));
            }
            "mba" => {
                let settings: MbaSettings = parse_settings(step, index)?;
                let mba_config = MbaConfig {
                    threshold: settings.threshold,
                };
                mba_config.validate().map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(MbaConfigured {
                    seed,
                    config: mba_config,
                }));
            }
            "bytecode_vm" => {
                let settings: BytecodeVmSettings = parse_settings(step, index)?;
                let vm_config = BytecodeVmConfig {
                    intense_structure: settings.intense_structure,
                    error_handling: settings.error_handling,
                    static_environment: settings.static_environment,
                    implementation: settings.implementation.into(),
                    lua51: config.target == Target::Lua51,
                    decoy_block_count: settings.decoy_block_count,
                    poison_decoys: settings.poison_decoys,
                    state_chaining: settings.state_chaining,
                    dispatch_lanes: settings.dispatch_lanes,
                    sparse_upvalues: settings.sparse_upvalues,
                    anti_emulation: settings.anti_emulation,
                    // The public anti-emulation switch selects Maximum's
                    // stronger VM runtime contract. Keep the wire protocol
                    // stable while making every such VM authenticate its
                    // instruction content as well as its control state.
                    // Instruction authentication is a baseline VM guarantee.
                    // Compatibility/environment switches must not disable it.
                    instruction_integrity: true,
                    revocation_key: settings.revocation_key,
                    revocation_sink_key: settings.revocation_sink_key,
                    loader_key: loader_key.clone(),
                    cleanup_key: vm_cleanup_key.clone(),
                };
                vm_config.validate().map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(BytecodeVm::with_config(seed, vm_config)));
            }
            "vmify" => {
                require_no_settings(step, index)?;
                passes.push(Box::new(Vmify { seed }));
            }
            "constant_array" => {
                let settings: ConstantArraySettings = parse_settings(step, index)?;
                let pass = ConstantArray::with_config(
                    seed,
                    ConstantArrayConfig {
                        threshold: settings.threshold,
                        strings_only: settings.strings_only,
                        shuffle: settings.shuffle,
                        rotate: settings.rotate,
                        local_wrapper_threshold: settings.local_wrapper_threshold,
                        local_wrapper_count: settings.local_wrapper_count,
                        local_wrapper_arg_count: settings.local_wrapper_arg_count,
                        max_wrapper_offset: settings.max_wrapper_offset,
                        encoding: settings.encoding.into(),
                    },
                )
                .map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(pass));
            }
            "control_flow_flatten" => {
                let settings: ControlFlowSettings = parse_settings(step, index)?;
                let pass = ControlFlowFlatten::with_config(
                    seed,
                    ControlFlowConfig {
                        threshold: settings.threshold,
                        min_run_length: settings.min_run_length,
                        max_run_length: settings.max_run_length,
                        opaque_predicates: settings.opaque_predicates,
                        // Skip loop bodies by default (the VM covers them); the
                        // per-function TRANSFORM(CONTROL_FLOW) override flattens
                        // them where maximum control-flow obfuscation is wanted.
                        flatten_loops: settings.flatten_loops,
                    },
                )
                .map_err(|error| {
                    ConfigError::new(format!("config.steps[{index}].settings"), error.0)
                })?;
                passes.push(Box::new(pass));
            }
            "add_vararg" => {
                require_no_settings(step, index)?;
                passes.push(Box::new(AddVararg { lua51: config.target == Target::Lua51 }));
            }
            "wrap_in_function" => {
                require_no_settings(step, index)?;
                if lua51_source {
                    passes.push(Box::new(Lua51Wrapper::Function));
                } else {
                    passes.push(Box::new(WrapInFunction));
                }
            }
            "anti_tamper" => {
                let settings: AntiTamperSettings = parse_settings(step, index)?;
                passes.push(Box::new(AntiTamper::with_config(
                    seed,
                    AntiTamperConfig {
                        runtime_guard: settings.runtime_guard,
                        use_debug: settings.use_debug,
                    },
                )));
            }
            "proxify_locals" => {
                let settings: ProxifyLocalsSettings = parse_settings(step, index)?;
                let pass = ProxifyLocals::with_config(
                    seed,
                    ProxifyLocalsConfig {
                        literal_type: settings.literal_type.into(),
                    },
                )
                .map_err(|message| {
                    ConfigError::new(format!("config.steps[{index}].settings"), message)
                })?;
                passes.push(Box::new(pass));
            }
            "bloat" => {
                require_no_settings(step, index)?;
                passes.push(Box::new(Bloat { seed }));
            }
            "anti_executor" => {
                let settings: AntiExecutorSettings = parse_settings(step, index)?;
                passes.push(Box::new(AntiExecutor::with_config(
                    seed,
                    AntiExecutorConfig {
                        strength: settings.strength.into(),
                        kick_reason: nonempty(settings.kick_reason),
                        heartbeat: settings.heartbeat,
                        compatibility_mode: settings.compatibility_mode,
                        instrumentation_guard: settings.instrumentation_guard,
                        http_spy_guard: settings.http_spy_guard,
                        preboot_hook_guard: settings.preboot_hook_guard.unwrap_or(true),
                        dump_guard: settings.dump_guard.unwrap_or(true),
                        http_exfil_guard: settings.http_exfil_guard.unwrap_or(true),
                        cleanup_key: nonempty(settings.cleanup_key),
                        revocation_key: nonempty(settings.revocation_key),
                        revocation_sink_key: nonempty(settings.revocation_sink_key),
                        omit_registry_name: omit_registry_name.clone(),
                        retire_local: None,
                    },
                )));
            }
            "omit_regions" => {
                require_no_settings(step, index)?;
                if index != 0 {
                    return Err(ConfigError::new(
                        format!("config.steps[{index}].name"),
                        "omit_regions must be the first Rust pass",
                    ));
                }
                if omit_restore.is_some() {
                    return Err(ConfigError::new(
                        format!("config.steps[{index}].name"),
                        "omit_regions may appear only once",
                    ));
                }
                let (omit, restore) = OmitRegions::pair(seed);
                omit_registry_name = Some(omit.registry_name().to_owned());
                warnings = omit.warnings();
                omit_restore = Some(restore);
                passes.push(Box::new(omit));
            }
            "peephole_optimize" => {
                let settings: PeepholeSettings = parse_settings(step, index)?;
                if !(1..=3).contains(&settings.optimization_level) {
                    return Err(ConfigError::new(format!("config.steps[{index}].settings.optimizationLevel"), "optimization level must be 1, 2, or 3"));
                }
                match settings.phase {
                    PeepholePhase::Pre => {
                        let expected_index = usize::from(omit_restore.is_some());
                        if saw_peephole_pre || index != expected_index {
                            return Err(ConfigError::new(
                                format!("config.steps[{index}].settings.phase"),
                                "peephole pre must appear exactly once immediately after omit_regions",
                            ));
                        }
                        saw_peephole_pre = true;
                        if settings.optimization_level >= 2 { passes.push(Box::new(PeepholeOptimize::PRE)); }
                        if settings.optimization_level == 3 { passes.push(Box::new(PeepholeOptimize::PRE)); }
                        // Mixed routing keeps hot functions off the slow cell machines. Record
                        // them while call and method names are still readable.
                        if config.steps.iter().any(|step| step.name == "bytecode_vm"
                            && step.settings.get("implementation").and_then(Value::as_str) == Some("mixed")) {
                            passes.push(Box::new(luaris_passes::bytecode_vm::HotPathHints));
                        }
                    }
                    PeepholePhase::Post => {
                        let followed_only_by_minify = index + 2 == config.steps.len()
                            && config.steps[index + 1].name == "minify";
                        if saw_peephole_post || !followed_only_by_minify {
                            return Err(ConfigError::new(
                                format!("config.steps[{index}].settings.phase"),
                                "peephole post must appear exactly once immediately before the final minify pass",
                            ));
                        }
                        saw_peephole_post = true;
                        if settings.optimization_level >= 2 { passes.push(Box::new(PeepholeOptimize::POST)); }
                    }
                }
            }
            _ => {
                return Err(ConfigError::new(
                    format!("config.steps[{index}].name"),
                    "unknown Rust pipeline step",
                ));
            }
        }
    }
    if omit_restore.is_some() && (!saw_peephole_pre || !saw_peephole_post) {
        return Err(ConfigError::new(
            "config.steps",
            "omit_regions requires paired peephole pre/post phases and a final minify pass",
        ));
    }
    if let Some(restore) = omit_restore {
        // Restore pristine native omit bodies outside every obfuscating pass.
        passes.push(Box::new(restore));
    }
    Ok((passes, warnings))
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_rejects_ambiguous_or_unbounded_step_collections() {
        let duplicate = r#"{"name":"rename","settings":{"nameGenerator":"MangledShuffled","nameGenerator":"MangledShuffled"}}"#;
        assert!(serde_json::from_str::<StepConfig>(duplicate).is_err(), "duplicate settings must fail before conversion to a map");
        let bounded = serde_json::json!({"target":"LuaU","seed":"1","steps":vec![serde_json::json!({"name":"minify"});MAX_STEPS]});
        assert!(serde_json::from_value::<PipelineConfig>(bounded.clone()).is_ok());
        let mut excessive = bounded;
        excessive["steps"].as_array_mut().unwrap().push(serde_json::json!({"name":"minify"}));
        assert!(serde_json::from_value::<PipelineConfig>(excessive).is_err(), "step count must be bounded while deserializing");
    }

    #[test]
    fn json_bounds_setting_counts_and_rejects_escaped_duplicate_keys() {
        let settings = (0..MAX_STEP_SETTINGS).map(|index| (format!("setting{index}"), Value::Bool(true))).collect::<serde_json::Map<_, _>>();
        let mut value = serde_json::json!({"name":"minify","settings":settings});
        assert!(serde_json::from_value::<StepConfig>(value.clone()).is_ok());
        value["settings"].as_object_mut().unwrap().insert("extra".into(), Value::Bool(true));
        assert!(serde_json::from_value::<StepConfig>(value).is_err());
        assert!(serde_json::from_str::<StepConfig>(r#"{"name":"rename","settings":{"nameGenerator":"MangledShuffled","\u006eameGenerator":"MangledShuffled"}}"#).is_err());
    }

    use super::*;
    #[test]
    fn accepts_all_vm_implementations_without_changing_the_pipeline() {
        for implementation in ["mixed","opal","onyx","quartz","mica","garnet","spinel","iolite","beryl"] {
            let mut vm=vm_step("", "");
            vm.settings.insert("implementation".to_owned(),Value::from(implementation));
            let pipeline=build_pipeline(&config(vec![vm])).unwrap();
            assert_eq!(pipeline.len(),1);
            assert_eq!(pipeline[0].name(),"bytecode_vm");
        }
    }

    fn config(steps: Vec<StepConfig>) -> PipelineConfig {
        PipelineConfig {
            target: Target::Luau,
            seed: 42,
            steps,
            step_seed_indices: None,
        }
    }

    fn step(name: &str) -> StepConfig {
        StepConfig {
            name: name.to_owned(),
            settings: BTreeMap::new(),
        }
    }

    #[test]
    fn builds_steps_in_requested_order() {
        let mut rename = step("rename");
        rename
            .settings
            .insert("nameGenerator".to_owned(), Value::from("MangledShuffled"));
        let pipeline = build_pipeline(&config(vec![
            rename,
            step("wrap_in_function"),
            step("minify"),
        ]))
        .unwrap();
        let names: Vec<_> = pipeline.iter().map(|pass| pass.name()).collect();
        assert_eq!(names, ["rename", "wrap_in_function", "minify"]);
    }

    #[test]
    fn per_step_seed_is_stable_and_order_sensitive() {
        assert_eq!(step_seed(7, 2, "vmify"), step_seed(7, 2, "vmify"));
        assert_ne!(step_seed(7, 2, "vmify"), step_seed(7, 3, "vmify"));
        assert_ne!(step_seed(7, 2, "vmify"), step_seed(8, 2, "vmify"));
    }

    #[test]
    fn explicit_seed_indices_preserve_pass_identity_and_reject_invalid_maps() {
        let rename = || {
            let mut value = step("rename");
            value.settings.insert("nameGenerator".into(), Value::from("MangledShuffled"));
            value
        };
        let original = build_pipeline(&config(vec![rename(), step("minify")])).unwrap();
        let mut reordered = config(vec![step("minify"), rename()]);
        let source = luaris_ast::parse("local alpha=4 local beta=alpha+2 return beta").unwrap();
        let expected = luaris_ast::print(&original[0].apply(source.clone()));
        assert_ne!(expected, luaris_ast::print(&build_pipeline(&reordered).unwrap()[1].apply(source.clone())));
        reordered.step_seed_indices = Some(vec![1, 0]);
        assert_eq!(expected, luaris_ast::print(&build_pipeline(&reordered).unwrap()[1].apply(source)));
        reordered.step_seed_indices = Some(vec![0]);
        assert_eq!(build_pipeline(&reordered).err().unwrap().path, "config.stepSeedIndices");
        reordered.step_seed_indices = Some(vec![0, MAX_STEPS]);
        assert_eq!(build_pipeline(&reordered).err().unwrap().path, "config.stepSeedIndices");
    }

    #[test]
    fn borrowed_settings_keep_defaults_and_reject_malformed_values() {
        let mut config = step("peephole_optimize");
        config.settings.insert("phase".into(), Value::from("pre"));
        let typed: PeepholeSettings = parse_settings(&config, 4).unwrap();
        assert_eq!(typed.phase, PeepholePhase::Pre);
        assert_eq!(typed.optimization_level, default_optimization_level());

        let unexpected = Value::Array(vec![Value::from("unexpected"); 512]);
        for (key, value) in [("extra", unexpected), ("optimizationLevel", Value::from(256))] {
            config.settings.insert(key.into(), value);
            let error = parse_settings::<PeepholeSettings>(&config, 4).unwrap_err();
            assert_eq!(error.path, "config.steps[4].settings");
            assert_eq!(error.message, "step settings do not match the supported Rust schema");
            config.settings.remove(key);
        }
    }

    #[test]
    fn rejects_settings_instead_of_ignoring_them() {
        let mut configured = step("minify");
        configured
            .settings
            .insert("unexpected".to_owned(), Value::from(true));
        let err = build_pipeline(&config(vec![configured]))
            .err()
            .expect("settings must fail");
        assert_eq!(err.path, "config.steps[0].settings");
        assert!(err.message.contains("does not accept settings"));
    }

    #[test]
    fn accepts_lua51_for_compatible_steps() {
        let mut rename = step("rename");
        rename
            .settings
            .insert("nameGenerator".to_owned(), Value::from("Mangled"));
        let pipeline = build_pipeline(&PipelineConfig {
            target: Target::Lua51,
            seed: 1,
            steps: vec![rename, step("wrap_in_function"), step("minify")],
            step_seed_indices: None,
        })
        .unwrap();
        assert_eq!(
            pipeline.iter().map(|pass| pass.name()).collect::<Vec<_>>(),
            ["rename", "wrap_in_function", "minify"]
        );

        let mut mba = step("mba");
        mba.settings
            .insert("threshold".to_owned(), Value::from(0.5));
        let pipeline = build_pipeline(&PipelineConfig {
            target: Target::Lua51,
            seed: 1,
            steps: vec![mba],
            step_seed_indices: None,
        })
        .unwrap();
        assert_eq!(pipeline[0].name(), "mba");
    }

    #[test]
    fn accepts_lua51_bytecode_vm_after_portable_runtime_lowering() {
        let mut vm = step("bytecode_vm");
        vm.settings
            .insert("decoyBlockCount".to_owned(), Value::from(0));
        vm.settings
            .insert("poisonDecoys".to_owned(), Value::from(false));
        vm.settings
            .insert("stateChaining".to_owned(), Value::from(true));
        vm.settings
            .insert("dispatchLanes".to_owned(), Value::from(3));
        vm.settings
            .insert("sparseUpvalues".to_owned(), Value::from(true));
        vm.settings
            .insert("antiEmulation".to_owned(), Value::from(false));
        vm.settings
            .insert("revocationKey".to_owned(), Value::from(""));
        vm.settings
            .insert("revocationSinkKey".to_owned(), Value::from(""));
        let pipeline = build_pipeline(&PipelineConfig {
            target: Target::Lua51,
            seed: 1,
            steps: vec![vm],
            step_seed_indices: None,
        })
        .unwrap();
        assert_eq!(pipeline[0].name(), "bytecode_vm");
    }

    #[test]
    fn rejects_unknown_steps() {
        let err = build_pipeline(&config(vec![step("typo")]))
            .err()
            .expect("unknown step must fail");
        assert_eq!(err.path, "config.steps[0].name");
    }

    #[test]
    fn maps_every_anti_executor_setting() {
        let mut settings = BTreeMap::new();
        settings.insert("strength".to_owned(), Value::from("low"));
        settings.insert("kickReason".to_owned(), Value::from("bye"));
        settings.insert("heartbeat".to_owned(), Value::from(true));
        settings.insert("compatibilityMode".to_owned(), Value::from(true));
        settings.insert("instrumentationGuard".to_owned(), Value::from(false));
        settings.insert("httpSpyGuard".to_owned(), Value::from(true));
        settings.insert("cleanupKey".to_owned(), Value::from("clean"));
        settings.insert("revocationKey".to_owned(), Value::from("revoke"));
        settings.insert("revocationSinkKey".to_owned(), Value::from("sink"));
        settings.insert("prebootHookGuard".to_owned(), Value::from(true));
        settings.insert("dumpGuard".to_owned(), Value::from(false));
        settings.insert("httpExfilGuard".to_owned(), Value::from(true));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "anti_executor".to_owned(),
            settings,
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "anti_executor");
    }

    #[test]
    fn absent_tamper_settings_enable_the_detections_with_the_http_guard() {
        // Requests for default builds carry no tamper keys, so engines that
        // predate them can still read the request.
        let render = |overrides: &[(&str, bool)]| {
            let mut settings = BTreeMap::new();
            settings.insert("strength".to_owned(), Value::from("high"));
            settings.insert("kickReason".to_owned(), Value::from(""));
            settings.insert("heartbeat".to_owned(), Value::from(false));
            settings.insert("compatibilityMode".to_owned(), Value::from(false));
            settings.insert("instrumentationGuard".to_owned(), Value::from(false));
            settings.insert("httpSpyGuard".to_owned(), Value::from(true));
            settings.insert("cleanupKey".to_owned(), Value::from(""));
            settings.insert("revocationKey".to_owned(), Value::from(""));
            settings.insert("revocationSinkKey".to_owned(), Value::from(""));
            for (key, value) in overrides {
                settings.insert((*key).to_owned(), Value::from(*value));
            }
            std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn(move || {
                    let pipeline = build_pipeline(&config(vec![StepConfig {
                        name: "anti_executor".to_owned(),
                        settings,
                    }]))
                    .unwrap();
                    luaris_ast::print(&pipeline[0].apply(luaris_ast::parse("return 1\n").unwrap()))
                })
                .unwrap()
                .join()
                .unwrap()
        };
        // Every guard now takes the reporter, so compare whole guards instead
        // of looking for its bridge key.
        let keys = ["prebootHookGuard", "dumpGuard", "httpExfilGuard"];
        let enabled = render(&keys.map(|key| (key, true)));
        assert_eq!(render(&[]), enabled);
        assert_ne!(render(&keys.map(|key| (key, false))), enabled);
    }

    #[test]
    fn tamper_detections_require_the_http_spy_guard() {
        for key in ["prebootHookGuard", "dumpGuard", "httpExfilGuard"] {
            let mut request = full_security_request();
            request.build.cleanup_key = None;
            let anti = anti_executor_step(&mut request);
            anti.settings
                .insert("instrumentationGuard".to_owned(), Value::from(true));
            anti.settings
                .insert("httpSpyGuard".to_owned(), Value::from(false));
            anti.settings
                .insert("cleanupKey".to_owned(), Value::from(""));
            assert!(validate_request(&request).is_ok(), "{key}: baseline");
            anti_executor_step(&mut request)
                .settings
                .insert(key.to_owned(), Value::from(true));
            let error = validate_request(&request).unwrap_err();
            assert!(error.path.ends_with(&format!(".{key}")), "{key}: {}", error.path);
        }
    }

    #[test]
    fn brackets_omit_with_both_peephole_phases_and_restore_last() {
        let mut pre = step("peephole_optimize");
        pre.settings.insert("phase".to_owned(), Value::from("pre"));
        let mut post = step("peephole_optimize");
        post.settings
            .insert("phase".to_owned(), Value::from("post"));
        let pipeline = build_pipeline(&config(vec![
            step("omit_regions"),
            pre,
            step("wrap_in_function"),
            post,
            step("minify"),
        ]))
        .unwrap();
        let names: Vec<_> = pipeline.iter().map(|pass| pass.name()).collect();
        assert_eq!(
            names,
            [
                "omit_regions",
                "peephole_optimize",
                "wrap_in_function",
                "peephole_optimize",
                "minify",
                "restore_omit_regions"
            ]
        );
    }

    #[test]
    fn rejects_unpaired_or_misordered_omit_pipeline() {
        let err = build_pipeline(&config(vec![step("omit_regions"), step("minify")]))
            .err()
            .expect("unpaired omit must fail");
        assert_eq!(err.path, "config.steps");

        let err = build_pipeline(&config(vec![step("minify"), step("omit_regions")]))
            .err()
            .expect("late omit must fail");
        assert_eq!(err.path, "config.steps[1].name");
    }

    #[test]
    fn maps_control_flow_settings_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("threshold".to_owned(), Value::from(0.25));
        settings.insert("minRunLength".to_owned(), Value::from(2));
        settings.insert("maxRunLength".to_owned(), Value::from(24));
        settings.insert("opaquePredicates".to_owned(), Value::from(false));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "control_flow_flatten".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "control_flow_flatten");

        settings.insert("maxRunLength".to_owned(), Value::from(25));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "control_flow_flatten".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid control-flow range must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_numbers_settings_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("threshold".to_owned(), Value::from(1.0));
        settings.insert("internalThreshold".to_owned(), Value::from(0.8));
        settings.insert("hoist".to_owned(), Value::from(false));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "numbers_to_expressions".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "numbers_to_expressions");

        settings.insert("internalThreshold".to_owned(), Value::from(0.81));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "numbers_to_expressions".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid internal threshold must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_mba_threshold_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("threshold".to_owned(), Value::from(1.0));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "mba".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "mba");

        settings.insert("threshold".to_owned(), Value::from(1.01));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "mba".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid mba threshold must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_bytecode_vm_settings_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("decoyBlockCount".to_owned(), Value::from(64));
        settings.insert("poisonDecoys".to_owned(), Value::from(true));
        settings.insert("stateChaining".to_owned(), Value::from(true));
        settings.insert("dispatchLanes".to_owned(), Value::from(4));
        settings.insert("sparseUpvalues".to_owned(), Value::from(true));
        settings.insert("antiEmulation".to_owned(), Value::from(true));
        settings.insert("revocationKey".to_owned(), Value::from("revoke"));
        settings.insert("revocationSinkKey".to_owned(), Value::from("sink"));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "bytecode_vm".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "bytecode_vm");
        let protected_settings = settings.clone();
        let protected = std::thread::Builder::new()
            .name("luaris-config-bytecode-vm-test".to_owned())
            .stack_size(64 * 1024 * 1024)
            .spawn(move || {
                let pipeline = build_pipeline(&config(vec![StepConfig {
                    name: "bytecode_vm".to_owned(),
                    settings: protected_settings,
                }]))
                .unwrap();
                let refs: Vec<&dyn Transform> = pipeline.iter().map(|pass| pass.as_ref()).collect();
                luaris_ast::run("print('mapped')", &refs).unwrap()
            })
            .expect("spawn large-stack VM mapping test")
            .join()
            .expect("VM mapping test must not panic");
        assert!(
            protected.contains("LUARIS_VM_INSTRUCTION"),
            "antiEmulation must select the authenticated Maximum VM runtime"
        );

        settings.insert("decoyBlockCount".to_owned(), Value::from(65));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "bytecode_vm".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid VM decoy count must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_all_public_name_generators_and_rejects_unknown_values() {
        for value in ["MangledShuffled", "Mangled", "Confuse", "Number", "Il"] {
            let mut rename = step("rename");
            rename
                .settings
                .insert("nameGenerator".to_owned(), Value::from(value));
            let pipeline = build_pipeline(&config(vec![rename])).unwrap();
            assert_eq!(pipeline[0].name(), "rename");
        }

        let mut rename = step("rename");
        rename
            .settings
            .insert("nameGenerator".to_owned(), Value::from("unknown"));
        let err = build_pipeline(&config(vec![rename]))
            .err()
            .expect("unknown generator must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_split_string_settings_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("threshold".to_owned(), Value::from(0.5));
        settings.insert("minLength".to_owned(), Value::from(1));
        settings.insert("maxLength".to_owned(), Value::from(128));
        settings.insert("concatenationType".to_owned(), Value::from("custom"));
        settings.insert("customFunctionType".to_owned(), Value::from("local"));
        settings.insert("customLocalFunctionsCount".to_owned(), Value::from(8));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "split_strings".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "split_strings");

        settings.insert("maxLength".to_owned(), Value::from(129));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "split_strings".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid split range must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_constant_array_settings_and_rejects_invalid_boundaries() {
        let mut settings = BTreeMap::new();
        settings.insert("threshold".to_owned(), Value::from(0.5));
        settings.insert("stringsOnly".to_owned(), Value::from(false));
        settings.insert("shuffle".to_owned(), Value::from(true));
        settings.insert("rotate".to_owned(), Value::from(true));
        settings.insert("localWrapperThreshold".to_owned(), Value::from(0.25));
        settings.insert("localWrapperCount".to_owned(), Value::from(8));
        settings.insert("localWrapperArgCount".to_owned(), Value::from(64));
        settings.insert("maxWrapperOffset".to_owned(), Value::from(65_535));
        settings.insert("encoding".to_owned(), Value::from("base64"));
        let pipeline = build_pipeline(&config(vec![StepConfig {
            name: "constant_array".to_owned(),
            settings: settings.clone(),
        }]))
        .unwrap();
        assert_eq!(pipeline[0].name(), "constant_array");

        settings.insert("localWrapperArgCount".to_owned(), Value::from(0));
        let err = build_pipeline(&config(vec![StepConfig {
            name: "constant_array".to_owned(),
            settings,
        }]))
        .err()
        .expect("invalid constant-array range must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    #[test]
    fn maps_every_proxify_literal_type_and_rejects_unknown_values() {
        for value in ["dictionary", "number", "string", "any"] {
            let mut proxify = step("proxify_locals");
            proxify
                .settings
                .insert("literalType".to_owned(), Value::from(value));
            let pipeline = build_pipeline(&config(vec![proxify])).unwrap();
            assert_eq!(pipeline[0].name(), "proxify_locals");
        }

        let mut proxify = step("proxify_locals");
        proxify
            .settings
            .insert("literalType".to_owned(), Value::from("unknown"));
        let err = build_pipeline(&config(vec![proxify]))
            .err()
            .expect("unknown literal type must fail");
        assert_eq!(err.path, "config.steps[0].settings");
    }

    fn build_config() -> BuildConfig {
        BuildConfig {
            entry_wrapper: Some(EntryWrapper::Method),
            output_mode: OutputMode::Full,
            source_optimization: SourceOptimizationMode::Off,
            auto_jit_macros: false,
            auto_inline_small_helpers: false,
            key_id: "key".to_owned(),
            build_id: "build".to_owned(),
            enable_checksum: true,
            hardcode_globals: false,
            static_environment: false,
            optimization_level: 2,
            gc_fixes: false,
            vm_compression: false,
            disable_line_information: false,
            use_debug_library: false,
            fragment_long_strings: false,
            swizzle_lookups: false,
            silent_launch: false,
            branding: true,
            external_compatibility: false,
            guard_environment: false,
            anti_executor_strength: BuildStrength::High,
            cleanup_key: None,
            needs_bit32: false,
            bloat: false,
            bloat_density: BuildBloatDensity::High,
            bloat_profile: BuildBloatProfile::Mixed,
            decoy_facade: false,
            counter_analysis: false,
            loader_layers: 0,
            allow_luau_underscores: false,
            anti_format: false,
            dialect: Dialect::Standard,
            lua51_source: false,
            static_module: false,
            lua_lexical_env: false,
        }
    }

    fn full_security_request() -> JsonRequest {
        serde_json::from_value(serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "source": "return 1",
            "config": {
                "target": "LuaU",
                "seed": "42",
                "steps": [
                    {
                        "name": "anti_tamper",
                        "settings": { "runtimeGuard": true, "useDebug": false }
                    },
                    {
                        "name": "anti_executor",
                        "settings": {
                            "strength": "high",
                            "kickReason": "integrity",
                            "heartbeat": false,
                            "compatibilityMode": false,
                            "instrumentationGuard": false,
                            "httpSpyGuard": true,
                            "cleanupKey": "__cleanup",
                            "revocationKey": "",
                            "revocationSinkKey": ""
                        }
                    }
                ]
            },
            "build": {
                "outputMode": "full",
                "sourceOptimization": "off",
                "autoJitMacros": false,
                "autoInlineSmallHelpers": false,
                "keyId": "key",
                "buildId": "build",
                "enableChecksum": true,
                "hardcodeGlobals": false,
                "fragmentLongStrings": false,
                "swizzleLookups": false,
                "silentLaunch": true,
                "branding": false,
                "externalCompatibility": false,
                "guardEnvironment": true,
                "antiExecutorStrength": "high",
                "cleanupKey": "__cleanup",
                "needsBit32": false,
                "bloat": false,
                "bloatDensity": "high",
                "bloatProfile": "mixed",
                "decoyFacade": false,
                "loaderLayers": 0,
                "allowLuauUnderscores": false
            }
        }))
        .expect("security request fixture must deserialize")
    }

    fn anti_executor_step(request: &mut JsonRequest) -> &mut StepConfig {
        request
            .config
            .steps
            .iter_mut()
            .find(|step| step.name == "anti_executor")
            .expect("security fixture must contain anti_executor")
    }

    fn vm_step(revocation_key: &str, revocation_sink_key: &str) -> StepConfig {
        let mut settings = BTreeMap::new();
        settings.insert("decoyBlockCount".to_owned(), Value::from(0));
        settings.insert("poisonDecoys".to_owned(), Value::from(false));
        settings.insert("stateChaining".to_owned(), Value::from(true));
        settings.insert("dispatchLanes".to_owned(), Value::from(3));
        settings.insert("sparseUpvalues".to_owned(), Value::from(true));
        settings.insert("antiEmulation".to_owned(), Value::from(false));
        settings.insert("revocationKey".to_owned(), Value::from(revocation_key));
        settings.insert(
            "revocationSinkKey".to_owned(),
            Value::from(revocation_sink_key),
        );
        StepConfig {
            name: "bytecode_vm".to_owned(),
            settings,
        }
    }

    #[test]
    fn full_build_security_metadata_must_remain_cross_field_consistent() {
        assert!(validate_request(&full_security_request()).is_ok());

        let mut optimize_with_steps = full_security_request();
        optimize_with_steps.build.output_mode = OutputMode::Optimize;
        assert_eq!(
            validate_request(&optimize_with_steps).unwrap_err().path,
            "config.steps"
        );

        let mut too_many_steps = full_security_request();
        too_many_steps.config.steps = (0..=MAX_STEPS).map(|_| step("minify")).collect();
        assert_eq!(
            validate_request(&too_many_steps).unwrap_err().path,
            "config.steps"
        );

        let mut mismatch = full_security_request();
        mismatch.build.cleanup_key = Some("__other".to_owned());
        assert_eq!(
            validate_request(&mismatch).unwrap_err().path,
            "build.cleanupKey"
        );

        let mut mismatch = full_security_request();
        mismatch.build.anti_executor_strength = BuildStrength::Low;
        assert_eq!(
            validate_request(&mismatch).unwrap_err().path,
            "build.antiExecutorStrength"
        );

        let mut mismatch = full_security_request();
        mismatch.build.external_compatibility = true;
        assert_eq!(
            validate_request(&mismatch).unwrap_err().path,
            "build.externalCompatibility"
        );

        let mut mismatch = full_security_request();
        mismatch.build.guard_environment = false;
        assert_eq!(
            validate_request(&mismatch).unwrap_err().path,
            "build.guardEnvironment"
        );

        let mut missing_tamper = full_security_request();
        missing_tamper
            .config
            .steps
            .retain(|step| step.name != "anti_tamper");
        assert!(validate_request(&missing_tamper)
            .unwrap_err()
            .path
            .ends_with(".httpSpyGuard"));

        let mut no_op = full_security_request();
        no_op.build.guard_environment = false;
        no_op.build.cleanup_key = None;
        let anti = anti_executor_step(&mut no_op);
        anti.settings
            .insert("httpSpyGuard".to_owned(), Value::from(false));
        anti.settings
            .insert("cleanupKey".to_owned(), Value::from(""));
        assert!(validate_request(&no_op)
            .unwrap_err()
            .path
            .ends_with(".instrumentationGuard"));

        let mut oversized_reason = full_security_request();
        anti_executor_step(&mut oversized_reason).settings.insert(
            "kickReason".to_owned(),
            Value::from("x".repeat(MAX_KICK_REASON_BYTES + 1)),
        );
        assert!(validate_request(&oversized_reason)
            .unwrap_err()
            .path
            .ends_with(".kickReason"));
    }

    #[test]
    fn native_vm_cannot_disagree_with_requested_static_and_line_options() {
        let mut request = full_security_request();
        request.config.steps.push(vm_step("", ""));
        request.build.disable_line_information = true;
        assert_eq!(validate_request(&request).unwrap_err().path, "build.disableLineInformation");
        request.config.steps.last_mut().unwrap().settings.insert("errorHandling".to_owned(), Value::Bool(false));
        assert!(validate_request(&request).is_ok());
        request.config.steps.last_mut().unwrap().settings.insert("staticEnvironment".to_owned(), Value::Bool(true));
        assert_eq!(validate_request(&request).unwrap_err().path, "build.staticEnvironment");
    }

    #[test]
    fn full_build_vm_revocation_requires_matching_anti_executor_bridge() {
        let mut valid = full_security_request();
        {
            let anti = anti_executor_step(&mut valid);
            anti.settings
                .insert("revocationKey".to_owned(), Value::from("__revoke"));
            anti.settings
                .insert("revocationSinkKey".to_owned(), Value::from("__sink"));
        }
        valid.config.steps.insert(1, vm_step("__revoke", "__sink"));
        assert!(validate_request(&valid).is_ok());

        let mut mismatch = full_security_request();
        {
            let anti = anti_executor_step(&mut mismatch);
            anti.settings
                .insert("revocationKey".to_owned(), Value::from("__revoke"));
            anti.settings
                .insert("revocationSinkKey".to_owned(), Value::from("__sink"));
        }
        mismatch
            .config
            .steps
            .insert(1, vm_step("__different", "__sink"));
        let error = validate_request(&mismatch).unwrap_err();
        assert!(error.path.ends_with(".revocationKey"));
        assert!(error.message.contains("must match"));
    }

    #[test]
    fn validates_native_build_boundaries_fail_closed() {
        let mut build = build_config();
        assert!(validate_build(&build, Target::Luau).is_ok());

        build.loader_layers = 4;
        assert_eq!(
            validate_build(&build, Target::Luau).unwrap_err().path,
            "build.loaderLayers"
        );
        build.loader_layers = 0;
        build.key_id.clear();
        assert_eq!(
            validate_build(&build, Target::Luau).unwrap_err().path,
            "build.keyId"
        );
    }

    #[test]
    fn rejects_luau_only_outer_features_for_lua51() {
        let mut build = build_config();
        build.allow_luau_underscores = true;
        assert_eq!(
            validate_build(&build, Target::Lua51).unwrap_err().path,
            "build.allowLuauUnderscores"
        );
        build.allow_luau_underscores = false;
        build.guard_environment = true;
        assert_eq!(
            validate_build(&build, Target::Lua51).unwrap_err().path,
            "build.guardEnvironment"
        );
    }

    #[test]
    fn json_protocol_requires_every_native_build_field_and_rejects_unknowns() {
        let valid = serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "source": "return 1",
            "config": { "target": "LuaU", "seed": "42", "steps": [] },
            "build": {
                "outputMode": "full",
                "sourceOptimization": "off",
                "autoJitMacros": false,
                "autoInlineSmallHelpers": false,
                "keyId": "key",
                "buildId": "build",
                "enableChecksum": true,
                "hardcodeGlobals": false,
                "fragmentLongStrings": false,
                "swizzleLookups": false,
                "silentLaunch": false,
                "branding": true,
                "externalCompatibility": false,
                "guardEnvironment": false,
                "antiExecutorStrength": "high",
                "cleanupKey": null,
                "needsBit32": false,
                "bloat": false,
                "bloatDensity": "high",
                "bloatProfile": "mixed",
                "decoyFacade": false,
                "loaderLayers": 0,
                "allowLuauUnderscores": false
            }
        });
        assert!(serde_json::from_value::<JsonRequest>(valid.clone()).is_ok());

        let mut missing = valid.clone();
        missing["build"].as_object_mut().unwrap().remove("branding");
        assert!(serde_json::from_value::<JsonRequest>(missing).is_err());

        let mut unknown = valid;
        unknown["build"]["legacyLuaEmitter"] = Value::from(true);
        assert!(serde_json::from_value::<JsonRequest>(unknown).is_err());
    }

    #[test]
    fn json_protocol_rejects_unknown_native_modes() {
        let json = serde_json::json!({
            "protocolVersion": PROTOCOL_VERSION,
            "source": "return 1",
            "config": { "target": "LuaU", "seed": "42", "steps": [] },
            "build": {
                "outputMode": "legacy",
                "sourceOptimization": "aggressive",
                "autoJitMacros": false,
                "autoInlineSmallHelpers": false,
                "keyId": "key",
                "buildId": "build",
                "enableChecksum": true,
                "hardcodeGlobals": false,
                "fragmentLongStrings": false,
                "swizzleLookups": false,
                "silentLaunch": false,
                "branding": true,
                "externalCompatibility": false,
                "guardEnvironment": false,
                "antiExecutorStrength": "high",
                "cleanupKey": null,
                "needsBit32": false,
                "bloat": false,
                "bloatDensity": "high",
                "bloatProfile": "mixed",
                "decoyFacade": false,
                "loaderLayers": 0,
                "allowLuauUnderscores": false
            }
        });
        assert!(serde_json::from_value::<JsonRequest>(json).is_err());
    }
}
