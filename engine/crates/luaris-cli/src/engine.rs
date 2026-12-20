//! Native end-to-end build orchestration.
//!
//! The TypeScript service owns request planning, admission control and budget
//! retries. Once a plan crosses the JSON boundary, every emitted Lua/Luau byte
//! is produced and validated here in Rust.

use std::{io::Write, time::Instant};

use luaris_ast::Transform;
use luaris_passes::{
    anti_beautify::{anti_beautify_lua, AntiBeautifyOptions},
    branding::prepend_luaris_output_header,
    build_prologue::{prepend_build_prologue, BuildPrologueOptions},
    compat_layers::{apply_compat_layers, CompatLayersConfig},
    decoy_facade::{append_decoy_comments, build_decoy_facade, DecoyFacadeOptions},
    macros::{apply_macros_with_warnings, MacroOptions},
    multi_loader::{wrap_in_loader_chain, wrap_packed_in_loader_chain, MultiLoaderOptions},
    payload_pack::{pack_payload, PayloadPackOptions},
    post_bloat::{build_bloat, BloatDensity, BloatProfile, PostBloatOptions},
    runtime_attestation::{
        prepend_runtime_attestation, AttestationStrength, RuntimeAttestationOptions, RuntimeTarget,
    },
    source_optimization::{
        optimize_source, SourceOptimizationMode as NativeSourceOptimizationMode,
        SourceOptimizationOptions,
    },
    swizzle_lookups::swizzle_lookups,
    wrap::{Lua51Wrapper, WrapInCallableTable, WrapInTable},
};
use full_moon::ast::LuaVersion;
use full_moon::tokenizer::{Lexer, LexerResult};
use serde::Serialize;

use crate::config::{
    self, BuildBloatDensity, BuildBloatProfile, BuildConfig, BuildStrength, JsonRequest,
    EntryWrapper, OutputMode, SourceOptimizationMode, Target,
};

const OUTER_SHELL_SKIP_BYTES: usize = config::MAX_SOURCE_BYTES;
const OUTER_PACK_SEED_MASK: u64 = 0x5bd1_e995;
const NUMBER_OBFUSCATION_SEED_MASK: u32 = 0xA17B_9C5D;

#[derive(Debug)]
pub struct BuildError {
    pub code: &'static str,
    pub message: String,
    pub path: Option<String>,
}

impl BuildError {
    fn new(code: &'static str, message: impl Into<String>, path: Option<&str>) -> Self {
        Self {
            code,
            message: message.into(),
            path: path.map(str::to_owned),
        }
    }

    fn stage_parse(stage: &'static str, errors: &[full_moon::Error]) -> Self {
        // Parser Display implementations quote customer tokens; persisted
        // diagnostics must retain positions and categories without source bytes.
        let detail = errors.first().map(|error| {
            use full_moon::{Error, tokenizer::TokenizerErrorType};
            let reason = match error {
                Error::AstError(_) => "unexpected token",
                Error::TokenizerError(error) => match error.error() {
                    TokenizerErrorType::UnclosedComment => "unclosed comment",
                    TokenizerErrorType::UnclosedString => "unclosed string",
                    TokenizerErrorType::InvalidNumber => "invalid number",
                    _ => "unexpected character or symbol",
                },
            };
            let (position, _) = error.range();
            format!("syntax error at line {}, column {}: {reason}", position.line(), position.character())
        });
        let message = match detail {
            Some(detail) => format!(
                "{stage} could not parse Luau: {detail} ({} error(s))",
                errors.len()
            ),
            None => format!("{stage} could not parse Luau: syntax error ({} error(s))", errors.len()),
        };
        Self::new("parse_error", message, Some("source"))
    }

    fn generation(path: &'static str, message: impl Into<String>) -> Self {
        Self::new("generation_error", message, Some(path))
    }
}

impl From<config::ConfigError> for BuildError {
    fn from(value: config::ConfigError) -> Self {
        let code = match value.path.as_str() {
            "protocolVersion" => "protocol_mismatch",
            "source" => "source_too_large",
            _ => "unsupported_config",
        };
        Self::new(code, value.message, Some(&value.path))
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeBuildOutcome {
    pub output: String,
    pub metrics: BuildMetrics,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildMetrics {
    pub input_bytes: usize,
    pub pre_bytes: usize,
    pub core_bytes: usize,
    pub output_bytes: usize,
    pub stage_ms: StageMetrics,
    pub completed_core_passes: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped_core_passes: Vec<&'static str>,
    pub startup_vm_families: Vec<String>,
    pub applied_compat_flags: Vec<String>,
    pub hardcoded_global_count: usize,
    pub payload_pack_count: usize,
    pub loader_layers: u8,
    pub loader_packed: bool,
    pub loader_codec: String,
    pub loader_raw_bytes: usize,
    pub loader_compressed_bytes: usize,
    pub loader_encoded_bytes: usize,
    pub loader_tokenized: bool,
    pub loader_number_packed: bool,
    pub bloat_bytes: usize,
    pub decoy_facade_bytes: usize,
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StageMetrics {
    pub pre: f64,
    pub core: f64,
    pub post: f64,
}

struct PostMetrics {
    payload_pack_count: usize,
    size_optimized: bool,
    loader_packed: bool,
    loader_codec: String,
    loader_raw_bytes: usize,
    loader_compressed_bytes: usize,
    loader_encoded_bytes: usize,
    loader_tokenized: bool,
    loader_number_packed: bool,
    bloat_bytes: usize,
    decoy_facade_bytes: usize,
}

impl Default for PostMetrics {
    fn default() -> Self {
        Self {
            payload_pack_count: 0,
            size_optimized: false,
            loader_packed: false,
            loader_codec: "none".to_owned(),
            loader_raw_bytes: 0,
            loader_compressed_bytes: 0,
            loader_encoded_bytes: 0,
            loader_tokenized: false,
            loader_number_packed: false,
            bloat_bytes: 0,
            decoy_facade_bytes: 0,
        }
    }
}

struct PreOutcome {
    source: String,
    applied_compat_flags: Vec<String>,
    hardcoded_global_count: usize,
    gc_finalizers: usize,
    warnings: Vec<String>,
    loader_key: Option<std::sync::Arc<luaris_passes::loader_guard::LoaderKey>>,
    embeds_vendored_crypto: bool,
}

/// Execute one complete, validated native build.
pub fn run_native_build(request: &JsonRequest) -> Result<NativeBuildOutcome, BuildError> {
    config::validate_request(request)?;
    let progress_enabled = std::env::var_os("LUARIS_STAGE_PROGRESS").is_some();
    let stage = |name: &str, elapsed: Option<f64>| {
        if progress_enabled {
            let mut output = std::io::stderr().lock();
            let _ = match elapsed {
                Some(ms) => writeln!(output, "LUARIS_STAGE {name} done {}", ms.round() as u64),
                None => writeln!(output, "LUARIS_STAGE {name} start"),
            };
        }
    };
    let _provenance = luaris_ast::provenance::build_scope_with_environment(&request.source, request.build.lua_lexical_env);
    let _source_map = luaris_ast::source_map::Scope::enter(&request.source);
    let input_bytes = request.source.len();

    if request.build.output_mode == OutputMode::Optimize {
        stage("macros", None);
        let outcome = run_optimize_only(request, input_bytes)?;
        stage("macros", Some(outcome.metrics.stage_ms.pre));
        return Ok(outcome);
    }

    // Validate and construct the complete pass plan before touching customer
    // source. Unsupported settings must fail closed without spending time in
    // optimization, macro expansion, or compatibility preprocessing first.
    let (passes, core_warnings) = config::build_pipeline_with_loader_key(&request.config, None, request.build.lua51_source)?;

    stage("macros", None);
    let pre_start = Instant::now();
    let pre = run_pre(request)?;
    enforce_output_limit(&pre.source, "native pre-transform output")?;
    let pre_ms = elapsed_ms(pre_start);
    stage("macros", Some(pre_ms));

    let (passes, core_warnings) = if pre.loader_key.is_some() {
        config::build_pipeline_with_loader_key(&request.config, pre.loader_key.clone(), request.build.lua51_source)?
    } else {
        (passes, core_warnings)
    };

    stage("core", None);
    let core_start = Instant::now();
    let counter_analysis = luaris_passes::counter_analysis::CounterAnalysis { seed: request.config.seed };
    let mut refs: Vec<&dyn Transform> = passes.iter().map(|pass| pass.as_ref()).collect();
    if request.build.output_mode == OutputMode::Full && request.build.counter_analysis
        && std::env::var("LUARIS_COUNTER_ANALYSIS").as_deref() != Ok("0") {
        refs.insert(0, &counter_analysis);
    }
    use luaris_passes::bytecode_vm::take_startup_families;
    take_startup_families();
    let core = run_checked_core(
        &pre.source,
        &refs,
        request.config.target == Target::Lua51,
        "the Rust core",
    )?;
    let startup_vm_families = take_startup_families().iter()
        .map(|family| format!("{family:?}").to_ascii_lowercase()).collect();
    enforce_output_limit(&core, "native core output")?;
    let pre_bytes = pre.source.len();
    drop(pre.source);
    let core_bytes = core.len();
    let core_ms = elapsed_ms(core_start);
    stage("core", Some(core_ms));

    let mut warnings = pre.warnings;
    warnings.extend(luaris_passes::source_diagnostics::literal_load_warnings(
        &request.source,
    ));
    // Drain warnings emitted by runtime passes during the core run (e.g. an omit
    // region that could not be left native and was virtualized instead).
    if let Ok(mut sink) = core_warnings.lock() {
        warnings.append(&mut sink);
    }
    if request.build.gc_fixes && luaris_ast::provenance::restored_gc_finalizers() != pre.gc_finalizers {
        return Err(BuildError::new("unsupported_finalizer", "A native callback could not be preserved safely; rewrite the finalizer as a non-nested anonymous function with supported captures or disable GC Fixes", Some("build.gcFixes")));
    }
    let (mut output, post, post_ms) = match request.build.output_mode {
        OutputMode::Full => {
            stage("wrap", None);
            let post_start = Instant::now();
            let (output, metrics) = run_post(core, request, &mut warnings)?;
            (output, metrics, elapsed_ms(post_start))
        }
        OutputMode::Core => (core, PostMetrics::default(), 0.0),
        OutputMode::Optimize => unreachable!("optimize mode returns before the core pipeline"),
    };
    // Preserve attribution outside all packing/minification layers, for builds
    // that actually carry the vendored crypto runtime. Matching the letters ENC
    // in the source added this header to unrelated scripts.
    if pre.embeds_vendored_crypto {
        output = format!("--[=[\n{}\n]=]\n{}", include_str!("../../luaris-passes/src/crypto_vendor/LICENSE.md"), output);
    }
    enforce_output_limit(&output, "native final output")?;
    validate_generated_shell(&output)?;
    if request.build.output_mode == OutputMode::Full {
        stage("wrap", Some(post_ms));
    }
    Ok(NativeBuildOutcome {
        metrics: BuildMetrics {
            input_bytes,
            pre_bytes,
            core_bytes,
            output_bytes: output.len(),
            stage_ms: StageMetrics {
                pre: pre_ms,
                core: core_ms,
                post: post_ms,
            },
            completed_core_passes: refs.iter().filter(|pass| pass.skipped_reason().is_none()).map(|pass| pass.name()).collect(),
            skipped_core_passes: refs.iter().filter_map(|pass| pass.skipped_reason()).collect(),
            startup_vm_families,
            applied_compat_flags: pre.applied_compat_flags,
            hardcoded_global_count: pre.hardcoded_global_count,
            payload_pack_count: post.payload_pack_count,
            loader_layers: match request.build.output_mode {
                OutputMode::Full => request.build.loader_layers,
                OutputMode::Core | OutputMode::Optimize => 0,
            },
            loader_packed: post.loader_packed,
            loader_codec: post.loader_codec,
            loader_raw_bytes: post.loader_raw_bytes,
            loader_compressed_bytes: post.loader_compressed_bytes,
            loader_encoded_bytes: post.loader_encoded_bytes,
            loader_tokenized: post.loader_tokenized,
            loader_number_packed: post.loader_number_packed,
            bloat_bytes: post.bloat_bytes,
            decoy_facade_bytes: post.decoy_facade_bytes,
        },
        output,
        warnings,
    })
}

fn optimize(
    request: &JsonRequest,
) -> Result<luaris_passes::source_optimization::SourceOptimizationOutcome, BuildError> {
    optimize_normalized(request, &normalized_source(request)?)
}

fn normalized_source(request: &JsonRequest) -> Result<String, BuildError> {
    // Normalize a non-standard dialect (GLua/Cfx) to standard Lua before anything
    // parses the source. This is the single choke point feeding pre-transform,
    // precheck extraction and the macro stage; standard dialect is an identity.
    let input = if request.config.target == Target::Lua51 {
        // Match the host's logical lines before mapping positions or parsing
        // comments, which can end at a bare carriage return in standard Lua.
        luaris_passes::dialect::normalize_line_endings(&request.source, true)
    } else {
        std::borrow::Cow::Borrowed(request.source.as_str())
    };
    let input = input.strip_prefix('\u{feff}').unwrap_or(&input);
    let normalized = luaris_passes::dialect::normalize_with_locations(input, request.build.dialect.to_pass());
    let normalized_source = normalized.source.as_str();
    let ast=luaris_ast::parse(normalized_source)
        .map_err(|errors|BuildError::stage_parse("the source normalization stage",&errors))?;
    let line_at = |offset| normalized.original_line(offset);
    // Only Luau output follows Luau's literal and escape rules. Lua targets run
    // on 5.1 to 5.5, which read them their own way, as do GLua and Cfx.
    let luau_source = request.config.target == Target::Luau
        && request.build.dialect == config::Dialect::Standard
        && !request.build.lua51_source;
    if luau_source && normalized_source.contains("\\u") {
        if let Some(offset) = luaris_passes::dialect::invalid_luau_unicode_escape(&ast) {
            let line = line_at(offset).unwrap_or(1);
            return Err(BuildError::new("parse_error", format!("invalid \\u{{...}} escape at line {line}: Luau accepts hexadecimal code points up to U+10FFFF"), Some("source")));
        }
    }
    let ast = if request.build.output_mode == OutputMode::Optimize {
        ast
    } else if request.build.disable_line_information {
        // Explicit line macros are values used by the program. Retain their
        // source positions even when the VM must omit runtime line maps.
        luaris_ast::source_map::mark_selected(ast, line_at, |token| {
            matches!(token.token_type(), full_moon::tokenizer::TokenType::Identifier { identifier }
                if matches!(identifier.as_str(), "LUARIS_LINE" | "LPH_LINE" | "MV_LINE" | "CIPHER_LINE" | "LRH_LINE"))
        })
    } else {
        luaris_ast::source_map::mark_mapped(ast, line_at)
    };
    let ast = if request.build.lua51_source {
        luaris_passes::dialect::normalize_lua51_short_strings(ast).map_err(|message| {
            BuildError::new("parse_error", message, Some("source"))
        })?
    } else {
        ast
    };
    let ast = if request.config.target == Target::Lua51 && request.build.output_mode != OutputMode::Optimize {
        luaris_passes::dialect::preserve_lua51_negative_zero(ast, request.build.lua51_source)
    } else {
        ast
    };
    let ast = if luau_source && ["0x", "0X", "0b", "0B"].iter().any(|prefix| normalized_source.contains(prefix)) {
        luaris_passes::dialect::saturate_luau_integer_literals(ast)
    } else {
        ast
    };
    let ast = if request.build.output_mode == OutputMode::Optimize {
        ast
    } else {
        luaris_passes::dialect::strip_type_functions(ast)
    };
    let ast = if request.config.target == Target::Luau
        && normalized_source.match_indices('\r').any(|(offset, _)| normalized_source.as_bytes().get(offset + 1) != Some(&b'\n'))
    {
        luaris_passes::dialect::preserve_luau_long_string_newlines(ast)
    } else {
        ast
    };
    let mut legacy_arg = false;
    if request.build.lua51_source && normalized_source.contains("arg") {
        luaris_passes::scope::for_each_token(&ast, |token| {
            legacy_arg |= matches!(token.token_type(), full_moon::tokenizer::TokenType::Identifier { identifier }
                if identifier.as_str() == "arg");
        });
    }
    let source = luaris_ast::print(&ast);
    let source = if request.build.output_mode == OutputMode::Optimize {
        source
    } else {
        match luaris_passes::macros::normalize_macro_aliases(&source)
            .map_err(|errors| BuildError::stage_parse("the macro alias stage", &errors))? {
            std::borrow::Cow::Borrowed(_) => source,
            std::borrow::Cow::Owned(rewritten) => rewritten,
        }
    };
    if legacy_arg {
        let ast = luaris_ast::parse(&source)
            .map_err(|errors| BuildError::stage_parse("the legacy argument stage", &errors))?;
        return Ok(luaris_ast::print(&luaris_passes::addvararg::make_legacy_args_explicit(ast)));
    }
    Ok(source)
}

fn lexical_environment<'a>(request: &JsonRequest, source: &'a str, include_root: bool) -> Result<std::borrow::Cow<'a, str>, BuildError> {
    if request.build.lua_lexical_env {
        luaris_passes::environment_scope::lower(source, include_root)
            .map_err(|errors| BuildError::stage_parse("the lexical environment stage", &errors))
    } else {
        Ok(std::borrow::Cow::Borrowed(source))
    }
}

fn lower_gotos(source: &str) -> Result<std::borrow::Cow<'_, str>, BuildError> {
    if !source.contains("goto") && !source.contains("::") {
        return Ok(std::borrow::Cow::Borrowed(source));
    }
    let ast=luaris_ast::parse(source)
        .map_err(|errors|BuildError::stage_parse("the goto lowering stage",&errors))?;
    let ast=luaris_passes::goto_lowering::lower(ast)
        .map_err(|error|BuildError::new("invalid_goto",error.to_string(),Some("source")))?;
    Ok(std::borrow::Cow::Owned(luaris_ast::print(&ast)))
}

fn optimize_normalized(
    request: &JsonRequest,
    source: &str,
) -> Result<luaris_passes::source_optimization::SourceOptimizationOutcome, BuildError> {
    let source=lower_gotos(source)?;
    Ok(optimize_source(
        &source,
        &SourceOptimizationOptions {
            mode: match request.build.source_optimization {
                SourceOptimizationMode::Off => NativeSourceOptimizationMode::Off,
                SourceOptimizationMode::Standard => NativeSourceOptimizationMode::Standard,
            },
            auto_jit_macros: request.build.auto_jit_macros,
            auto_inline_small_helpers: request.build.optimization_level == 3 || (request.build.optimization_level >= 2 && request.build.auto_inline_small_helpers),
        },
    ))
}

fn run_optimize_only(
    request: &JsonRequest,
    input_bytes: usize,
) -> Result<NativeBuildOutcome, BuildError> {
    let pre_start = Instant::now();
    let mut optimized = optimize(request)?;
    enforce_output_limit(&optimized.source, "native source-optimization output")?;
    let optimized_ast = luaris_ast::parse(&optimized.source).map_err(|errors| {
        BuildError::stage_parse("the native source-optimization stage", &errors)
    })?;
    if (request.build.lua51_source || request.build.lua_lexical_env) && optimized.source.contains("!luaris:kernel:") {
        optimized.source = luaris_ast::print_final_bounded(optimized_ast, config::MAX_OUTPUT_BYTES)
            .ok_or_else(|| output_limit_error("native source-optimization output"))?;
    }
    validate_host_compile(
        &optimized.source,
        request.config.target == Target::Lua51,
        "optimized source",
    )?;
    let pre_ms = elapsed_ms(pre_start);
    let output_bytes = optimized.source.len();
    let post = PostMetrics::default();
    Ok(NativeBuildOutcome {
        output: optimized.source,
        warnings: optimized.notes,
        metrics: BuildMetrics {
            input_bytes,
            pre_bytes: output_bytes,
            core_bytes: 0,
            output_bytes,
            stage_ms: StageMetrics {
                pre: pre_ms,
                core: 0.0,
                post: 0.0,
            },
            completed_core_passes: Vec::new(),
            skipped_core_passes: Vec::new(),
            startup_vm_families: Vec::new(),
            applied_compat_flags: Vec::new(),
            hardcoded_global_count: 0,
            payload_pack_count: post.payload_pack_count,
            loader_layers: 0,
            loader_packed: post.loader_packed,
            loader_codec: post.loader_codec,
            loader_raw_bytes: post.loader_raw_bytes,
            loader_compressed_bytes: post.loader_compressed_bytes,
            loader_encoded_bytes: post.loader_encoded_bytes,
            loader_tokenized: post.loader_tokenized,
            loader_number_packed: post.loader_number_packed,
            bloat_bytes: post.bloat_bytes,
            decoy_facade_bytes: post.decoy_facade_bytes,
        },
    })
}

/// Virtualize a standalone ENCRYPT sub-program. It uses the sub-program chain
/// (rename + bytecode VM + minify) rather than the full Maximum chain: the function
/// is already sealed under the runtime key, and the surrounding wrapper is
/// protected by the main build, so the sub-program only needs to decrypt to
/// *virtualized* (not plain) code. The heavier max battery would multiply output
/// size for no added value here.
fn protect_subprogram(macroed_source: &str, seed: u64, lua51: bool) -> Result<String, BuildError> {
    let passes = luaris_passes::subprogram_pipeline(seed, lua51);
    let refs = passes.iter().map(|pass| pass.as_ref()).collect::<Vec<_>>();
    run_checked_core(
        macroed_source,
        &refs,
        lua51,
        "the protected ENCRYPT function",
    )
}

struct RetireLiteralSources;

impl Transform for RetireLiteralSources {
    fn name(&self)->&'static str {"retire_literal_sources"}
    fn apply(&self,ast:luaris_ast::Ast)->luaris_ast::Ast {
        let bytes=luaris_ast::provenance::retire_literal_reconstructions();
        if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] retired literal source buffers: {bytes} bytes");}
        ast
    }
}

struct ReleaseIdlePages;

// Stable C API supplied by the CLI's existing mimalloc global allocator.
unsafe extern "C" {fn mi_collect(force:bool);}

impl Transform for ReleaseIdlePages {
    fn name(&self)->&'static str {"native_allocator_release"}
    fn apply(&self,ast:luaris_ast::Ast)->luaris_ast::Ast {
        // Collect only unused mimalloc pages; the live CST and buffers remain owned.
        unsafe {mi_collect(true);}
        ast
    }
}

fn run_checked_core(
    source: &str,
    passes: &[&dyn Transform],
    lua51: bool,
    stage: &'static str,
) -> Result<String, BuildError> {
    let result = std::sync::Arc::new(std::sync::Mutex::new(None));
    let budget = luaris_passes::native_budget::NativeBudget {
        lua51,
        result: result.clone(),
    };
    let release=ReleaseIdlePages;
    let retire=RetireLiteralSources;
    let last_vm=passes.iter().rposition(|pass|pass.name()=="bytecode_vm");
    let large=source.len()>=128*1024;
    let mut checked=Vec::<&dyn Transform>::with_capacity(passes.len()*2+2);
    for (index,&pass) in passes.iter().enumerate() {
        checked.push(pass);
        if Some(index)==last_vm {checked.push(&retire);}
        if large {checked.push(&release);}
    }
    checked.push(&budget);
    let output = luaris_ast::run_bounded(source, &checked, config::MAX_OUTPUT_BYTES)
        .map_err(|errors| BuildError::stage_parse(stage, &errors))?
        .ok_or_else(|| output_limit_error(stage))?;
    // The CST has been dropped before the native host compiler allocates its tree.
    if large {unsafe {mi_collect(true);}}
    let compiled = crate::host_compile::validate(&output, lua51);
    // The target compiler is authoritative: its optimizer may eliminate
    // lexical bindings that the conservative AST counter still includes.
    // Keep the counter's source location for a genuine host rejection.
    if matches!(compiled, Err(crate::host_compile::Rejection::Locals | crate::host_compile::Rejection::Registers)) { if let Some(error) = result.lock().expect("native allocation budget").take() {
        let location = error
            .source_line
            .map(|line| format!(" at source line {line}"))
            .unwrap_or_default();
        return Err(BuildError::new("input_error", format!("Native local allocation{location} requires {} simultaneously active bindings; the budget is 200. Reduce stack allocation sizes or place independent allocations in separate scopes.", error.active_locals), Some("source")));
    }}
    compiled.map_err(|reason|host_compile_error(reason,lua51,stage))?;
    Ok(output)
}

fn validate_host_compile(source: &str, lua51: bool, stage: &str) -> Result<(), BuildError> {
    crate::host_compile::validate(source, lua51).map_err(|reason|host_compile_error(reason,lua51,stage))
}

fn host_compile_error(reason: crate::host_compile::Rejection, lua51:bool, stage:&str) -> BuildError {
        let target = if lua51 { "Lua 5.1" } else { "Luau" };
        let stage = stage.strip_prefix("the ").unwrap_or(stage);
        let code = match reason {
            crate::host_compile::Rejection::Locals | crate::host_compile::Rejection::Upvalues | crate::host_compile::Rejection::Registers => "input_error",
            _ => "generation_error",
        };
        BuildError::new(code, format!("The {stage} exceeds a {target} compiler restriction: {}. Reduce native allocation or inline expansion, or virtualize the affected function.", reason.description()), Some("source"))
}

fn run_pre(request: &JsonRequest) -> Result<PreOutcome, BuildError> {
    let build = &request.build;
    // Startup checks must be lifted from the original lexical chunk. Goto
    // lowering introduces guarded blocks that would hide valid top-level calls.
    let normalized = normalized_source(request)?;
    let vm_steps = request.config.steps.iter().filter(|step| step.name == "bytecode_vm").count();
    let normalized = luaris_passes::license_lock::lower_licenses(&normalized, request.config.seed, vm_steps == 1)
        .map_err(|message| BuildError::new("invalid_macro", message, Some("source")))?;
    if build.static_environment {
        crate::option_support::validate_static(&normalized)
            .map_err(|message| BuildError::new("incompatible_options", message, Some("build.staticEnvironment")))?;
    }
    let lexical_locals = lexical_environment(request, &normalized, false)?;
    let extracted = luaris_passes::macros::extract_loader_prechecks(
        &lexical_locals,
        request
            .config
            .steps
            .iter()
            .filter(|step| step.name == "bytecode_vm")
            .count()
            == 1,
        request.config.seed,
    )
    .map_err(|errors| BuildError::stage_parse("the loader precheck stage", &errors))?;
    let optimized = optimize_normalized(request, &lexical_environment(request, &extracted.source, true)?)?;
    let mut precheck_warnings = extracted.warnings;
    let mut embeds_vendored_crypto = false;
    let loader_key = if let Some(program) = extracted.program {
        let lexical = lexical_environment(request, &program, true)?;
        let program = lower_gotos(&lexical)?;
        let macroed_check = apply_macros_with_warnings(
            &program,
            &MacroOptions {
                cleanup_key: None,
                version: Some(request.protocol_version),
                lua51: request.config.target == Target::Lua51,
            },
        )
        .map_err(|errors| BuildError::stage_parse("the precheck macro stage", &errors))?;
        precheck_warnings.extend(macroed_check.warnings);
        embeds_vendored_crypto |= macroed_check.embeds_vendored_crypto;
        let check_seed = request.config.seed ^ 0x5052_4543_4845_434B;
        let check_passes = luaris_passes::maximum_pipeline(
            check_seed,
            request.config.target == Target::Lua51,
        );
        let (check_omit, check_restore) =
            luaris_passes::omit_regions::OmitRegions::pair(check_seed ^ 0x0A17);
        let check_warnings = check_omit.warnings();
        // Protect the key program independently. Platform/executor guards and
        // their lifecycle bridge belong to the main build and must not be
        // installed twice or consume its revocation handoff during a precheck.
        let check_refs = std::iter::once(&check_omit as &dyn Transform)
            .chain(
                check_passes
                    .iter()
                    .filter(|pass| {
                        !matches!(
                            pass.name(),
                            "anti_executor"
                                | "anti_tamper"
                                | "handoff_rewrite"
                                | "handoff_shell"
                                | "omit_regions"
                                | "restore_omit_regions"
                        )
                    })
                    .map(|pass| pass.as_ref()),
            )
            .chain(std::iter::once(&check_restore as &dyn Transform))
            .collect::<Vec<_>>();
        let protected_source = run_checked_core(
            &macroed_check.source,
            &check_refs,
            request.config.target == Target::Lua51,
            "the protected precheck VM",
        )?;
        if let Ok(mut sink) = check_warnings.lock() {
            precheck_warnings.append(&mut sink);
        }
        enforce_output_limit(&protected_source, "protected precheck output")?;
        Some(std::sync::Arc::new(
            luaris_passes::loader_guard::LoaderKey {
                protected_source,
                expected: extracted.expected,
            },
        ))
    } else {
        None
    };
    // ENCRYPT body encryption: each eligible function is pulled out, protected as
    // an independent VM program, and sealed under the runtime key so its logic is
    // absent from the artifact and only decodable when `expr == key` at runtime.
    let enc = luaris_passes::macros::extract_encrypt_functions(&optimized.source)
        .map_err(|errors| BuildError::stage_parse("the ENCRYPT extraction stage", &errors))?;
    let mut enc_source = enc.source;
    let mut enc_warnings = enc.warnings;
    let program_decoder = if enc.functions.is_empty() {
        String::new()
    } else {
        let (source, decoder) = luaris_passes::macros::encrypted_program_runtime(&enc_source, build.lua_lexical_env)
            .map_err(|errors| BuildError::stage_parse("the encrypted runtime stage", &errors))?;
        enc_source = source;
        decoder
    };
    for (idx, function) in enc.functions.iter().enumerate() {
        let sub_seed = request.config.seed
            ^ 0x454E_4352_5054_0000
            ^ (idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let macroed_sub = apply_macros_with_warnings(
            &function.program,
            &MacroOptions {
                cleanup_key: None,
                version: Some(request.protocol_version),
                lua51: request.config.target == Target::Lua51,
            },
        )
        .map_err(|errors| BuildError::stage_parse("the ENCRYPT function macro stage", &errors))?;
        enc_warnings.extend(macroed_sub.warnings);
        embeds_vendored_crypto |= macroed_sub.embeds_vendored_crypto;
        let protected = protect_subprogram(
            &macroed_sub.source,
            sub_seed,
            request.config.target == Target::Lua51,
        )?;
        enforce_output_limit(&protected, "protected ENCRYPT function")?;
        let sealed = luaris_passes::macros::seal_program_with_runtime(
            &protected,
            &function.key,
            &function.expr,
            &program_decoder,
        )
        .ok_or_else(|| {
            BuildError::new(
                "ENCRYPT_SEAL_FAILED",
                "the ENCRYPT key could not be sealed",
                None,
            )
        })?;
        // For a capturing function the sealed chunk returns a factory; apply it to
        // the current upvalue values at the call site.
        let wrapper = format!("{sealed}{}", function.call_args);
        enc_source = enc_source.replace(&function.placeholder, &wrapper);
    }
    let mut macroed = apply_macros_with_warnings(
        &enc_source,
        &MacroOptions {
            cleanup_key: build.cleanup_key.clone(),
            version: Some(request.protocol_version),
            lua51: request.config.target == Target::Lua51,
        },
    )
    .map_err(|errors| BuildError::stage_parse("the macro stage", &errors))?;
    macroed.warnings.extend(enc_warnings);
    // The ENCRYPT attribute path embeds the runtime itself.
    embeds_vendored_crypto |= macroed.embeds_vendored_crypto || !enc.functions.is_empty();

    if macroed.uses_function_presets
        && !request
            .config
            .steps
            .iter()
            .any(|step| matches!(step.name.as_str(), "bytecode_vm" | "vmify"))
    {
        macroed.warnings.push("Function PRESET attributes require an enabled VM step; this build retains its configured non-VM protection.".to_owned());
    }

    if build.static_environment {
        crate::option_support::validate_static(&macroed.source)
            .map_err(|message| BuildError::new("incompatible_options", message, Some("build.staticEnvironment")))?;
    }
    let (gc_source, gc_count) = if build.gc_fixes {
        let (source,count)=crate::option_support::prepare_gc_finalizers(&macroed.source)
            .map_err(|message| BuildError::new("unsupported_finalizer", message, Some("build.gcFixes")))?;
        (std::borrow::Cow::Owned(source),count)
    } else { (std::borrow::Cow::Borrowed(macroed.source.as_str()), 0) };
    if gc_count > 0 { macroed.warnings.push(format!("GC Fixes preserves {gc_count} finalizer callback(s) as protected native code; captured-state boxing adds overhead and callback control flow is not virtualized.")); }
    let compat = apply_compat_layers(
        &gc_source,
        &CompatLayersConfig {
            hardcode_globals: build.static_environment,
            fragment_long_strings: build.fragment_long_strings,
        },
    )
    .map_err(|errors| BuildError::stage_parse("the compatibility stage", &errors))?;
    let hardcoded_global_count = compat.applied_hardcode_globals.len();
    let applied_compat_flags = compat
        .applied_flags
        .iter()
        .map(|flag| (*flag).to_owned())
        .collect();
    let transformed = if build.swizzle_lookups {
        swizzle_lookups(&compat.source)
            .map_err(|errors| BuildError::stage_parse("the lookup stage", &errors))?
    } else {
        compat.source
    };

    let output = if build.guard_environment {
        prepend_runtime_attestation(
            &transformed,
            &RuntimeAttestationOptions {
                seed: request.config.seed,
                target: match request.config.target {
                    Target::Luau => RuntimeTarget::Luau,
                    Target::Lua51 => RuntimeTarget::Lua51,
                },
                strength: match build.anti_executor_strength {
                    BuildStrength::Low => AttestationStrength::Low,
                    BuildStrength::Medium => AttestationStrength::Medium,
                    BuildStrength::High => AttestationStrength::High,
                },
            },
        )
        .map_err(|errors| BuildError::stage_parse("the runtime attestation stage", &errors))?
    } else {
        transformed
    };

    Ok(PreOutcome {
        source: output,
        applied_compat_flags,
        hardcoded_global_count,
        gc_finalizers: gc_count,
        warnings: optimized
            .notes
            .into_iter()
            .chain(precheck_warnings)
            .chain(macroed.warnings)
            .collect(),
        loader_key,
        embeds_vendored_crypto,
    })
}

/// Opt-in (`LUARIS_PROFILE`) timing for one post-stage pass; prints nothing otherwise.
macro_rules! timed {
    ($label:expr, $work:expr) => {{
        let started = std::time::Instant::now();
        let value = $work;
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!("[profile] post {:<28} {:>9.1}ms{}", $label, started.elapsed().as_secs_f64() * 1000.0, luaris_ast::memory_profile());
        }
        value
    }};
}

fn run_post(
    core: String,
    request: &JsonRequest,
    warnings: &mut Vec<String>,
) -> Result<(String, PostMetrics), BuildError> {
    let build = &request.build;
    let seed = request.config.seed;
    let input_bytes = request.source.len();
    let mut metrics = PostMetrics::default();
    let mut output = prepend_build_prologue(
        &core,
        &BuildPrologueOptions {
            key_id: &build.key_id,
            build_id: &build.build_id,
            seed,
            enable_checksum: build.enable_checksum,
            needs_bit32: build.needs_bit32,
            silent_launch: build.silent_launch,
            branding: build.branding,
            guard_environment: build.guard_environment,
        },
    );
    drop(core);
    enforce_output_limit(&output, "build prologue output")?;

    if build.loader_layers > 0 && build.bloat && input_bytes <= OUTER_SHELL_SKIP_BYTES {
        prepend_bloat(&mut output, build, seed, input_bytes, &mut metrics)?;
    }
    if build.use_debug_library {
        output.insert_str(0, &(crate::option_support::debug_guard(seed) + "\n"));
    }

    // Validate before embedding a source string: compiling only the final
    // loader would not check any of the programs it loads at runtime.
    let lua51 = request.config.target == Target::Lua51;
    if build.loader_layers > 0 {
        // Validation and compaction only read the prologue output, so they run side
        // by side; a validation failure is still reported first.
        let (validated, compacted) = std::thread::scope(|scope| {
            let validated = std::thread::Builder::new()
                .stack_size(256 * 1024 * 1024)
                .spawn_scoped(scope, || timed!("validate prologue", validate_host_compile(&output, lua51, "build prologue")))
                .map(|handle| handle.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic)));
            let compacted = timed!("compact loader input", compact(&output, AntiBeautifyOptions::default(), "loader input"));
            (validated, compacted)
        });
        match validated {
            Ok(result) => result?,
            // No thread available: validate here as before.
            Err(_) => validate_host_compile(&output, lua51, "build prologue")?,
        }
        output = compacted?;
        let packed_loader = timed!("packed loader chain", wrap_packed_in_loader_chain(
            &output,
            MultiLoaderOptions {
                seed,
                layers: build.loader_layers,
                lua51_source: build.lua51_source,
                lua_lexical_env: build.lua_lexical_env,
                external_compatibility: build.external_compatibility,
            },
        ))
        .map_err(|_| {
            BuildError::generation(
                "build.loaderLayers",
                "the native packed loader could not be generated",
            )
        })?;
        metrics.loader_packed = packed_loader.packed;
        metrics.loader_codec = packed_loader.codec.as_str().to_owned();
        metrics.loader_raw_bytes = packed_loader.raw_bytes;
        metrics.loader_compressed_bytes = packed_loader.compressed_bytes;
        metrics.loader_encoded_bytes = packed_loader.encoded_bytes;
        metrics.loader_tokenized = packed_loader.tokenized;
        metrics.loader_number_packed = packed_loader.number_packed;
        if packed_loader.packed {
            output = packed_loader.code;
        } else {
            warnings.push(
                "Loader compression was not beneficial; Luaris used the protected uncompressed loader."
                    .to_owned(),
            );
            output = pack_or_compact(output, seed, build, &mut metrics)?;
            output = wrap_in_loader_chain(
                &output,
                MultiLoaderOptions {
                    seed,
                    layers: build.loader_layers,
                    lua51_source: build.lua51_source,
                    lua_lexical_env: build.lua_lexical_env,
                    external_compatibility: build.external_compatibility,
                },
            )
            .map_err(|_| {
                BuildError::generation(
                    "build.loaderLayers",
                    "the native loader could not be generated",
                )
            })?;
        }
    } else {
        timed!("validate prologue", validate_host_compile(&output, lua51, "build prologue"))?;
        output = timed!("pack inner", pack_or_compact(output, seed, build, &mut metrics))?;
        if build.bloat && input_bytes <= OUTER_SHELL_SKIP_BYTES {
            prepend_bloat(&mut output, build, seed, input_bytes, &mut metrics)?;
        }
    }
    enforce_output_limit(&output, "inner protected shell output")?;

    if build.decoy_facade && input_bytes <= OUTER_SHELL_SKIP_BYTES {
        let facade =
            build_decoy_facade(DecoyFacadeOptions { seed, input_bytes }).map_err(|_| {
                BuildError::generation(
                    "build.decoyFacade",
                    "the native decoy facade could not be generated",
                )
            })?;
        metrics.decoy_facade_bytes = facade.bytes;
        output.insert_str(0, &facade.code);
    }

    let final_pack_input = timed!("compact outer pack input", compact(&output, AntiBeautifyOptions::default(), "outer pack input"))?;
    timed!("validate inner shell", validate_host_compile(
        &final_pack_input,
        request.config.target == Target::Lua51,
        "inner protected shell",
    ))?;
    let packed = timed!("pack outer", pack_if_supported(&final_pack_input, seed ^ OUTER_PACK_SEED_MASK, build, &mut metrics))?;
    if build.vm_compression && !metrics.size_optimized {
        warnings.push("VM compression found no smaller outer encoding worth the decoder cost. The build kept its regular packing and protection.".to_owned());
    }
    if let Some(code) = packed {
        output = code;
    } else {
        output = timed!("compact final outer shell", compact(
            &final_pack_input,
            AntiBeautifyOptions {
                obfuscate_numbers: true,
                allow_underscores: build.allow_luau_underscores,
                lexer_trap: build.anti_format,
                seed: (seed as u32) ^ NUMBER_OBFUSCATION_SEED_MASK,
            },
            "final outer shell",
        ))?;
    }

    // Keep the complete packed/protected program inside the selected shell;
    // adding this earlier would let later loader stages replace the outer form.
    let table_input = timed!("parse table input", luaris_ast::parse(&output)).map_err(|_| {
        BuildError::generation("build.tableWrapper", "table wrapper input must parse")
    })?;
    let wrapped = match build.entry_wrapper.unwrap_or(EntryWrapper::CallableLocked) {
        EntryWrapper::Method => {
            let wrapper = WrapInTable { seed };
            if build.lua51_source { Lua51Wrapper::Table(wrapper).apply(table_input) } else { wrapper.apply(table_input) }
        }
        mode => {
            warnings.push("Callable-table entry adds indirection, requires setmetatable, and changes stack/debug behavior. Metatable locking only restricts ordinary inspection; it does not prevent host inspection or dumping.".to_owned());
            let wrapper = WrapInCallableTable {
                seed,
                lock_metatable: mode == EntryWrapper::CallableLocked,
            };
            if build.lua51_source { Lua51Wrapper::Callable(wrapper).apply(table_input) } else { wrapper.apply(table_input) }
        }
    };
    output = timed!("compact final table wrapper", compact(
        &timed!("print table wrapper", luaris_ast::print(&wrapped)),
        AntiBeautifyOptions {
            lexer_trap: build.anti_format,
            seed: (seed as u32) ^ NUMBER_OBFUSCATION_SEED_MASK,
            ..AntiBeautifyOptions::default()
        },
        "final table wrapper",
    ))?;
    enforce_output_limit(&output, "table wrapped output")?;
    if build.branding {
        output = prepend_luaris_output_header(&output, seed);
    }
    if build.vm_compression && (metrics.payload_pack_count > 0 || build.loader_layers > 0) {
        let compiler = luaris_passes::loader_guard::payload_loader(build.lua_lexical_env);
        output.insert_str(0, &format!("if type({compiler})~=\"function\" then error(\"LUARIS_VM_COMPRESSION_REQUIRES_COMPILER\",0) end\n"));
    }
    if build.counter_analysis || build.decoy_facade {
        timed!("decoy comments", append_decoy_comments(&mut output, seed));
        enforce_output_limit(&output, "final decoy comments")?;
    }
    timed!("validate final shell", validate_host_compile(&output, request.config.target == Target::Lua51, "final outer shell"))?;
    Ok((output, metrics))
}

fn pack_or_compact(
    output: String,
    seed: u64,
    build: &BuildConfig,
    metrics: &mut PostMetrics,
) -> Result<String, BuildError> {
    match pack_if_supported(&output, seed, build, metrics)? {
        Some(code) => Ok(code),
        None => compact(&output, AntiBeautifyOptions::default(), "inner protected shell"),
    }
}

fn pack_if_supported(
    output: &str, seed: u64, build: &BuildConfig, metrics: &mut PostMetrics,
) -> Result<Option<String>, BuildError> {
    if build.static_module && build.loader_layers == 0 && !build.vm_compression {
        return Ok(None);
    }
    let packed = pack_payload(
        output,
        Some(seed),
        PayloadPackOptions {
            lua51_source: build.lua51_source,
            lua_lexical_env: build.lua_lexical_env,
            external_compatibility: build.external_compatibility,
            favor_size: build.vm_compression,
        },
    )
    .map_err(|_| BuildError::generation("build", "the native payload could not be packed"))?;
    metrics.size_optimized |= packed.size_optimized;
    if packed.packed {
        metrics.payload_pack_count += 1;
        Ok(Some(packed.code))
    } else {
        Ok(None)
    }
}

fn prepend_bloat(
    output: &mut String,
    build: &BuildConfig,
    seed: u64,
    input_bytes: usize,
    metrics: &mut PostMetrics,
) -> Result<(), BuildError> {
    let bloat = build_bloat(PostBloatOptions {
        seed,
        input_bytes,
        density: match build.bloat_density {
            BuildBloatDensity::Low => BloatDensity::Low,
            BuildBloatDensity::Balanced => BloatDensity::Balanced,
            BuildBloatDensity::High => BloatDensity::High,
        },
        profile: match build.bloat_profile {
            BuildBloatProfile::Mixed => BloatProfile::Mixed,
            BuildBloatProfile::Ui => BloatProfile::Ui,
            BuildBloatProfile::Runtime => BloatProfile::Runtime,
            BuildBloatProfile::Loader => BloatProfile::Loader,
        },
    })
    .map_err(|_| {
        BuildError::generation(
            "build.bloat",
            "the native bloat shell could not be generated",
        )
    })?;
    metrics.bloat_bytes = metrics.bloat_bytes.saturating_add(bloat.bytes);
    output.insert_str(0, &bloat.code);
    Ok(())
}

fn compact(
    source: &str,
    options: AntiBeautifyOptions,
    stage: &'static str,
) -> Result<String, BuildError> {
    anti_beautify_lua(source, options).map_err(|_| {
        BuildError::generation(
            "build",
            format!("the native {stage} could not be compacted"),
        )
    })
}

fn enforce_output_limit(output: &str, stage: &'static str) -> Result<(), BuildError> {
    if output.len() > config::MAX_OUTPUT_BYTES {
        return Err(output_limit_error(stage));
    }
    Ok(())
}

fn output_limit_error(stage: &'static str) -> BuildError {
    BuildError::new("output_too_large", format!("{stage} exceeds the 128 MiB engine limit"), None)
}

/// Validate the generated outer shell without recursively constructing another
/// complete AST. The customer source and every transform are already parsed by
/// full_moon inside `luaris_ast::run`; reparsing a multi-megabyte, deliberately
/// expression-dense transport shell can exhaust even the isolated worker's
/// large stack. The full_moon lexer is linear, rejects malformed generated
/// tokens, and keeps this final trust-boundary check safe for the documented
/// 128 MiB output limit. Template grammar is covered by native execution tests.
fn validate_generated_shell(output: &str) -> Result<(), BuildError> {
    let mut lexer = Lexer::new(output, LuaVersion::new());
    let mut failures = 0;
    while let Some(token) = lexer.consume() {
        match token {
            LexerResult::Ok(_) => {}
            LexerResult::Recovered(_, errors) | LexerResult::Fatal(errors) => {
                failures += errors.len();
            }
        }
    }
    if failures == 0 {
        Ok(())
    } else {
        Err(BuildError::generation(
            "build",
            format!("native outer-shell lexical validation failed ({failures} error(s))"),
        ))
    }
}

fn elapsed_ms(started: Instant) -> f64 {
    started.elapsed().as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::config::{PipelineConfig, StepConfig};

    #[test]
    fn shell_validation_matches_tokenizer_counts_and_public_error_code() {
        for malformed in ["local text='unterminated", "local x=0x; ?"] {
            let expected = match Lexer::new(malformed, LuaVersion::new()).collect() {
                LexerResult::Recovered(_, errors) | LexerResult::Fatal(errors) => errors.len(),
                LexerResult::Ok(_) => panic!("fixture must contain lexical errors"),
            };
            let error = validate_generated_shell(malformed).unwrap_err();
            assert_eq!(error.code, "generation_error");
            assert!(error.message.contains(&format!("({expected} error(s))")));
        }
        let error = validate_host_compile("local = 42", false, "test").unwrap_err();
        assert_eq!(error.code, "generation_error");
    }

    #[test]
    fn compact_source_positions_keep_usize_getters_and_reject_overflow() {
        let maximum=u32::MAX as usize;
        let value=serde_json::json!({"bytes":maximum,"line":maximum,"character":maximum});
        let position:full_moon::tokenizer::Position=serde_json::from_value(value.clone()).unwrap();
        let coordinates:(usize,usize,usize)=(position.bytes(),position.line(),position.character());
        assert_eq!(coordinates,(maximum,maximum,maximum));
        for field in ["bytes","line","character"] {
            let mut value=value.clone();value[field]=serde_json::json!(u64::from(u32::MAX)+1);
            assert!(serde_json::from_value::<full_moon::tokenizer::Position>(value).is_err());
        }
    }

    #[test]
    fn releasing_idle_allocator_pages_preserves_live_cst_and_buffers() {
        let source="local text='λ🙂'; return text,7";
        let mut ast=luaris_ast::parse(source).unwrap();
        let live=(0..16).map(|value|vec![value as u8;128*1024]).collect::<Vec<_>>();
        for _ in 0..3 {
            let idle=(0..16).map(|_|vec![0u8;128*1024]).collect::<Vec<_>>();
            drop(idle);
            ast=ReleaseIdlePages.apply(ast);
            assert_eq!(luaris_ast::print(&ast),source);
            for (index,bytes) in live.iter().enumerate() {assert!(bytes.iter().all(|byte|*byte==index as u8));}
        }
    }

    fn run_with_production_stack(request: JsonRequest) -> Result<NativeBuildOutcome, BuildError> {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(move || run_native_build(&request))
            .expect("start native build test worker")
            .join()
            .expect("native build test worker must complete")
    }

    fn request(source: &str) -> JsonRequest {
        JsonRequest {
            protocol_version: config::PROTOCOL_VERSION,
            source: source.to_owned(),
            config: PipelineConfig {
                target: Target::Luau,
                seed: 0x1234_5678,
                steps: Vec::<StepConfig>::new(),
                step_seed_indices: None,
            },
            build: BuildConfig {
                entry_wrapper: Some(EntryWrapper::Method),
                output_mode: OutputMode::Full,
                source_optimization: config::SourceOptimizationMode::Off,
                auto_jit_macros: false,
                auto_inline_small_helpers: false,
                key_id: "key-test".to_owned(),
                build_id: "build-test".to_owned(),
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
                silent_launch: true,
                branding: false,
                external_compatibility: true,
                guard_environment: false,
                anti_executor_strength: BuildStrength::Medium,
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
                dialect: config::Dialect::Standard,
                lua51_source: false,
                static_module: false,
                lua_lexical_env: false,
            },
        }
    }

    #[test]
    fn complete_build_is_deterministic_and_valid_luau() {
        let request = request("local x=40+2;print(x);return x");
        let first = run_native_build(&request).unwrap();
        let second = run_native_build(&request).unwrap();
        assert_eq!(first.output, second.output);
        assert!(luaris_ast::parse(&first.output).is_ok());
        assert_eq!(first.metrics.input_bytes, request.source.len());
        assert_eq!(first.metrics.output_bytes, first.output.len());
        assert!(first.warnings.is_empty());
    }

    #[test]
    fn complete_build_exercises_pre_core_and_post_stages() {
        let mut request = request(&format!(
            "local t={{}};{}print(t.value,t.value);return LUARIS_LINE",
            "t.value='a long value repeated for packing';".repeat(180)
        ));
        request.build.hardcode_globals = true;
        request.build.fragment_long_strings = true;
        request.build.swizzle_lookups = true;
        request.build.bloat = true;
        request.build.decoy_facade = true;
        request.build.loader_layers = 1;
        request.config.steps.push(StepConfig {
            name: "minify".to_owned(),
            settings: BTreeMap::new(),
        });

        let outcome = run_with_production_stack(request).unwrap();
        assert!(
            outcome.output.starts_with("return({") && outcome.output.contains("}):"),
            "the complete packed loader and decoy facade must remain inside the table method"
        );
        assert!(outcome.metrics.pre_bytes > 0);
        assert!(outcome.metrics.core_bytes > 0);
        assert!(outcome.metrics.bloat_bytes > 0);
        assert!(outcome.metrics.decoy_facade_bytes > 0);
        assert_eq!(outcome.metrics.loader_layers, 1);
        assert_eq!(
            outcome.output.lines().rev().take_while(|line| line.starts_with("-- ")).count(),
            3
        );
        assert!(validate_generated_shell(&outcome.output).is_ok());
    }

    #[test]
    fn invalid_native_build_configuration_fails_before_generation() {
        let mut request = request("return 1");
        request.build.loader_layers = 4;
        let error = run_native_build(&request).unwrap_err();
        assert_eq!(error.code, "unsupported_config");
        assert_eq!(error.path.as_deref(), Some("build.loaderLayers"));
    }

    #[test]
    fn compression_keeps_the_regular_output_when_no_smaller_encoding_is_available() {
        let mut request = request("return 42");
        let regular = run_native_build(&request).unwrap();
        request.build.vm_compression = true;
        let compressed = run_native_build(&request).unwrap();
        assert_eq!(compressed.output, regular.output);
        assert_eq!(compressed.metrics.loader_layers, regular.metrics.loader_layers);
        assert!(compressed.warnings.iter().any(|warning| warning.contains("no smaller outer encoding")));
    }

    #[test]
    fn disabling_runtime_line_maps_keeps_explicit_source_line_macros() {
        let mut request = request("-- first line\r\n\r\n\r\n\r\n\r\nreturn LUARIS_LINE, LPH_LINE, LRH_LINE");
        request.build.output_mode = OutputMode::Core;
        request.build.source_optimization = config::SourceOptimizationMode::Standard;
        request.build.disable_line_information = true;
        let outcome = run_native_build(&request).unwrap();
        let compact = outcome.output.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        assert_eq!(compact, "return6,6,6");

        request.source = "-- first line\r\r-- third line\n\rreturn LUARIS_LINE".to_owned();
        request.config.target = Target::Lua51;
        let outcome = run_native_build(&request).unwrap();
        let compact = outcome.output.chars().filter(|c| !c.is_whitespace()).collect::<String>();
        assert_eq!(compact, "return4");
    }

    #[test]
    fn core_mode_validates_output_without_applying_outer_shells() {
        let mut request = request("local value=40+2;return value");
        request.build.output_mode = OutputMode::Core;
        request.build.branding = true;
        request.build.bloat = true;
        request.build.decoy_facade = true;
        request.build.loader_layers = 3;

        let outcome = run_native_build(&request).unwrap();
        assert!(luaris_ast::parse(&outcome.output).is_ok());
        assert!(!outcome.output.contains("luaris.xyz"));
        assert_eq!(outcome.metrics.loader_layers, 0);
        assert_eq!(outcome.metrics.loader_codec, "none");
        assert_eq!(outcome.metrics.payload_pack_count, 0);
        assert_eq!(outcome.metrics.bloat_bytes, 0);
        assert_eq!(outcome.metrics.decoy_facade_bytes, 0);
        assert_eq!(outcome.metrics.stage_ms.post, 0.0);
    }

    #[test]
    fn optimize_mode_runs_only_native_source_optimization() {
        let mut request = request(
            "\u{feff}local function tiny(value)\r\n return value + 1\r\nend\r\nreturn tiny(2)",
        );
        request.build.output_mode = OutputMode::Optimize;
        request.build.source_optimization = config::SourceOptimizationMode::Standard;
        request.build.auto_jit_macros = true;
        request.build.auto_inline_small_helpers = true;
        request.build.branding = true;
        request.build.loader_layers = 3;

        let outcome = run_native_build(&request).unwrap();
        assert!(luaris_ast::parse(&outcome.output).is_ok());
        assert!(!outcome.output.starts_with('\u{feff}'));
        assert!(!outcome.output.contains('\r'));
        assert!(!outcome.output.contains("luaris.xyz"));
        assert_eq!(outcome.metrics.core_bytes, 0);
        assert_eq!(outcome.metrics.loader_layers, 0);
        assert_eq!(outcome.metrics.stage_ms.core, 0.0);
        assert_eq!(outcome.metrics.stage_ms.post, 0.0);
    }

    fn step(name: &str, settings: serde_json::Value) -> StepConfig {
        StepConfig { name: name.to_owned(), settings: serde_json::from_value(settings).unwrap() }
    }

    // Literal, structural and virtualizing passes, each ending in minify.
    fn protection_presets() -> Vec<Vec<StepConfig>> {
        let vm = |implementation| step("bytecode_vm", serde_json::json!({"implementation": implementation, "decoyBlockCount": 0, "poisonDecoys": false, "stateChaining": true, "dispatchLanes": 3, "sparseUpvalues": true, "antiEmulation": false, "revocationKey": "", "revocationSinkKey": ""}));
        let minify = || step("minify", serde_json::json!({}));
        let literal = |tail: Vec<StepConfig>| {
            [step("rename", serde_json::json!({"nameGenerator": "MangledShuffled"})), step("string_encrypt", serde_json::json!({})), step("numbers_to_expressions", serde_json::json!({"threshold": 1.0, "internalThreshold": 0.2, "hoist": false}))]
                .into_iter().chain(tail).collect::<Vec<_>>()
        };
        vec![literal(vec![minify()]), literal(vec![vm("opal"), minify()]), vec![vm("onyx"), minify()]]
    }

    fn run_luau(source: &str) -> Option<String> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!("luaris-engine-{}-{}.luau", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
        std::fs::write(&path, source).unwrap();
        let output = std::process::Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".to_owned())).arg(&path).output();
        let _ = std::fs::remove_file(path);
        match output {
            Ok(output) => {
                assert!(output.status.success(), "{}\n{source}", String::from_utf8_lossy(&output.stderr));
                Some(String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("failed to run Luau: {error}"),
        }
    }

    // Protect `source` with every preset and compare with running `reference`.
    fn assert_protected_runs_like(source: &str, reference: &str) {
        let Some(expected) = run_luau(reference) else { return };
        for steps in protection_presets() {
            let names = steps.iter().map(|step| step.name.clone()).collect::<Vec<_>>();
            let mut request = request(source);
            request.build.output_mode = OutputMode::Core;
            request.config.steps = steps;
            let output = run_with_production_stack(request).unwrap_or_else(|error| panic!("{names:?}: {error:?}")).output;
            assert_eq!(run_luau(&output).unwrap(), expected, "{names:?}");
        }
    }

    #[test]
    fn luau_attributes_survive_line_maps_minification_and_virtualization() {
        assert_protected_runs_like(
            "@native function f() return 1 end\n@[native, checked] local function g() return 2 end\nlocal h = @[deprecated {use = 'f', reason = 'old'}] function() return 3 end\nlocal t = {}\n@checked function t.m() return 4 end\nprint(f() + g() + h() + t.m())",
            "print(10)",
        );
    }

    #[test]
    fn conditional_bindings_protect_like_their_desugared_form() {
        assert_protected_runs_like(
            "local log = {}\nlocal function f(tag, v) log[#log + 1] = tag return v end\nlocal users = {[1] = {name = 'ann'}}\nif local u = users[1] then f(u.name) elseif local g = f('g', 1) then f('never', g) end\nlocal n = 0\nwhile local v = n < 3 and n + 1 do n = v f('w' .. v) end\nlocal function pick(...)\n  return if local a = users[2] then a.name elseif const b = ... then b.name .. '!' .. select('#', ...) else 'none'\nend\nprint(table.concat(log, ','), pick(users[1], nil), pick(), n)",
            "print('ann,w1,w2,w3', 'ann!2', 'none', 3)",
        );
    }

    #[test]
    fn casts_before_labels_protect_like_the_goto_free_program() {
        assert_protected_runs_like(
            "local n = 0\n::top::\nn = n :: number + 1\nlocal v = n :: number\n::mid::\nif v < 3 then goto top end\nlocal t = {x = 1}\nlocal z = t.x :: any\n::done::\nprint(n, v, z)",
            "print(3, 3, 1)",
        );
    }

    #[test]
    fn overflowing_integer_literals_keep_luau_values_when_protected() {
        assert_protected_runs_like(
            "local a, b = 0xFFFFFFFFFFFFFFFFFF, 0b11111111111111111111111111111111111111111111111111111111111111111111\nprint(a, b, a == 2^64, 0x1_0000_0000_0000_0000 - 1, -0xFFFFFFFFFFFFFFFFFF, 0xFFFF_FFFF_FFFF_FFFF)",
            "print(2^64, 2^64, true, 2^64 - 1, -2^64, 2^64)",
        );
        // Lua 5.3+ wraps such literals instead, so Lua targets keep the spelling.
        let mut lua = request("return 0x10000000000000001");
        lua.config.target = Target::Lua51;
        lua.build.output_mode = OutputMode::Core;
        assert!(run_native_build(&lua).unwrap().output.contains("0x10000000000000001"));
    }

    #[test]
    fn type_functions_do_not_reach_protected_code() {
        assert_protected_runs_like(
            "local f = print\ntype function Text(t)\n  if t:is(\"number\") then return types.string end\n  return t\nend\nexport type function Same(t) return t end\n(f)(\"called\")\nlocal x: Text<number> = \"s\"\nprint(x)",
            "print(\"called\")\nprint(\"s\")",
        );
    }

    #[test]
    fn unicode_escapes_beyond_luau_limits_are_source_errors() {
        let error = run_native_build(&request("local ok = '\\u{10FFFF}'\nreturn \"\\u{110000}\"")).unwrap_err();
        assert_eq!(error.code, "parse_error");
        assert!(error.message.contains("line 2"), "{}", error.message);
        assert_protected_runs_like("print(#'\\u{10FFFF}', '\\u{10FFFF}' == '\\xF4\\x8F\\xBF\\xBF', `{1}\\u{41}`)", "print(4, true, '1A')");
        // Lua 5.4 accepts escapes up to 2^31, and Lua 5.1 reads `\u` as `u`.
        let mut lua = request("return '\\u{110000}'");
        lua.config.target = Target::Lua51;
        assert!(run_native_build(&lua).is_ok());
    }
}
