//! luaris-passes: obfuscation transforms, each behavior-preserving and
//! independently harness-verified. Presets compose them in order.

pub mod addvararg;
pub mod anti_beautify;
pub mod anti_executor;
pub mod anti_tamper;
pub mod bloat;
pub mod bootstrap_mangle;
pub mod branding;
pub mod build_prologue;
pub mod bytecode_vm;
pub mod compact_locals;
pub mod compat_layers;
pub mod constant_array;
pub mod control_flow;
pub mod counter_analysis;
pub mod decoy_facade;
pub mod delivery_crypto;
pub mod dialect;
pub mod environment_scope;
mod dynamic_environment;
pub use dynamic_environment::{has_environment_lookup_alias_scoped, GlobalBindings};
pub(crate) mod function_profiles;
pub mod global_proxy;
pub mod goto_lowering;
pub mod license_lock;
pub mod handoff;
pub mod loader_guard;
mod lzma;
pub mod macros;
pub mod mba;
pub mod method_proxy;
pub mod minify;
mod mixed_vm;
pub mod multi_loader;
pub mod namegen;
pub mod native_budget;
mod native_source_errors;
pub mod numbers;
pub mod omit_regions;
// Onyx: independent interpreter for supported bodies, with shared-VM fallback.
#[allow(dead_code)]
mod onyx_vm;
pub(crate) mod cell_vm;
pub mod payload_pack;
pub mod peephole_optimize;
pub mod post_bloat;
pub mod proxify_locals;
pub mod rename;
pub mod rng;
pub mod runtime_attestation;
pub mod scope;
pub mod scrub_tags;
mod shell_rng;
pub mod source_diagnostics;
pub mod source_optimization;
pub mod split_strings;
pub mod string_encrypt;
pub mod swizzle_lookups;
pub mod util;
mod vm_codec;
pub mod vmify;
pub mod wrap;

use luaris_ast::Transform;

/// Default build seed for the direct CLI and harness when none is given.
pub const DEFAULT_SEED: u64 = 0xC1FE_5EED;

/// The engine's one owned obfuscation chain: complete Maximum protection.
///
/// Product builds arrive as explicit step lists over `--json-stdio`; this
/// chain serves the direct CLI, the parity harness and that path's precheck.
/// Omitted functions are lifted before every obfuscating pass and restored
/// only after the final minifier. AntiExecutor shares that omit registry so
/// its generated runtime cannot accidentally consume customer omit slots.
pub fn maximum_pipeline(seed: u64, lua51: bool) -> Vec<Box<dyn Transform>> {
    use addvararg::AddVararg;
    use anti_executor::{AntiExecutor, AntiExecutorConfig};
    use anti_tamper::AntiTamper;
    use bloat::Bloat;
    use bytecode_vm::{BytecodeVm, BytecodeVmConfig};
    use constant_array::{ConstantArray, ConstantArrayConfig, ConstantArrayEncoding};
    use control_flow::{ControlFlowConfig, ControlFlowFlatten};
    use global_proxy::GlobalProxy;
    use mba::{MbaConfig, MbaConfigured};
    use method_proxy::MethodProxyConfigured;
    use minify::Minify;
    use numbers::{NumbersToExpressionsConfig, NumbersToExpressionsConfigured};
    use omit_regions::OmitRegions;
    use peephole_optimize::PeepholeOptimize;
    use proxify_locals::{ProxifyLiteralType, ProxifyLocals, ProxifyLocalsConfig};
    use rename::Rename;
    use split_strings::{
        SplitConcatenationType, SplitCustomFunctionType, SplitStrings, SplitStringsConfig,
    };
    use string_encrypt::StringEncrypt;
    use wrap::WrapInFunction;

    let (omit, restore) = OmitRegions::pair(seed ^ 0x0A17);
    let omit_registry_name = omit.registry_name().to_owned();
    // A trailing `loadstring(...)()` runs from the chunk frame after
    // the guards retire, so foreign payloads see the plain stack.
    let handoff = handoff::Handoff::new(seed, true);
    let split = SplitStrings::with_config(
        seed,
        SplitStringsConfig {
            threshold: 0.8,
            min_length: 2,
            max_length: 4,
            concatenation_type: SplitConcatenationType::Custom,
            custom_function_type: SplitCustomFunctionType::Local,
            custom_local_functions_count: 2,
        },
    )
    .expect("hard-coded max SplitStrings settings are valid");
    let control_flow = ControlFlowFlatten::with_config(
        seed ^ 0xCF10,
        ControlFlowConfig {
            threshold: 0.65,
            min_run_length: 3,
            max_run_length: 8,
            opaque_predicates: true,
            // Loop bodies stay unflattened: the VM already virtualizes
            // them, and flattening a hot loop re-runs its state machine
            // every iteration. TRANSFORM(CONTROL_FLOW) forces it back on
            // per function.
            flatten_loops: false,
        },
    )
    .expect("hard-coded max ControlFlow settings are valid");
    let bytecode_vm = BytecodeVm::with_config(
        seed,
        BytecodeVmConfig {
            lua51,
            implementation: bytecode_vm::VmImplementation::Mixed,
            intense_structure: false,
            error_handling: true,
            static_environment: false,
            decoy_block_count: 8,
            poison_decoys: true,
            state_chaining: true,
            dispatch_lanes: 4,
            sparse_upvalues: true,
            anti_emulation: true,
            instruction_integrity: true,
            revocation_key: String::new(),
            revocation_sink_key: String::new(),
            loader_key: None,
            cleanup_key: None,
        },
    );
    let constants = ConstantArray::with_config(
        seed,
        ConstantArrayConfig {
            threshold: 0.8,
            strings_only: true,
            shuffle: true,
            rotate: true,
            local_wrapper_threshold: 0.35,
            local_wrapper_count: 1,
            local_wrapper_arg_count: 8,
            max_wrapper_offset: 4_096,
            encoding: ConstantArrayEncoding::None,
        },
    )
    .expect("hard-coded max ConstantArray settings are valid");
    let proxify = ProxifyLocals::with_config(
        seed,
        ProxifyLocalsConfig {
            literal_type: ProxifyLiteralType::Any,
        },
    )
    .expect("hard-coded max ProxifyLocals settings are valid");
    vec![
        Box::new(omit),
        Box::new(handoff.rewrite()),
        Box::new(PeepholeOptimize::PRE),
        // Record hot functions while call and method names are still readable.
        Box::new(bytecode_vm::HotPathHints),
        Box::new(Rename { seed }),
        Box::new(split),
        Box::new(MethodProxyConfigured { seed, lua51 }),
        Box::new(GlobalProxy { seed }),
        Box::new(StringEncrypt::for_target(seed, lua51)),
        Box::new(control_flow),
        Box::new(MbaConfigured {
            seed,
            config: MbaConfig { threshold: 0.45 },
        }),
        Box::new(NumbersToExpressionsConfigured {
            seed,
            config: NumbersToExpressionsConfig {
                threshold: 0.45,
                internal_threshold: 0.18,
                hoist: true,
            },
        }),
        Box::new(bytecode_vm),
        Box::new(constants),
        // The customer's own literals are already decomposed by the
        // pre-VM NumbersToExpressions pass. A second post-VM pass only
        // re-expanded the bytecode VM's own instruction-table integers
        // and dispatch constants — already opaque, encoded and integrity
        // -tagged, so a deobfuscator folds the arithmetic back trivially.
        // On a large script that pass walked the whole multi-megabyte
        // interpreter for ~no real protection, so it is intentionally
        // dropped: the VM internals stay as (opaque) literals.
        // Synthetic varargs must follow VM compilation so they cannot
        // perturb bytecode argument-count analysis.
        Box::new(AddVararg { lua51 }),
        Box::new(WrapInFunction),
        Box::new(AntiTamper::new(seed)),
        Box::new(AntiExecutor::with_config(
            seed,
            AntiExecutorConfig {
                omit_registry_name: Some(omit_registry_name),
                retire_local: handoff.retire_local.clone(),
                ..AntiExecutorConfig::default()
            },
        )),
        Box::new(handoff.shell()),
        // Protect the compact generated runtime, not source locals on
        // the VM's per-instruction hot path.
        Box::new(proxify),
        Box::new(Bloat { seed }),
        Box::new(PeepholeOptimize::POST),
        Box::new(scrub_tags::ScrubTags { seed }),
        // Nothing after this point reads local names.
        Box::new(compact_locals::CompactLocals::new(seed)),
        Box::new(Minify),
        Box::new(restore),
    ]
}

/// Rename, bytecode VM and minify for standalone ENCRYPT sub-programs, whose
/// surrounding wrapper is already protected by the main build.
pub fn subprogram_pipeline(seed: u64, lua51: bool) -> Vec<Box<dyn Transform>> {
    vec![
        Box::new(rename::Rename { seed }),
        Box::new(bytecode_vm::BytecodeVm::with_config(
            seed,
            bytecode_vm::BytecodeVmConfig {
                lua51,
                ..Default::default()
            },
        )),
        Box::new(minify::Minify),
    ]
}
