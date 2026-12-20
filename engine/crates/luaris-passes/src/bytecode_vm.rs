//! Register and native-case lowering into one sealed, shared VM.
//!
//! Each function has its own opcode/operand layout and sealed constants. The
//! runtime validates and rotates instruction shares as they are fetched. Native
//! cases preserve lexical constructs that cannot be split into register
//! operations; compiler-owned codec kernels use that same backend deliberately
//! to avoid recursively interpreting their byte arithmetic. Both backends use
//! the build's dispatch, integrity, environment and revocation contracts.

use std::collections::{HashMap, HashSet};

use luaris_ast::{parse, print, Transform};
use full_moon::ast::{
    BinOp, Block, Call, CompoundOp, Expression, Field, FunctionArgs, FunctionBody, Index, LastStmt,
    Prefix, Stmt, Suffix, UnOp, Var,
};
use full_moon::node::Node;
use full_moon::visitors::VisitorMut;

use crate::namegen::NameGen;
use crate::proxify_locals::skip_proxify_markers;
use crate::rng::Rng;
use crate::scope::all_identifier_texts;
use crate::vm_codec;
mod shared_vm;
mod numeric_packets;
mod quartz;
mod cells;
use crate::vmify::{apply_configured_fallback, VmFallbackConfig};

/// User syntax outside Onyx's supported lowering must not become an internal
/// engine error or silently select another interpreter.
#[derive(Debug)]
pub struct UnsupportedOnyxInput {
    pub source_line: Option<usize>,
}

#[derive(Debug)]
pub struct UnsupportedVmInput {
    pub family: &'static str,
    pub source_line: Option<usize>,
}

// Opcodes.
const LOADK: u8 = 1; // r[a] = k[b]
const LOADBOOL: u8 = 2; // r[a] = (b ~= 0)
const LOADNIL: u8 = 3; // r[a] = nil
const MOVE: u8 = 4; // r[a] = r[b]
const GETTABLE: u8 = 7; // r[a] = r[b][r[c]]
const SETTABLE: u8 = 8; // r[a][r[b]] = r[c]
const NEWTABLE: u8 = 9; // r[a] = {}
const CALL: u8 = 10; // r[a..a+nres-1] = r[a](r[a+1..a+nargs])   b=nargs c=nres
const RET: u8 = 11; // return r[a..a+b-1]
const RETNONE: u8 = 12; // return
const RETCALL: u8 = 13; // return r[a](r[a+1..a+b])  (tail, all results)
const JMP: u8 = 14; // pc = a
const TEST: u8 = 15; // if not r[a] then pc = b
const BIN: u8 = 16; // r[a] = r[b] <op c> r[c2]   (c selects operator; d = second reg)
const UN: u8 = 17; // r[a] = <op b> r[c]
const SELF: u8 = 18; // r[a+1]=r[b]; r[a]=r[b][k[c]]   (method prep)
const GETUP: u8 = 19; // r[a] = u(b,c) (live capture, read capability)
const SETUP: u8 = 20; // u(b,c,r[a]) (live capture, write capability)
const VARARG: u8 = 21; // r[a] = packed_varargs[b]

// Dedicated operation families replace the generic BIN/UN selector switch on
// emitted instructions. They still receive independent shuffled wire IDs.
const BINARY_OPCODE_BASE: u8 = 22;
const BINARY_OPERATORS: [&str; 14] = [
    "+", "-", "*", "/", "%", "^", "..", "==", "~=", "<", "<=", ">", ">=", "//",
];
const UNARY_OPCODE_BASE: u8 = 36;
const UNARY_OPERATORS: [&str; 3] = ["-", "not ", "#"];
const FORPREP: u8 = 39;
const FORLOOP: u8 = 40;
const CONST_BINARY_BASE: u8 = 42; // 14 LOADK + operator superinstructions
const CONST_GETTABLE: u8 = 56;
const CONST_SETTABLE: u8 = 57;
const COMPARE_BRANCH_BASE: u8 = 58; // six comparison + TEST superinstructions
const FIXED_CALL_BASE: u8 = 64; // args 0..6, results 0..2
const REGISTER_BINARY_BASE: u8 = 85; // constant register + binary operation
const HOSTCASE: u8 = 99; // statement-VM callback with exact return arity
const FIXED_RETCALL_BASE: u8 = 100; // args 0..6, all results, post-call revocation
const VARARG_PACK: u8 = 107; // r[a] = invocation tuple with exact arity
const SETLIST_EXPAND: u8 = 108; // append an exact tuple to a new table
const REGISTER_CALL_BASE: u8 = 109; // last MOVE + call, args 1..6, results 0..2
const CONSTANT_CALL_BASE: u8 = 127; // last LOADK + call, same arities
const LITERAL_SUBTRACT: u8 = 145;
const RADIX_ACCUMULATE: u8 = 146;
const LITERAL_POWER_SCALE: u8 = 147;
const CONST_COMPARE_BRANCH_BASE: u8 = 148;
// Quartz only: run the native generic `for` and re-enter the body blocks.
// a=f,s,ctl base (variables follow), b=variable count, c=after-loop target.
const ITERATE: u8 = 154;
const OPCODE_COUNT: usize = 155;
// The six const-compare branches occupy BASE..BASE+6; ITERATE must follow them.
const _: () = assert!(CONST_COMPARE_BRANCH_BASE + 6 <= ITERATE && (ITERATE as usize) < OPCODE_COUNT);
const STATE_MOD: u64 = 16_777_213;
// Luau counts parameters and body locals against the same 200-register limit.
// The bytecode interpreter needs more body locals than the statement fallback,
// so leave very high-arity bodies to that correctness-preserving fallback.
const MAX_BYTECODE_VM_PARAMETERS: usize = 170;
const MAX_DIRECT_ONYX_PARAMETERS: usize = 100;

/// Typed settings for the bytecode compiler and its statement-VM fallback.
/// Defaults match Luaris's `Vmify.SettingsDescriptor` exactly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmImplementation {
    #[default]
    Opal,
    Onyx,
    Quartz,
    Mica,
    Garnet,
    Spinel,
    Iolite,
    Beryl,
    Mixed,
}

thread_local! {
    static STARTUP_FAMILIES: std::cell::RefCell<Vec<VmImplementation>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Distinct startup families emitted on the current compiler thread since the last read.
pub fn take_startup_families() -> Vec<VmImplementation> {
    STARTUP_FAMILIES.with(|families| families.take())
}

impl VmImplementation {
    pub(crate) fn cell_family(self) -> Option<crate::cell_vm::Family> {
        use crate::cell_vm::Family;
        match self {
            Self::Mica => Some(Family::Mica), Self::Garnet => Some(Family::Garnet),
            Self::Spinel => Some(Family::Spinel), Self::Iolite => Some(Family::Iolite),
            Self::Beryl => Some(Family::Beryl), _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BytecodeVmConfig {
    pub intense_structure: bool,
    pub error_handling: bool,
    pub static_environment: bool,
    pub implementation: VmImplementation,
    /// Select native Lua 5.1 evaluation/assignment order instead of Luau's.
    pub lua51: bool,
    pub decoy_block_count: u8,
    pub poison_decoys: bool,
    pub state_chaining: bool,
    pub dispatch_lanes: u8,
    pub sparse_upvalues: bool,
    pub anti_emulation: bool,
    /// Authenticate every bytecode instruction before dispatch. This is
    /// intentionally separate from control-state chaining: the latter detects
    /// program-counter corruption, while this binds the opcode and all four
    /// operands to their build-specific instruction slot.
    pub instruction_integrity: bool,
    pub revocation_key: String,
    pub revocation_sink_key: String,
    pub loader_key: Option<std::sync::Arc<crate::loader_guard::LoaderKey>>,
    /// Environment slot holding the customer's registered LUARIS_ON_UNLOAD /
    /// LUARIS_TRACK cleanup. When set, an automatic integrity failure runs that
    /// bounded cleanup (via the revoker's pcall) before purging owned state, so
    /// the cleanup contract is honored on the failure teardown path too, not only
    /// the graceful-unload path. None = run no customer code on failure.
    pub cleanup_key: Option<String>,
}

impl Default for BytecodeVmConfig {
    fn default() -> Self {
        Self {
            intense_structure: false,
            error_handling: true,
            static_environment: false,
            implementation: VmImplementation::Opal,
            lua51: false,
            decoy_block_count: 0,
            poison_decoys: false,
            state_chaining: true,
            dispatch_lanes: 3,
            sparse_upvalues: true,
            anti_emulation: false,
            instruction_integrity: false,
            revocation_key: String::new(),
            revocation_sink_key: String::new(),
            loader_key: None,
            cleanup_key: None,
        }
    }
}

impl BytecodeVmConfig {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self
            .loader_key
            .as_ref()
            .is_some_and(|key| key.expected >= STATE_MOD || key.protected_source.is_empty())
        {
            return Err("loader key must contain a protected program and a valid VM key");
        }
        if self.decoy_block_count > 64 {
            return Err("decoy_block_count must be between 0 and 64");
        }
        if !(1..=4).contains(&self.dispatch_lanes) {
            return Err("dispatch_lanes must be between 1 and 4");
        }
        if !self.revocation_sink_key.is_empty() && self.revocation_key.is_empty() {
            return Err("revocation_sink_key requires revocation_key");
        }
        if self.revocation_key.as_bytes().contains(&0)
            || self.revocation_sink_key.as_bytes().contains(&0)
        {
            return Err("revocation keys may not contain NUL bytes");
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct SharedRuntime {
    dynamic_environment: Option<crate::dynamic_environment::DynamicEnvironment>,
    codec: String,
    executor: Option<String>,
    executor_seed: u64,
    executor_lanes: u8,
    prototypes: String,
    program: std::sync::Arc<std::sync::Mutex<shared_vm::Program>>,
    onyx: String,
    onyx_programs: std::sync::Arc<std::sync::Mutex<Vec<(crate::onyx_vm::OnyxProgram, u64)>>>,
    cells: String,
    cells_check: String,
    cells_expected: String,
    cell_programs: std::sync::Arc<std::sync::Mutex<Vec<cells::Prepared>>>,
    quiet_onyx_revocation: bool,
    revocation_state: Option<String>,
    revocation_current_thread: Option<String>,
    integrity_failure: Option<String>,
    context_value: Option<String>,
    context_expected: u64,
    portable_pack: String,
    portable_unpack: String,
    portable_floor: String,
    portable_create: String,
    portable_format: String,
    generated_body_marker: String,
    native_source_errors: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

// Guards reference outer bindings from inside fixed runtime helper scopes.
fn reserve_runtime_names(out: &mut HashSet<String>) {
        out.extend(
            concat!(
                include_str!("onyx_runtime.lua"),
                "\n",
                include_str!("onyx_iteration.lua"),
                "\n",
                include_str!("bytecode_vm/cells_runtime.lua")
            )
            .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .filter(|word| word.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_'))
            .map(str::to_owned),
        );
        out.extend((1..=200).flat_map(|i| [format!("_onyx_iter_{i}"),format!("v{i}")]));
        out.insert("__onyx_stop".to_owned());
}

// Guard expressions are expanded inside independently generated machine scopes.
// Give their live lexical bindings a namespace absent from fixed driver locals,
// and still reject source collisions before choosing a candidate.
fn fresh_live_guard_name(names: &mut NameGen, reserved: &mut HashSet<String>) -> String {
    loop {
        let candidate = format!("__lg_{}", names.fresh());
        if reserved.insert(candidate.clone()) {
            return candidate;
        }
    }
}

impl SharedRuntime {
    fn numeric_type(&self) -> String { format!("{}T", self.codec) }
    fn error_handler(&self) -> String { format!("{}E", self.codec) }
    fn native_error_handler(&self) -> String { format!("{}N", self.codec) }
    /// Presized constructor tables and exact tuple appends (Luau builds only).
    fn table_factory(&self) -> String { format!("{}S", self.codec) }
    fn table_move(&self) -> String { format!("{}M", self.codec) }
    /// One shared constructor for Opal prototype policies (see `shared_vm::policy`).
    fn policy_factory(&self) -> String { format!("{}P", self.codec) }
    /// Cold half of the revocation gate. Inline gates keep the `{state}.r`
    /// fast-path read and call this only once revoked: same reads, order and truthiness.
    fn revocation_denied(&self) -> Option<String> { self.revocation_state.as_ref().map(|state| format!("{state}D")) }
    fn revoked(&self) -> Option<String> { self.revocation_state.as_ref().map(|state| format!("{state}.r and {state}D()")) }
    /// Every identifier the shared runtime defines in the wrapper scope. Any
    /// NameGen that mints locals into that scope MUST reserve all of these, or a
    /// generated local can be handed a primitive's name and shadow it (e.g.
    /// `portable_create` reused as a constants reader turns `local r = create(peak)`
    /// into a call on a table). Single source of truth: the three reservation
    /// sites (root build, shared wrapper, native-iteration fallback) derive their
    /// set from here so they cannot drift apart as primitives are added. Reserving
    /// only skips these exact strings in an effectively unbounded, per-seed-shuffled
    /// namespace, so it costs no meaningful name entropy. The body marker is
    /// deliberately excluded; it is matched structurally, not as a scope name.
    fn reserved_names(&self, out: &mut HashSet<String>) {
        reserve_runtime_names(out);
        if let Some(dynamic)=&self.dynamic_environment { dynamic.reserve_names(out); }
        out.extend([
            self.codec.clone(),
            self.error_handler(),
            self.native_error_handler(),
            self.table_factory(),
            self.table_move(),
            self.policy_factory(),
            self.prototypes.clone(),
            self.onyx.clone(),
            self.cells.clone(),
            self.cells_check.clone(),
            self.cells_expected.clone(),
            self.portable_pack.clone(),
            self.portable_unpack.clone(),
            self.portable_floor.clone(),
            self.portable_create.clone(),
            self.portable_format.clone(),
            self.numeric_type(),
        ]);
        out.extend(self.executor.iter().cloned());
        out.extend(self.revocation_state.iter().cloned());
        out.extend(self.revocation_denied());
        out.extend(self.revocation_current_thread.iter().cloned());
        out.extend(self.integrity_failure.iter().cloned());
        out.extend(self.context_value.iter().cloned());
    }
}

/// Adapter for syntax which needs Lua's native lexical/iteration semantics.
/// Cases still enter the same sealed instruction stream and shared executor.
#[derive(Clone, Debug)]
pub(crate) struct SharedFallback {
    runtime: SharedRuntime,
    config: BytecodeVmConfig,
}

/// Stock Lua 5.1 cannot yield across pcall. Keep its ordinary invocation on
/// the caller's coroutine; explicit source-error mapping retains its handler.
fn onyx_environment(source: String, fixed: bool) -> String {
    let default = "((getfenv and getfenv()) or _ENV or _G,error,";
    if fixed { source.replace(default, "({},error,") }
    else if luaris_ast::provenance::uses_lexical_environment() { source.replace(default, "(_ENV,error,") }
    else { source }
}

fn yieldable_lua51_onyx(source: String) -> String {
    source.replace(
        "return finish(protect(execute,frame,prototype,up,...))",
        "if policy.lines then return finish(protect(execute,frame,prototype,up,...)) else return finish(true,execute(frame,prototype,up,...)) end",
    )
}

impl SharedFallback {
    pub(crate) fn apply_function_vm(&mut self, vm: crate::function_profiles::FunctionVm) {
        if let Some(implementation) = vm.implementation() { self.config.implementation = implementation; }
    }
    pub(crate) fn enable_source_errors(&self) {
        self.runtime.native_source_errors.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    /// Presized-table helper of the shared prologue (Luau builds only).
    pub(crate) fn table_factory(&self) -> Option<String> {
        (!self.config.lua51).then(|| self.runtime.table_factory())
    }
    pub(crate) fn source_error_environment(&self, callback: &str) -> (String, String) {
        self.runtime.dynamic_environment.as_ref().map(|dynamic| (
            dynamic.entry_prefix(),
            format!("{}({callback},true,{}(),true)", dynamic.register, dynamic.environment),
        )).unwrap_or_else(|| (String::new(), callback.to_owned()))
    }
    pub(crate) fn apply_function_preset(
        &mut self,
        preset: crate::function_profiles::FunctionPreset,
    ) {
        self.config = preset.bytecode(&self.config);
    }
    pub(crate) fn reserve_names(&self, names: &mut HashSet<String>) {
        // The fallback's compiler mints locals into the same scope the wrapper
        // defines the shared primitives in, so it must reserve all of them (a
        // generated local taking e.g. portable_create's name turns
        // `local r = create(peak)` into a call on a table). Derived from the one
        // source of truth so it cannot fall out of sync as primitives are added.
        self.runtime.reserved_names(names);
    }

    pub(crate) fn render(
        &self,
        names: &mut NameGen,
        seed: u64,
        callbacks: &str,
        sentinel: &str,
        states: &[(u64, u64, bool)],
        has_vararg: bool,
    ) -> String {
        let mut compiler = Compiler::new(names, seed, &self.config, &self.runtime);
        compiler.has_vararg = has_vararg;
        compiler.params_snapshot = vec![(callbacks.to_owned(), 0), (sentinel.to_owned(), 1)];
        compiler.next_reg = 2;
        let targets = states
            .iter()
            .enumerate()
            .map(|(index, (state, _, _))| (*state, index as i64 + 1))
            .collect::<HashMap<_, _>>();
        for (state, next, continuation_only) in states {
            compiler.emit(
                HOSTCASE,
                *state as i64,
                if *next == 0 { 0 } else { targets[next] },
                i64::from(*continuation_only),
                0,
            );
        }
        compiler.render()
    }
}

// Binary operator selectors for BIN.
fn binop_code(op: &BinOp) -> Option<u8> {
    Some(match op {
        BinOp::Plus(_) => 1,
        BinOp::Minus(_) => 2,
        BinOp::Star(_) => 3,
        BinOp::Slash(_) => 4,
        BinOp::Percent(_) => 5,
        BinOp::Caret(_) => 6,
        BinOp::TwoDots(_) => 7,
        BinOp::TwoEqual(_) => 8,
        BinOp::TildeEqual(_) => 9,
        BinOp::LessThan(_) => 10,
        BinOp::LessThanEqual(_) => 11,
        BinOp::GreaterThan(_) => 12,
        BinOp::GreaterThanEqual(_) => 13,
        BinOp::DoubleSlash(_) => 14,
        _ => return None, // and/or handled via jumps; non-Luau bit syntax -> fallback
    })
}

fn is_bare_vararg(expression: &Expression) -> bool {
    matches!(expression, Expression::Symbol(symbol) if symbol.token().to_string().trim() == "...")
}

fn expands_in_list(expression: &Expression) -> bool {
    matches!(expression, Expression::FunctionCall(_)) || is_bare_vararg(expression)
}

/// Optional first pass of a Mixed build. It records which functions repeat
/// (loop and per-frame call sites) while method names are still readable, so
/// routing keeps them off the slow cell machines after later passes proxy calls.
pub struct HotPathHints;

impl Transform for HotPathHints {
    fn name(&self) -> &'static str {
        "hot_path_hints"
    }

    fn apply(&self, ast: full_moon::ast::Ast) -> full_moon::ast::Ast {
        crate::mixed_vm::annotate_hot_paths(ast)
    }
}

pub struct BytecodeVm {
    pub seed: u64,
    pub config: BytecodeVmConfig,
}

impl BytecodeVm {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: BytecodeVmConfig::default(),
        }
    }

    pub fn with_config(seed: u64, config: BytecodeVmConfig) -> Self {
        debug_assert!(config.validate().is_ok(), "invalid BytecodeVmConfig");
        Self { seed, config }
    }
}

impl Transform for BytecodeVm {
    fn name(&self) -> &'static str {
        "bytecode_vm"
    }

    fn apply(&self, ast: full_moon::ast::Ast) -> full_moon::ast::Ast {
        let profile_start=std::time::Instant::now();
        let profiling=std::env::var_os("LUARIS_PROFILE").is_some();
        crate::cell_vm::native::set_native_floor_divide(!self.config.lua51);
        luaris_ast::provenance::begin_literal_lowering(ast.nodes());
        // Native/opaque copies can share origins with successfully lowered
        // copies. Pin before any capture rewrite or native serialization.
        struct NativePins {depth:usize,stack:Vec<bool>,method:bool}
        impl full_moon::visitors::Visitor for NativePins {
            fn visit_function_declaration(&mut self,node:&full_moon::ast::FunctionDeclaration) {self.method=node.name().method_name().is_some();}
            fn visit_function_body(&mut self,body:&FunctionBody) {
                let method=std::mem::take(&mut self.method);
                let native=self.depth>0 || crate::function_profiles::selected_vm(body)==Some(crate::function_profiles::FunctionVm::None) || luaris_ast::provenance::is_generated_kernel(body);
                if native&&self.depth==0 {crate::scope::native_literal_usage(body,method).commit();}
                self.stack.push(native);self.depth+=usize::from(native);
            }
            fn visit_function_body_end(&mut self,_:&FunctionBody) {self.depth-=usize::from(self.stack.pop().expect("native literal scope"));}
        }
        if crate::function_profiles::root_vm(&ast)==Some(crate::function_profiles::FunctionVm::None) {crate::scope::native_block_literal_usage(ast.nodes(),&[],true).commit();}
        else {full_moon::visitors::Visitor::visit_ast(&mut NativePins {depth:0,stack:Vec::new(),method:false},&ast);}
        self.config
            .validate()
            .expect("invalid bytecode VM configuration; refusing to omit protection");

        let dynamic_environment=(!luaris_ast::provenance::uses_lexical_environment() && crate::dynamic_environment::requested(&ast)).then(|| {
            let mut reserved=all_identifier_texts(&ast);
            reserve_runtime_names(&mut reserved);
            crate::dynamic_environment::DynamicEnvironment::new(self.seed,reserved)
        });
        if profiling {eprintln!("[profile] VM environment admission complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}
        let ast=if let Some(dynamic)=&dynamic_environment { dynamic.rewrite(ast,self.seed) } else { ast };
        if profiling {eprintln!("[profile] VM environment rewrite complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}
        let (ast,mixed_root) = if self.config.implementation == VmImplementation::Mixed {
            crate::mixed_vm::route(ast,self.seed,self.config.lua51)
        } else { (ast,None) };
        if profiling {eprintln!("[profile] VM mixed routing complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}
        let root_errors = self.config.error_handling && crate::function_profiles::root_error_handling(&ast).unwrap_or(!self.config.lua51);
        let root_preset = crate::function_profiles::root(&ast);
        let root_vm = crate::function_profiles::root_vm(&ast)
            .or(mixed_root)
            .or_else(|| {
                (root_preset == Some(crate::function_profiles::FunctionPreset::Onyx))
                    .then_some(crate::function_profiles::FunctionVm::Onyx)
            })
            .or_else(|| {
                (self.config.implementation == VmImplementation::Onyx)
                    .then_some(crate::function_profiles::FunctionVm::Onyx)
            })
            .or_else(|| {
                (self.config.implementation == VmImplementation::Quartz)
                    .then_some(crate::function_profiles::FunctionVm::Quartz)
            })
            .or_else(|| {
                self.config.implementation.cell_family().and_then(|_|
                    crate::function_profiles::FunctionVm::from_implementation(self.config.implementation))
            });
        let mut config = root_preset
            .map(|preset| preset.bytecode(&self.config))
            .unwrap_or_else(|| self.config.clone());
        // Function-local Onyx selections also require a shared environment
        // binding when the surrounding request did not enable one.
        struct HasOnyx(bool);
        impl full_moon::visitors::Visitor for HasOnyx {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                self.0 |= crate::function_profiles::selected_vm(body).is_some_and(|vm|
                    vm==crate::function_profiles::FunctionVm::Onyx || vm.implementation().and_then(VmImplementation::cell_family).is_some());
            }
        }
        let mut has_onyx = HasOnyx(root_vm.is_some_and(|vm| vm==crate::function_profiles::FunctionVm::Onyx || vm.implementation().and_then(VmImplementation::cell_family).is_some()));
        full_moon::visitors::Visitor::visit_ast(&mut has_onyx, &ast);
        if has_onyx.0 && self.config.implementation != VmImplementation::Mixed {
            config.anti_emulation = true;
            config.instruction_integrity = true;
        }
        // Admission binds every family without changing the caller's hot-path policy.
        if self.config.implementation == VmImplementation::Mixed {
            config.implementation = VmImplementation::Mixed;
        }
        let context_required = config.anti_emulation || has_onyx.0
            || config.implementation == VmImplementation::Mixed || config.loader_key.is_some();
        let mut reserved = all_identifier_texts(&ast);
        if let Some(dynamic)=&dynamic_environment { dynamic.reserve_names(&mut reserved); }
        reserve_runtime_names(&mut reserved);
        if let Some(key) = &config.loader_key {
            let program = parse(&key.protected_source).expect("owned loader precheck must parse");
            reserved.extend(all_identifier_texts(&program));
        }
        let mut shared_ng = NameGen::new(self.seed ^ 0xA11C_E55E, reserved.clone());
        let revocation_state = (!config.revocation_key.is_empty()
            || config.anti_emulation
            || config.instruction_integrity
            || context_required
            || config.loader_key.is_some())
        .then(|| loop {
            // The derived gate helper (`SharedRuntime::revocation_denied`) needs its own free name.
            let state = fresh_live_guard_name(&mut shared_ng, &mut reserved);
            if reserved.insert(format!("{state}D")) { break state; }
        });
        let revocation_current_thread = revocation_state.as_ref().map(|_| fresh_live_guard_name(&mut shared_ng, &mut reserved));
        let integrity_failure = revocation_state.as_ref().map(|_| fresh_live_guard_name(&mut shared_ng, &mut reserved));
        let context_value = context_required.then(|| fresh_live_guard_name(&mut shared_ng, &mut reserved));
        let cells_check = fresh_live_guard_name(&mut shared_ng, &mut reserved);
        let cells_expected = fresh_live_guard_name(&mut shared_ng, &mut reserved);
        let portable_pack = shared_ng.fresh();
        let portable_unpack = shared_ng.fresh();
        let portable_floor = shared_ng.fresh();
        let portable_create = shared_ng.fresh();
        let portable_format = shared_ng.fresh();
        // {codec}T/E/N/S/M are helper locals beside native-case customer code:
        // none may capture a customer identifier or another shared name.
        let derived = |codec: &str| ["T", "E", "N", "S", "M", "P"].map(|suffix| format!("{codec}{suffix}"));
        let codec = loop {
            let codec = shared_ng.fresh();
            if derived(&codec).iter().all(|name| !reserved.contains(name)) { break codec; }
        };
        let helpers = derived(&codec);
        let mut fresh_shared = || loop {
            let name = shared_ng.fresh();
            if !helpers.contains(&name) { break name; }
        };
        let executor = fresh_shared();
        let mut marker_nonce = self.seed ^ 0x6D61_726B_6572_564D;
        let original_source = print(&ast);
        if profiling {eprintln!("[profile] VM input: {} bytes",original_source.len());}
        let generated_body_marker = loop {
            let candidate = format!("__LUARIS_VM_{marker_nonce:016X}");
            if !original_source.contains(&candidate) {
                break candidate;
            }
            marker_nonce = marker_nonce.rotate_left(13) ^ 0x9E37_79B9_7F4A_7C15;
        };
        let prototypes = fresh_shared();
        let (onyx, cells) = (fresh_shared(), fresh_shared());
        let context_expected = (self.seed.rotate_left(17) % (STATE_MOD - 2048)) + 1024;
        let shared = SharedRuntime {
            dynamic_environment,
            codec,
            executor: Some(executor),
            executor_seed: self.seed,
            executor_lanes: config.dispatch_lanes,
            prototypes,
            program: Default::default(),
            onyx,
            onyx_programs: Default::default(),
            cells,
            cells_check,
            cells_expected,
            cell_programs: Default::default(),
            quiet_onyx_revocation: self.config.implementation == VmImplementation::Mixed,
            revocation_state,
            revocation_current_thread,
            integrity_failure,
            context_value,
            context_expected,
            portable_pack,
            portable_unpack,
            portable_floor,
            portable_create,
            portable_format,
            generated_body_marker,
            native_source_errors: Default::default(),
        };
        // One source of truth (SharedRuntime::reserved_names): stop every
        // generator below (FnVisitor, the chunk ng) from minting a local that
        // shadows a shared primitive.
        shared.reserved_names(&mut reserved);

        let machine_root = root_vm.filter(|vm| *vm==crate::function_profiles::FunctionVm::Onyx || vm.implementation().and_then(VmImplementation::cell_family).is_some());
        let ast = if let Some(vm)=machine_root {
            let source = format!(
                "return(function(--[[!luaris:function:vm:{}]]--[[!luaris:function:errors:{root_errors}]]...)\n{}\nend)(...)",
                vm.name(),
                print(&ast)
            );
            drop(ast);
            parse(&source)
            .expect("Onyx root wrapper must parse")
        } else {
            ast
        };
        let ast = OnyxVisitor {
            seed: self.seed,
            config: config.clone(),
            shared: shared.clone(),
            reserved: reserved.clone(),
            n: 0,
            opaque_depth: 0,
            pending_method: false,
        }
        .visit_ast(ast);
        let mut v = FnVisitor {
            reserved: reserved.clone(),
            seed: self.seed,
            config: config.clone(),
            shared: shared.clone(),
            n: 0,
            opaque_depth: 0,
        };
        let ast = v.visit_ast(ast);
        if profiling {eprintln!("[profile] VM functions complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}
        // Also compile the top-level chunk. If it contains a construct which is
        // not bytecode-safe, the configured statement VM below protects it.
        let mut ng = NameGen::new(self.seed ^ 0x00C0_FFEE, reserved);
        let mut root_config = config.clone();
        if let Some(implementation) = root_vm.and_then(crate::function_profiles::FunctionVm::implementation) {
            root_config.implementation = implementation;
        }
        // The selected machine already owns the customer root; only the call
        // into its generated wrapper remains for the surrounding glue compiler.
        if machine_root.is_some() { root_config.implementation=VmImplementation::Opal; }
        let ast = if root_vm == Some(crate::function_profiles::FunctionVm::None) {
            ast
        } else {
            match compile_function(
            ast.nodes(),
            &[],
            true,
            &mut ng,
            self.seed ^ 0x00C0_FFEE,
            &root_config,
            &shared,
            root_errors,
        ) {
            Some(src) => {
                drop(ast);
                match parse(&src) {
                    Ok(new_ast) => new_ast,
                    Err(error) => panic!("luaris bytecode_vm: compiled root failed to parse ({error:?}); refusing a silent fallback after code generation"),
                }
            },
            None => ast,
        }
        };

        if profiling {eprintln!("[profile] VM root complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}

        // Preserve full protection coverage for constructs intentionally left
        // native by the bytecode compiler. This is the old Rust `Vmify` stage,
        // now driven by the same security settings and shared teardown latch.
        let ast = apply_configured_fallback(
            ast,
            self.seed ^ 0x7300_7300,
            VmFallbackConfig {
                decoy_block_count: config.decoy_block_count,
                poison_decoys: config.poison_decoys,
                state_chaining: config.state_chaining,
                dispatch_lanes: config.dispatch_lanes,
                revocation_state: shared.revocation_state.clone(),
                revocation_current_thread: shared.revocation_current_thread.clone(),
                integrity_failure: shared.integrity_failure.clone(),
                portable_pack: Some(shared.portable_pack.clone()),
                portable_unpack: Some(shared.portable_unpack.clone()),
                context_value: shared.context_value.clone(),
                context_expected: shared.context_expected,
                generated_body_marker: Some(shared.generated_body_marker.clone()),
                shared_executor: Some(SharedFallback {
                    runtime: shared.clone(),
                    config: root_config,
                }),
                native_error_handler: Some(shared.native_error_handler()),
                error_handling: config.error_handling && !config.lua51,
            },
        );
        if profiling {eprintln!("[profile] VM fallback complete: {:.1}ms",profile_start.elapsed().as_secs_f64()*1000.0);}

        // Fail closed: the generated runtime wrapper is deterministic Luau, so a
        // re-parse failure is a codegen bug, not a supported input. Per-function
        // unsupported constructs already fall back to valid Lua earlier, so we
        // never reach here for a legitimate script. Shipping `original` would
        // silently deliver a build with no VM protection, which we refuse.
        match wrap_shared_runtime(ast, self.seed, &config, &shared) {
            Ok(wrapped) => luaris_ast::provenance::retire_unused_literal_factories(wrapped),
            Err(error) => {
                panic!("luaris bytecode_vm: generated VM runtime failed to re-parse ({error:?}); refusing to ship a build without VM protection");
            }
        }
    }
}

fn lua_quote(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_ascii_control() => {
                output.push_str(&format!("\\{:03}", u32::from(character)));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

// Compiler-owned guards are bare calls; member callbacks and literal bytes stay intact.
fn inline_owned_check_calls(source:&str,replacement:&str)->String {
    use full_moon::visitors::Visitor;
    struct Calls(Vec<(usize,usize)>);
    impl Visitor for Calls {
        fn visit_function_call(&mut self,call:&full_moon::ast::FunctionCall) {
            if !matches!(call.prefix(),Prefix::Name(name) if name.token().to_string()=="check") {return;}
            let mut suffixes=call.suffixes();
            if matches!(suffixes.next(),Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {arguments,..}))) if arguments.iter().next().is_none()) && suffixes.next().is_none() {
                self.0.push((call.start_position().expect("owned call start").bytes(),call.end_position().expect("owned call end").bytes()));
            }
        }
    }
    let ast=parse(source).expect("owned guard source must parse");
    let mut calls=Calls(Vec::new());calls.visit_ast(&ast);
    calls.0.sort_unstable();
    let mut output=source.to_owned();
    for (start,end) in calls.0.into_iter().rev() {output.replace_range(start..end,replacement);}
    output
}

fn wrap_shared_runtime(
    ast: full_moon::ast::Ast,
    seed: u64,
    config: &BytecodeVmConfig,
    shared: &SharedRuntime,
) -> Result<full_moon::ast::Ast, Vec<full_moon::Error>> {
    let mut reserved = all_identifier_texts(&ast);
    if let Some(key) = &config.loader_key {
        reserved.extend(all_identifier_texts(&parse(&key.protected_source)?));
    }
    // Every shared primitive must be reserved here too, or a generated local in
    // the wrapper can shadow it (the generic-for differential caught
    // portable_create doing exactly that). One source of truth so this set cannot
    // drift from the root build or the native-iteration fallback.
    shared.reserved_names(&mut reserved);
    let mut names = NameGen::new(seed ^ 0x515E_DA7A, reserved.clone());
    let environment = names.fresh();
    let revoker = names.fresh();
    let sink = names.fresh();
    let cleanup = names.fresh();
    let defer_fn = names.fresh();
    let kick_fn = names.fresh();
    let player = names.fresh();
    let reason = names.fresh();
    let protected_call = names.fresh();
    let type_of = names.fresh();
    let pairs_fn = names.fresh();
    let cell = names.fresh();
    let cell_key = names.fresh();
    let set_metatable = names.fresh();
    let table_library = names.fresh();
    let math_library = names.fresh();
    let select_fn = names.fresh();
    let global_unpack = names.fresh();

    let mut rng = Rng::new(seed ^ 0xA971_E0C0);
    let anchor_count = if config.implementation == VmImplementation::Mixed {
        8 + (seed % 4) as usize
    } else if config.anti_emulation {
        3 + (seed % 4) as usize
    } else {
        0
    };
    let admission = if config.implementation == VmImplementation::Mixed {
        crate::mixed_vm::admission_families(seed,anchor_count)
    } else { vec![config.implementation;anchor_count] };
    let onyx_slots = admission.iter().filter(|&&family| family == VmImplementation::Onyx).count();
    let admission_factory = (onyx_slots > 1).then(|| names.fresh());
    let admission_factory_seed = seed ^ 0x4144_4D49_545F_4F4E;
    let mut admission_programs = Vec::new();
    // Share only invocation/reader code. Every slot retains its own target,
    // authenticated packet, live prior-value context and policy.
    let mut admission_cells=shared.clone();
    admission_cells.cells=names.fresh();
    admission_cells.dynamic_environment=None;
    admission_cells.executor=None;
    admission_cells.context_value=None;
    admission_cells.context_expected=0;
    admission_cells.cell_programs=std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut admission_contexts=Vec::new();
    let mut anchor_names = Vec::with_capacity(anchor_count);
    let mut anchor_values = Vec::with_capacity(anchor_count);
    let mut context_terms = Vec::with_capacity(anchor_count + 1);
    let mut context_sum = 0u64;
    let mut bootstrap = String::new();
    let mut previous_name = "0".to_owned();
    let mut previous_value = 0u64;
    for stage in 0..anchor_count {
        let name = fresh_live_guard_name(&mut names, &mut reserved);
        let value = 257 + rng.next() % (STATE_MOD - 258);
        let input = names.fresh();
        let prior = names.fresh();
        let stage_mul = 17 + rng.next() % 81;
        let stage_add = rng.next() % STATE_MOD;
        let rounds = 3 + stage % 3;
        let mut expected = (value * stage_mul + previous_value + stage_add) % STATE_MOD;
        let mut feedback = previous_value;
        for round in 1..=rounds {
            expected = (expected * expected + feedback * (stage_mul + round as u64) + stage_add)
                % STATE_MOD;
            feedback = (feedback * 173 + expected + round as u64) % STATE_MOD;
        }
        let round = names.fresh();
        let block = parse(&format!(
            "{input}=({input}*{stage_mul}+{prior}+{stage_add})%{STATE_MOD} for {round}=1,{rounds} do {input}=({input}*{input}+{prior}*({stage_mul}+{round})+{stage_add})%{STATE_MOD} {prior}=({prior}*173+{input}+{round})%{STATE_MOD} end return {input}"
        ))?;
        let mut boot_shared = shared.clone();
        boot_shared.dynamic_environment = None;
        boot_shared.executor = None;
        boot_shared.context_value = (stage > 0).then(|| previous_name.clone());
        boot_shared.context_expected = if stage > 0 { previous_value } else { 0 };
        let boot_config = BytecodeVmConfig {
            implementation: admission[stage],
            anti_emulation: false,
            instruction_integrity: true,
            state_chaining: true,
            decoy_block_count: config.decoy_block_count.max(12),
            dispatch_lanes: 1 + (stage as u8 % 4),
            ..config.clone()
        };
        let compiled = if let Some(family)=admission[stage].cell_family() {
            let function=parse(&format!("local function admission({input},{prior})\n{}\nend",print(&block)))?;
            let Some(Stmt::LocalFunction(function))=function.nodes().stmts().next() else {unreachable!("owned admission function")};
            let program=crate::onyx_vm::language::compile_function(function.body(),false,config.lua51).expect("owned admission language");
            let prepared=cells::prepare(program,family,rng.next(),&BytecodeVmConfig{error_handling:false,..boot_config.clone()},boot_shared.context_expected,&mut |_,_,_,_|unreachable!("admission has no foreign functions")).expect("owned admission target");
            let mut programs=admission_cells.cell_programs.lock().expect("admission cell programs");
            let slot=programs.len()+1;
            programs.push(prepared.with_admission_context(slot));
            admission_contexts.push(previous_name.clone());
            let failure=shared.integrity_failure.as_deref().unwrap_or("error");
            let guard=if stage>0 {format!("if {previous_name}~={previous_value} then {failure}(\"LUARIS_VM_BOOT\",0) end\n")}else{String::new()};
            let result=names.fresh();
            // Admission slots execute once. Retire the cached binder after its
            // scalar result so private packet/cipher state can be collected.
            format!("{guard}local {result}={cache}[{slot}](nil,{input},{prior})\n{cache}[{slot}]=nil\nreturn {result}\n",cache=admission_cells.cells)
        } else if admission[stage] == VmImplementation::Onyx {
            let function=parse(&format!("local function admission({input},{prior})\n{}\nend",print(&block)))?;
            let Some(Stmt::LocalFunction(function))=function.nodes().stmts().next() else { unreachable!("owned admission function") };
            let mut program=crate::onyx_vm::compile_function_target(function.body(),config.lua51).expect("admission arithmetic must compile into Onyx");
            program.clear_source_lines();
            program.set_intense_structure(config.intense_structure);
            let prototype_seed=rng.next();
            let mut emitted=crate::onyx_vm::emit_admission_function(&program,prototype_seed)
                .expect("owned admission arithmetic must support compact Onyx runtime");
            if let Some(factory)=&admission_factory {
                let builder=crate::onyx_vm::emit_prototype_builder(&program,prototype_seed,admission_factory_seed);
                let run=names.fresh();
                admission_programs.push(program);
                format!("local {run}={factory}(nil,nil,nil,nil,nil,nil,{builder})\nreturn {run}({input},{prior})\n")
            } else {
                if config.lua51 { emitted=yieldable_lua51_onyx(emitted); }
                emitted = onyx_environment(emitted, config.static_environment);
                format!("{emitted}\nreturn __onyx_run({input},{prior})\n")
            }
        } else { compile_function(
            block.nodes(),
            &[input.clone(), prior.clone()],
            false,
            &mut names,
            rng.next(),
            &boot_config,
            &boot_shared,
            false,
        )
        .expect("bootstrap arithmetic must compile into bytecode") };
        bootstrap.push_str(&format!(
            "{name}=(function({input},{prior})\n{compiled}\nend)({name},{previous_name})\n"
        ));
        previous_name = name.clone();
        previous_value = expected;
        let multiplier = 17 + rng.next() % 81;
        context_sum = (context_sum + expected * multiplier) % STATE_MOD;
        context_terms.push(format!("{name}*{multiplier}"));
        anchor_names.push(name);
        anchor_values.push(value.to_string());
    }
    if !admission_contexts.is_empty() {
        let slot=names.fresh();
        let failure=shared.integrity_failure.as_deref().unwrap_or("error");
        let branches=admission_contexts.iter().enumerate().map(|(index,context)|format!("{} {slot}=={} then return {context}",if index==0 {"if"}else{"elseif"},index+1)).collect::<Vec<_>>().join(" ");
        let getter=format!("function({slot}) {branches} else {failure}(\"LUARIS_VM_CONTEXT\",0) end end");
        let runtime=cells::admission_runtime(&admission_cells,config,&getter);
        bootstrap.insert_str(0,&format!("local {}\n{runtime}\n",admission_cells.cells));
    }
    if let Some(factory)=&admission_factory {
        // Share interpreter code; each slot still creates its own authenticated
        // prototype, reader, generations, frame, policies and revocation owner.
        let programs=admission_programs.iter().collect::<Vec<_>>();
        let mut emitted=crate::onyx_vm::emit_shared_factory(&programs,admission_factory_seed)
            .replace("__onyx_factory",factory);
        if config.lua51 { emitted=yieldable_lua51_onyx(emitted); }
        emitted = onyx_environment(emitted, config.static_environment);
        bootstrap.insert_str(0,&format!("{emitted}\n"));
    }
    if let Some(key) = &config.loader_key {
        let result = names.fresh();
        let multiplier = 17 + rng.next() % 81;
        bootstrap.push_str(&format!(
            "local {result}=(function(...)\n{}\nend)()\n",
            key.protected_source
        ));
        context_sum = (context_sum + key.expected * multiplier) % STATE_MOD;
        context_terms.push(format!("{result}*{multiplier}"));
    }
    // Phase 5: bounded semantic-consistency probes folded into the context so a
    // crude emulator that stubs core language behavior cannot open the VM. These
    // are pure Lua/Luau invariants (string length, vararg arity through nil holes,
    // string indexing by method call) that are true on every real runtime
    // (standalone, any supported executor, real Roblox), so they never reject a
    // legitimate client; only a runtime that misimplements core semantics fails,
    // and then the context mismatches and decoding cannot proceed (participates in
    // required state, not a flippable boolean). Temporary literals only; no global
    // or gameplay state is read or mutated.
    if shared.context_value.is_some() {
        // Mix of non-foldable stdlib calls (string.find/table.concat/format/
        // tonumber base) and core coercion/indexing invariants. A partial
        // emulator or deobfuscator that does not faithfully implement the string,
        // table and number libraries computes a different sum and cannot derive
        // the context, so decoding stops. Every value is fixed by the Lua/Luau
        // spec and holds on standalone Luau, every supported executor and real
        // Roblox, so no legitimate client is rejected. Each is a disposable
        // literal; no global or gameplay state is touched.
        let probes: [(&str, u64); 9] = [
            ("#\"engine\"", 6),
            ("select(\"#\",1,nil,2,nil)", 4),
            ("(\"AB\"):byte(2)", 66),
            ("tonumber(\"ff\",16)", 255),
            ("((\"abcabc\"):find(\"ca\"))", 3),
            ("#(table.concat({10,20,30},\"-\"))", 8),
            ("tonumber((\"%d\"):format(42))", 42),
            ("((\"5\")+3)", 8),
            ("#(\"\\000ab\")", 3),
        ];
        for (expr, value) in probes {
            let multiplier = 17 + rng.next() % 81;
            context_sum = (context_sum + value * multiplier) % STATE_MOD;
            context_terms.push(format!("({expr})*{multiplier}"));
        }
    }
    if let Some(context) = &shared.context_value {
        let offset = (shared.context_expected + STATE_MOD - context_sum) % STATE_MOD;
        context_terms.push(offset.to_string());
        context_terms = vec![format!(
            "local {context}=({})%{STATE_MOD}\n",
            context_terms.join("+")
        )];
    }

    let mut prologue = format!(
        "local {table_library}=table\n\
         local {math_library}=math\n\
         local {select_fn}=select\n\
         local {global_unpack}=unpack\n\
         local {pack}=({table_library} and {table_library}.pack) or function(...) return {{n={select_fn}(\"#\",...),...}} end\n\
         local {unpack}=({table_library} and {table_library}.unpack) or {global_unpack}\n\
         local {floor}={math_library}.floor\n\
         local {create}=({table_library} and {table_library}.create) or function() return {{}} end\n\
         if {table_library} and {table_library}.new=={create} then {create}=(function(make) return function(n) return make(n,0) end end)({create}) end\n\
         local {format}=string and string.format\n\
         local {numeric_type}=type\n{tables}",
        tables = if config.lua51 { String::new() } else {
            format!("local {}= {}\nlocal {}={table_library}.move\n", shared.table_factory(), crate::onyx_vm::TABLE_SHAPE_RUNTIME, shared.table_move())
        },
        pack = shared.portable_pack,
        unpack = shared.portable_unpack,
        floor = shared.portable_floor,
        create = shared.portable_create,
        format = shared.portable_format,
        numeric_type = shared.numeric_type(),
    );
    if let Some(state) = &shared.revocation_state {
        let coroutine_library = names.fresh();
        let current_thread = shared
            .revocation_current_thread
            .as_ref()
            .expect("revocation runtime requires a current-thread primitive");
        let stop=owner_stop_signal(shared,config).map(|_|",s=function() end").unwrap_or("");
        prologue.push_str(&format!(
            "local {current_thread}=coroutine and coroutine.running\nlocal {set_metatable}=setmetatable\nlocal {state}={{r=false,v={set_metatable}({{}},{{__mode=\"k\"}}),o=nil{stop}}}\nlocal function {state}D() return {state}.o==nil or {current_thread}()~={state}.o end\n"
        ));
        // Shared `getgenv()` when it carries the standard library, so
        // separately-loaded bundles share one environment; otherwise the
        // chunk environment (see SHARED_ENVIRONMENT_EXPR).
        if config.static_environment && config.revocation_key.is_empty() && config.cleanup_key.is_none() {
            prologue.push_str(&format!("local {environment}={{}}\n"));
        } else {
            let ambient = if luaris_ast::provenance::uses_lexical_environment() { "_ENV" }
                else { crate::util::SHARED_ENVIRONMENT_EXPR };
            prologue.push_str(&format!("local {environment}={ambient}\n"));
        }
        prologue.push_str(&format!(
            "local {protected_call}=pcall\nlocal {type_of}=type\nlocal {pairs_fn}=pairs\nlocal {coroutine_library}=coroutine\n"
        ));
        prologue.push_str(&format!(
            "local function {revoker}({cleanup},{defer_fn},{kick_fn},{player},{reason},bounded)\n\
             if {state}.r then return false end\n\
             {state}.r=true\n\
             {state}.o={current_thread} and {current_thread}()\n\
             if {state}.o and {cleanup} then\n\
              if bounded then {protected_call}(function()\n\
               local worker={coroutine_library}.create({cleanup})\n\
               {state}.o=worker\n\
               {coroutine_library}.resume(worker)\n\
               {state}.o=nil\n\
               if {coroutine_library}.status(worker)~=\"dead\" then\n\
                if task and task.cancel then {protected_call}(task.cancel,worker) end\n\
                if {coroutine_library}.close then {protected_call}({coroutine_library}.close,worker) end\n\
               end\n\
              end) else {protected_call}({cleanup}) end\n\
             end\n\
             {state}.o=nil\n\
             for {cell} in {pairs_fn}({state}.v) do if {type_of}({cell})==\"table\" then for {cell_key} in {pairs_fn}({cell}) do {cell}[{cell_key}]=nil end end end\n\
             {state}.v={set_metatable}({{}},{{__mode=\"k\"}})\n\
             {state}.o=nil\n\
             if {defer_fn} and {kick_fn} and {player} then {protected_call}({defer_fn},{kick_fn},{player},{reason}) end\n\
             return true\n\
             end\n"
        ));
        if let Some(failure) = &shared.integrity_failure {
            let raise = names.fresh();
            // On an automatic integrity failure, run the customer's registered
            // cleanup (LUARIS_ON_UNLOAD / LUARIS_TRACK) if a cleanup slot is bound,
            // allowed one coroutine resume; yielding cleanup is cancelled before
            // owned state is purged. pcall alone does not bound a yielding call.
            // The slot is read under pcall so a missing or hostile slot can never
            // divert the failure path; with no slot the revoker runs with no
            // customer code, exactly as before.
            let (cleanup_decl, cleanup_arg) = match &config.cleanup_key {
                Some(key) if !key.is_empty() => {
                    let fetched = names.fresh();
                    (
                        format!(
                            "local {fetched}=nil\n{protected_call}(function() {fetched}={environment}[{}] end)\n",
                            lua_quote(key)
                        ),
                        fetched,
                    )
                }
                _ => (String::new(), String::new()),
            };
            prologue.push_str(&format!(
                "local {raise}=error\nlocal function {failure}({reason})\n\
                 {cleanup_decl}{revoker}({},nil,nil,nil,nil,true)\n{raise}({reason},0)\nend\n",
                if cleanup_arg.is_empty() {
                    "nil"
                } else {
                    &cleanup_arg
                }
            ));
        }
        if !config.revocation_key.is_empty() {
            prologue.push_str(&format!(
                "{environment}[{}]={revoker}\n",
                lua_quote(&config.revocation_key)
            ));
        }
        if !config.revocation_sink_key.is_empty() {
            prologue.push_str(&format!(
                "local {sink}={environment}[{sink_key}]\n\
                 {environment}[{sink_key}]=nil\n\
                 if {type_of}({sink})==\"function\" then {protected_call}({sink},{revoker}) end\n\
                 if {environment}[{revoke_key}]=={revoker} then {environment}[{revoke_key}]=nil end\n",
                sink_key = lua_quote(&config.revocation_sink_key),
                revoke_key = lua_quote(&config.revocation_key),
            ));
        }
    }

    if let Some(dynamic)=&shared.dynamic_environment {
        let owned=shared.revocation_state.as_ref().map(|state|format!("{state}.v")).unwrap_or_else(||"nil".to_owned());
        prologue.push_str(&dynamic.render(seed,&owned));
    }
    let paged_register_bootstrap = shared.program.lock().expect("shared VM program").paged_register_bootstrap;
    prologue.push_str(&vm_codec::register_runtime(
        &shared.codec,
        shared.integrity_failure.as_deref().unwrap_or("error"),
        seed,
        paged_register_bootstrap,
    ));
    if shared.program.lock().expect("shared VM program").opal_policy {
        prologue.push_str(&shared_vm::policy_factory(shared));
    }
    if config.lua51 {
        prologue.push_str(&format!("{}[9]={}\n", shared.codec, include_str!("numeric_for.lua")));
    }
    if shared.native_source_errors.load(std::sync::atomic::Ordering::Relaxed) {
    prologue.push_str(&format!(r#"
local {handler}=(function(pack,unpack,protect,raise,type_of,sub,match)
 local _,probe=protect(function(value) return value.x end)
 local own=type_of(probe)=="string" and match(probe,"^(.-):%d+: ") or nil
 return function(execute,cursor,...)
  local values=pack(protect(execute,...))
  if not values[1] then
   local reason=values[2]
   local line=cursor[1]
   if line and own and type_of(reason)=="string" and sub(reason,1,#own+1)==own..":" then
    local rest=match(sub(reason,#own+2),"^%d+: (.*)$")
    if rest then reason="Luaris source line "..line..": "..rest end
   end
   raise(reason,0)
  end
  return unpack(values,2,values.n)
 end
end)({pack},{unpack},pcall,error,type,string.sub,string.match)
"#, handler=shared.native_error_handler(), pack=shared.portable_pack, unpack=shared.portable_unpack));
    }
    if shared.executor.is_some() {
        let runtime=shared_vm::runtime(shared, &mut names, config.lua51);
        if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] VM shared driver: {} bytes",runtime.len());}
        prologue.push_str(&runtime);
    }
    prologue.push_str(&bootstrap);
    if !context_terms.is_empty() {
        prologue.push_str(&context_terms[0]);
        let context = shared.context_value.as_ref().expect("bootstrap context");
        let failure = shared.integrity_failure.as_deref().unwrap_or("error");
        prologue.push_str(&format!(
            "if {context}~={} then {failure}(\"LUARIS_VM_BOOT\") end\n",
            shared.context_expected
        ));
    }

    // Legacy prototype builders can close over new-family factories, and new
    // factories can refer back to legacy prototypes. Declare the lexical cell
    // factory cache before either builder; initialize it in the existing order.
    if !shared.cell_programs.lock().expect("cell VM programs").is_empty() {
        prologue.push_str(&format!("local {}\n",shared.cells));
    }
    let prototype_binding=if shared.executor.is_some() {
        // Declare the cache before the grafted builders capture it.
        let (source,binding)=shared_vm::factory_cache(shared,&mut names,&shared.prototypes,"",true);
        prologue.push_str(&source);
        Some(binding)
    } else {None};
    if !shared
        .onyx_programs
        .lock()
        .expect("Onyx programs")
        .is_empty()
    {
        let before=prologue.len();
        let programs = shared.onyx_programs.lock().expect("Onyx programs");
        let wide_parameters=programs.iter().any(|(program,_)|program.parameters>MAX_DIRECT_ONYX_PARAMETERS && program.has_vararg);
        let mut entries = vec![String::new(); programs.len()];
        let denied = if shared.quiet_onyx_revocation {
            format!("if not ({}) then __onyx_stop() end ",onyx_owner_expression(shared))
        } else { String::new() };
        let inline_check = format!("if not alive or not ({}) then {denied}__onyx_fail(\"ONYX_REVOKED\") end", onyx_guard_expression(shared));
        let entry_check = inline_check.replace("__onyx_stop()", "return");
        let registry=shared.revocation_state.as_ref().map(|s|format!("{s}.v")).unwrap_or_else(||"nil".to_owned());
        let failure=shared.integrity_failure.as_deref().unwrap_or("error");
        // Iterating programs keep their resumable dispatch template; simple
        // programs retain the scalar fast path instead of inheriting its cost.
        for iteration in [false,true] {
            let group=programs.iter().filter(|(p,_)|p.has_iteration()==iteration).map(|(p,_)|p).collect::<Vec<_>>();
            if group.is_empty() { continue; }
            let factory=names.fresh();
            let factory_seed=function_seed(shared.executor_seed ^ 0x4F4E_5958_5348_4152,u64::from(iteration));
            let mut code=crate::onyx_vm::emit_shared_factory(&group,factory_seed)
                .replace("invoke=function(prototype,up,...)\n  check()", "invoke=function(prototype,up,...)\n  __ONYX_ENTRY__")
                .replace("function(...) check() local result=tuple(implementation(...))", "function(...) __ONYX_ENTRY__ local result=tuple(implementation(...))")
                .replace("__onyx_factory",&factory)
                .replace(crate::onyx_vm::TABLE_SHAPE_RUNTIME,&shared.table_factory())
                .replace("local function check()","local function unused_guard_hook()")
                .replace("__onyx_build(check,unpack)",&format!("__onyx_build(function() {inline_check} end,unpack)"))
                .replace("__ONYX_ENTRY__", &entry_check);
            code=inline_owned_check_calls(&code,&inline_check);
            if config.lua51 { code=yieldable_lua51_onyx(code); }
            code = onyx_environment(code, config.static_environment);
            if let Some(dynamic)=&shared.dynamic_environment {
                code=code.replace(
                    "stack[sp]=function(...) return invoke(child,captures,...) end",
                    &format!("stack[sp]={}(function(...) return {} end,true)",dynamic.register,dynamic.preserve_frame("invoke(child,captures,...)")))
                    .replace(&format!("stack[sp]=function(...) {entry_check} local result=tuple(implementation(...)) {inline_check} return unpack(result,1,result.n) end"),
                        &format!("stack[sp]={}(function(...) {entry_check} {}(implementation,false,nil,true) local result=tuple(implementation(...)) {inline_check} return unpack(result,1,result.n) end,true)",dynamic.register,dynamic.register));
            }
            if shared.quiet_onyx_revocation {
                // Only the private owner-stop token is quiet; integrity and user errors still propagate.
                // Lua 5.1 cannot catch a yielding invocation on the caller's coroutine.
                let signal=owner_stop_signal(shared,config);
                let caught=signal.as_deref().unwrap_or("__onyx_stop");
                let stop=if config.lua51 {"\"ONYX_REVOKED\""}else{caught};
                let boundary=if signal.is_some() {format!("if not ({}) then return end",onyx_owner_expression(shared))}else{String::new()};
                let result_boundary=if signal.is_some() {format!("if not ({}) then return end",onyx_owner_expression(shared))}else{String::new()};
                code=code.replace("local alive=true", &format!("local alive=true\n local function __onyx_stop() raise({stop},0) end"))
                    .replace("if not ok then mapped_error(policy,1,reason) end", &format!("if not ok then if reason=={caught} then return end mapped_error(policy,1,reason) end\n   {boundary}"))
                    .replace("frame[5]=nil\n     mapped_error(policy,pc,reason)", &format!("frame[5]=nil\n     if reason=={caught} then return end\n     mapped_error(policy,pc,reason)"))
                    .replace(&format!("frame[5]=nil\n    {inline_check}"), &format!("frame[5]=nil\n    {result_boundary}\n    {inline_check}"));
                if signal.is_some() {
                    code=code.replace(&format!("local result=tuple(implementation(...)) {inline_check} return unpack(result,1,result.n)"),
                        &format!("local result=pack(protect(implementation,...)) if not result[1] then local reason=result[2] clear(result) if reason=={caught} then return end raise(reason,0) end if not ({}) then clear(result) return end own(result) {inline_check} return unpack(result,2,result.n)",onyx_owner_expression(shared)));
                }
            }
            prologue.push_str(&code);
            prologue.push('\n');
            for (position,(program,seed)) in programs.iter().enumerate().filter(|(_, (p,_))|p.has_iteration()==iteration) {
                let prototype=crate::onyx_vm::emit_prototype_builder(program,*seed,factory_seed);
                entries[position]=format!("function() local _,_,bind={factory}({},nil,nil,{registry},{failure},true,{prototype}) return bind end",onyx_guard(shared));
            }
        }
        let (cache,_)=shared_vm::factory_cache(shared,&mut names,&shared.onyx,&entries.join(","),false);
        prologue.push_str(&cache);
        if wide_parameters {
            let (bind,capture,args,count,tail,i)=(names.fresh(),names.fresh(),names.fresh(),names.fresh(),names.fresh(),names.fresh());
            prologue.push_str(&format!("{}[-1]=function({bind},{capture},{args},{count},...) local {tail}={}(...) for {i}=1,{tail}.n do {args}[{count}+{i}]={tail}[{i}] end return {bind}({capture},{}({args},1,{count}+{tail}.n)) end\n",shared.onyx,shared.portable_pack,shared.portable_unpack));
        }
        if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] VM Onyx factories: {} bytes",prologue.len()-before);}
    }
    let (runtime,cell_packets)=cells::runtime(shared,config);
    if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] VM cell factories: {} bytes",runtime.len());}
    prologue.push_str(&runtime);
    anchor_names.push("...".to_owned());
    anchor_values.push("...".to_owned());
    let (skip_begin, skip_end) = skip_proxify_markers();
    let wrapper = format!(
        "{skip_begin}\nreturn(function({})\n{}\nend)({})\n{skip_end}\n",
        anchor_names.join(","),
        prologue,
        anchor_values.join(",")
    );
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        eprintln!("[profile] VM shell: {} bytes; body: {} bytes",wrapper.len(),print(&ast).len());
    }
    let shell=parse(&wrapper)?;
    let shell=if cell_packets.is_empty(){shell}else{cells::graft_targets(shell,&shared.cells,shared_vm::factory_fields(cell_packets)?)};
    let factories=if let Some(binding)=prototype_binding {
        Some((binding,shared_vm::prototype_fields(shared)?))
    } else {None};
    let result = graft_runtime_body(shell,ast,factories).update_positions();
    STARTUP_FAMILIES.with(|families| {
        let mut families = families.borrow_mut();
        for family in admission {
            if !families.contains(&family) { families.push(family); }
        }
    });
    Ok(result)
}

/// Move the existing program under the runtime without reparsing its VM trees.
fn graft_runtime_body(shell:full_moon::ast::Ast, mut source:full_moon::ast::Ast,factories:Option<(String,full_moon::ast::punctuated::Punctuated<Field>)>)->full_moon::ast::Ast {
    use full_moon::tokenizer::{Token,TokenReference};
    struct Graft {body:Option<Block>,prefix:Option<Block>,eof:Vec<Token>,depth:usize,factories:Option<(String,full_moon::ast::punctuated::Punctuated<Field>)>}
    impl VisitorMut for Graft {
        fn visit_function_body(&mut self,body:FunctionBody)->FunctionBody {self.depth+=1;body}
        fn visit_block(&mut self,block:Block)->Block {
            if self.depth==1 && self.body.is_some() && self.prefix.is_none() {
                self.prefix=Some(block);
                Block::new()
            } else {block}
        }
        fn visit_function_body_end(&mut self,body:FunctionBody)->FunctionBody {
            let body=if self.depth==1 && self.body.is_some() {
                let prefix=self.prefix.take().expect("runtime prefix");
                let prefix=if let Some((binding,fields))=self.factories.take() {shared_vm::graft_prototypes(prefix,&binding,fields)}else{prefix};
                let (prefix,last)=crate::util::take_block_statements(prefix);
                assert!(last.is_none(),"runtime prefix cannot return before customer code");
                let block=crate::util::prepend_block_statements(self.body.take().expect("one protected root"),prefix);
                let end=body.end_token();
                let mut leading=std::mem::take(&mut self.eof);
                leading.extend(end.leading_trivia().cloned());
                let end=TokenReference::new(leading,end.token().clone(),end.trailing_trivia().cloned().collect());
                body.with_block(block).with_end_token(end)
            } else {body};
            self.depth-=1;
            body
        }
    }
    let eof=source.eof().leading_trivia().chain(source.eof().trailing_trivia()).cloned().collect();
    let mut graft=Graft {body:Some(std::mem::take(source.nodes_mut())),prefix:None,eof,depth:0,factories};
    let shell=graft.visit_ast(shell);
    assert!(graft.body.is_none(),"runtime shell must have an outer function");
    shell
}

struct FnVisitor {
    reserved: std::collections::HashSet<String>,
    seed: u64,
    config: BytecodeVmConfig,
    shared: SharedRuntime,
    n: u64,
    opaque_depth: usize,
}

fn owner_stop_signal(shared:&SharedRuntime,config:&BytecodeVmConfig)->Option<String> {
    if config.lua51 || !shared.quiet_onyx_revocation {return None;}
    shared.revocation_state.as_ref().map(|state|format!("{state}.s"))
}

fn onyx_owner_expression(shared: &SharedRuntime) -> String {
    if let Some(state) = &shared.revocation_state {
        let current = shared
            .revocation_current_thread
            .as_ref()
            .expect("owner primitive");
        return format!(
            "(not {state}.r or ({state}.o~=nil and {current}()=={state}.o))"
        );
    }
    "true".to_owned()
}
fn onyx_guard_expression(shared: &SharedRuntime) -> String {
    let mut checks = vec![onyx_owner_expression(shared)];
    if let Some(context) = &shared.context_value {
        checks.push(format!("({context}=={})", shared.context_expected));
    }
    checks.join(" and ")
}
fn onyx_guard(shared: &SharedRuntime) -> String {
    format!("function() return {} end", onyx_guard_expression(shared))
}

fn shared_fallback_config(config: &BytecodeVmConfig, shared: &SharedRuntime) -> VmFallbackConfig {
    VmFallbackConfig {
        decoy_block_count: config.decoy_block_count,
        poison_decoys: config.poison_decoys,
        state_chaining: config.state_chaining,
        dispatch_lanes: config.dispatch_lanes,
        revocation_state: shared.revocation_state.clone(),
        revocation_current_thread: shared.revocation_current_thread.clone(),
        integrity_failure: shared.integrity_failure.clone(),
        portable_pack: Some(shared.portable_pack.clone()),
        portable_unpack: Some(shared.portable_unpack.clone()),
        context_value: shared.context_value.clone(),
        context_expected: shared.context_expected,
        generated_body_marker: Some(shared.generated_body_marker.clone()),
        shared_executor: Some(SharedFallback {
            runtime: shared.clone(),
            config: config.clone(),
        }),
        native_error_handler: Some(shared.native_error_handler()),
        error_handling: config.error_handling && !config.lua51,
    }
}

struct OnyxVisitor {
    seed: u64,
    config: BytecodeVmConfig,
    shared: SharedRuntime,
    reserved: HashSet<String>,
    n: u64,
    opaque_depth: usize,
    pending_method: bool,
}

impl VisitorMut for OnyxVisitor {
    fn visit_function_declaration(&mut self, declaration: full_moon::ast::FunctionDeclaration) -> full_moon::ast::FunctionDeclaration {
        self.pending_method=declaration.name().method_name().is_some();
        declaration
    }
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let method=std::mem::take(&mut self.pending_method);
        if self.opaque_depth > 0 {
            self.opaque_depth += 1;
            return body;
        }
        if luaris_ast::provenance::is_generated_kernel(&body) {
            return body;
        }
        if let Some(family)=crate::function_profiles::selected_vm(&body)
            .and_then(crate::function_profiles::FunctionVm::implementation)
            .and_then(VmImplementation::cell_family) {
            let rewritten=cells::rewrite(body,method,family,self);
            self.opaque_depth=1;
            return rewritten;
        }
        if crate::function_profiles::selected_vm(&body)
            != Some(crate::function_profiles::FunctionVm::Onyx)
        {
            return body;
        }
        let mut program = crate::onyx_vm::compile_function_target(&body, self.config.lua51)
            .unwrap_or_else(|| std::panic::panic_any(UnsupportedOnyxInput {
                source_line: luaris_ast::source_map::line(&body),
            }));
        let body = body.with_block(Block::new());
        if !self.config.error_handling { program.clear_source_lines(); }
        program.set_intense_structure(self.config.intense_structure);
        self.n += 1;
        let seed = function_seed(self.seed ^ 0x4F4E_5958, self.n);
        let mut ng = NameGen::new(seed, self.reserved.clone());
        program.prepare_external(&mut |ast, free_names| {
            let captures = ng.fresh();
            let bindings = free_names
                .iter()
                .enumerate()
                .map(|(index, name)| (name.clone(), format!("{captures}[{}][1]", index + 1)))
                .collect();
            let ast = crate::global_proxy::rewrite_free_bindings(ast, &bindings, seed);
            let mut reserved = self.reserved.clone();
            reserved.extend(all_identifier_texts(&ast));
            let ast = OnyxVisitor {
                seed,
                config: self.config.clone(),
                shared: self.shared.clone(),
                reserved: reserved.clone(),
                n: 0,
                opaque_depth: 0,
                pending_method: false,
            }
            .visit_ast(ast);
            let ast = FnVisitor {
                seed,
                config: self.config.clone(),
                shared: self.shared.clone(),
                reserved,
                n: 0,
                opaque_depth: 0,
            }
            .visit_ast(ast);
            let ast = crate::vmify::apply_function_fallback(
                ast,
                seed,
                shared_fallback_config(&self.config, &self.shared),
            );
            format!("function({captures}) {} end", print(&ast))
        });
        let literal_usage=program.literal_usage();
        let (slot, write, value) = (ng.fresh(), ng.fresh(), ng.fresh());
        let capture = crate::onyx_vm::capture_bridge(&program.free_names,&program.capture_access,&slot,&write,&value,&onyx_owner_expression(&self.shared));
        let index = {
            let mut programs = self.shared.onyx_programs.lock().expect("Onyx programs");
            programs.push((program, seed));
            programs.len()
        };
        let parameters:Vec<String> = body
            .parameters()
            .iter()
            .filter_map(|p| match p { full_moon::ast::Parameter::Name(token)=>Some(token.token().to_string()),_=>None })
            .collect();
        let has_vararg=body.parameters().len()!=parameters.len();
        let invoke=if parameters.len()>MAX_DIRECT_ONYX_PARAMETERS {
            // Reuse a copied parameter: wide signatures have no room for another local or argument span.
            let values=&parameters[0];
            let mut setup=format!("{values}={{{values}}} ");
            for (i,name) in parameters.iter().enumerate().skip(1) {
                let original=if name==values {format!("{values}[1]")}else{name.clone()};
                setup.push_str(&format!("{values}[{}]={original} ",i+1));
            }
            let count=parameters.len();
            if has_vararg {
                format!("{setup}return {}[-1]({}[{index}],{capture},{values},{count},...)",self.shared.onyx,self.shared.onyx)
            } else {
                format!("{setup}return {}[{index}]({capture},{}({values},1,{count}))",self.shared.onyx,self.shared.portable_unpack)
            }
        } else {
            let mut arguments=parameters;
            if has_vararg { arguments.push("...".into()); }
            let args=arguments.join(",");
            let comma=if args.is_empty() {""}else{","};
            format!("return {}[{index}]({capture}{comma}{args})",self.shared.onyx)
        };
        let failure=self.shared.integrity_failure.as_deref().unwrap_or("error");
        let denied=if self.shared.quiet_onyx_revocation {format!("if not ({}) then return end ",onyx_owner_expression(&self.shared))}else{String::new()};
        let (prefix,invoke)=self.shared.dynamic_environment.as_ref().map(|dynamic|(dynamic.entry_prefix(),dynamic.preserve_return(&invoke))).unwrap_or_else(||(String::new(),invoke));
        let source=format!("--{}\n{prefix}if not ({}) then {denied}{failure}(\"ONYX_REVOKED\",0) end {invoke}",self.shared.generated_body_marker,onyx_guard_expression(&self.shared));
        let mut ast = parse(&source).expect("generated Onyx invocation must parse");
        literal_usage.commit();
        self.opaque_depth = 1;
        body.with_block(std::mem::take(ast.nodes_mut()))
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        if self.opaque_depth > 0 {
            self.opaque_depth -= 1;
        }
        body
    }
}

/// Domain-separated, avalanched seed for each function in this build. Keep
/// explicit seeds reproducible, without giving adjacent VMs affine seed values.
fn function_seed(build_seed: u64, ordinal: u64) -> u64 {
    Rng::new(build_seed ^ ordinal.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x4655_4E43_564D_0001)
        .next()
}

impl VisitorMut for FnVisitor {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let generated=body.block().tokens().next().is_some_and(|token| token.leading_trivia().any(|trivia|matches!(trivia.token_type(),full_moon::tokenizer::TokenType::SingleLineComment{comment} if comment.as_str()==self.shared.generated_body_marker)));
        if self.opaque_depth > 0 || generated {
            self.opaque_depth += 1;
        }
        body
    }
    // Post-order: compile innermost functions first. A body whose nested
    // functions are already protected embeds them as closure factories.
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        if self.opaque_depth > 0 {
            self.opaque_depth -= 1;
            return body;
        }
        if crate::function_profiles::selected_vm(&body)
            == Some(crate::function_profiles::FunctionVm::None)
        {
            return body;
        }
        self.n = self
            .n
            .checked_add(1)
            .expect("bytecode VM function seed space exhausted");
        if luaris_ast::provenance::is_generated_kernel(&body) {
            if std::env::var_os("LUARIS_PROFILE").is_some() {
                eprintln!(
                    "[profile] vm function {}: owned kernel (native cases)",
                    self.n
                );
            }
            return body;
        }
        let params: Vec<String> = body
            .parameters()
            .iter()
            .filter_map(|p| match p {
                full_moon::ast::Parameter::Name(tr) => Some(tr.token().to_string()),
                _ => None,
            })
            .collect();
        let has_vararg = body.parameters().len() != params.len();
        if params.len() > MAX_BYTECODE_VM_PARAMETERS {
            crate::scope::native_literal_usage(&body,false).commit();
            return body;
        }
        let fn_seed = function_seed(self.seed, self.n);
        let mut ng = NameGen::new(fn_seed ^ 0x5EED, self.reserved.clone());
        let mut config = crate::function_profiles::from_body(&body)
            .map(|preset| preset.bytecode(&self.config))
            .unwrap_or_else(|| self.config.clone());
        if let Some(implementation) = crate::function_profiles::selected_vm(&body).and_then(crate::function_profiles::FunctionVm::implementation) {
            config.implementation = implementation;
        }
        let compiled = compile_function(
            body.block(),
            &params,
            has_vararg,
            &mut ng,
            fn_seed,
            &config,
            &self.shared,
            self.config.error_handling && crate::function_profiles::error_handling(&body).unwrap_or(!self.config.lua51),
        );
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!(
                "[profile] vm function {}: {}",
                self.n,
                if compiled.is_some() {
                    "primitive"
                } else {
                    "native cases"
                }
            );
        }
        match compiled {
            Some(src) => {
                // Release the original body before parsing its replacement.
                let body=body.with_block(Block::new());
                match parse(&src) {
                    Ok(mut ast) => body.with_block(std::mem::take(ast.nodes_mut())),
                    Err(error) => panic!("luaris bytecode_vm: compiled function failed to parse ({error:?}); refusing a silent fallback after code generation"),
                }
            },
            None => body,
        }
    }
}

/// Compile a function body's block into a VM interpreter block (the statements
/// that go *inside* the function, using the same parameters). Returns None on
/// any unsupported construct.
fn compile_function(
    block: &Block,
    params: &[String],
    has_vararg: bool,
    ng: &mut NameGen,
    seed: u64,
    config: &BytecodeVmConfig,
    shared: &SharedRuntime,
    error_handling: bool,
) -> Option<String> {
    let mut c = Compiler::new(ng, seed, config, shared);
    c.has_vararg = has_vararg;
    c.error_handling = error_handling;
    if closure_family(config.implementation) { c.boxed = closure_names(block, config.implementation != VmImplementation::Quartz); }
    // Params occupy the first registers.
    for p in params {
        let r = c.alloc();
        c.locals.push((p.clone(), r));
        c.params_snapshot.push((p.clone(), r));
    }
    for (p, r) in c.params_snapshot.clone() {
        if c.boxed.contains(&p) { c.box_register(r); }
    }
    // No source construct forces the statement-VM fallback any more, so its
    // tests mark the function instead.
    let forced = cfg!(test) && block.to_string().contains("__luaris_statement_vm");
    if forced || c.block(block).is_none() {
        crate::scope::native_block_literal_usage(block,params,has_vararg).commit();
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!("[profile] vm native reason: syntax");
        }
        return None;
    }
    // Large setup functions with closures or generic `for` move to Opal:
    // fully inlined Quartz blocks multiplied output size and load time.
    if c.nested_forms && c.code.len() > NESTED_FORM_BUDGET && config.implementation == VmImplementation::Quartz {
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!("[profile] vm family: Quartz to Opal ({} instructions)", c.code.len());
        }
        let opal = BytecodeVmConfig { implementation: VmImplementation::Opal, ..config.clone() };
        drop(c);
        return compile_function(block, params, has_vararg, ng, seed, &opal, shared, error_handling);
    }
    // Always terminate: guarantees pc never runs past the code table (a
    // forward jump to "after the last block" lands here), and returns nothing
    // when a function falls off its end.
    c.emit(RETNONE, 0, 0, 0, 0);
    if c.consts
        .iter()
        .any(|literal| !vm_codec::supported_literal(literal))
        || c.code.iter().any(|row| {
            row[1..]
                .iter()
                .any(|value| *value < -1 || *value >= STATE_MOD as i64 - 256)
        })
    {
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!(
                "[profile] vm native reason: representation (literals={}, operands={})",
                c.consts
                    .iter()
                    .filter(|v| !vm_codec::supported_literal(v))
                    .count(),
                c.code
                    .iter()
                    .filter(|row| row[1..]
                        .iter()
                        .any(|v| *v < -1 || *v >= STATE_MOD as i64 - 256))
                    .count()
            );
        }
        crate::scope::native_block_literal_usage(block,params,has_vararg).commit();
        return None;
    }
    if !error_handling { c.source_lines.fill(0); }
    c.hoist_numeric_loop_constants();
    c.fuse_instructions();
    let source=c.render();
    c.literal_usage.commit();
    Some(source)
}

/// Families whose compiler output is proven with captured-cell closures.
fn closure_family(implementation: VmImplementation) -> bool {
    matches!(implementation, VmImplementation::Quartz | VmImplementation::Opal)
}

/// Names a nested function of `block` reads or writes without binding them
/// itself. A local with one of these names may be captured, so each of its
/// declarations is boxed; every other local stays a plain register.
/// With `outlined_loops`, generic `for` bodies count as nested functions too:
/// families without ITERATE run them as closures over the loop variables.
fn closure_names(block: &Block, outlined_loops: bool) -> HashSet<String> {
    struct Bodies { depth: usize, loops: bool, bodies: Vec<(Vec<String>, Block)> }
    impl full_moon::visitors::Visitor for Bodies {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            if self.depth == 0 { self.bodies.push((closure_parameters(body, false), body.block().clone())); }
            self.depth += 1;
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) { self.depth -= 1; }
        fn visit_generic_for(&mut self, generic: &full_moon::ast::GenericFor) {
            if self.loops && self.depth == 0 {
                self.bodies.push((generic.names().iter().map(|name| name.token().to_string()).collect(), generic.block().clone()));
            }
        }
    }
    let mut bodies = Bodies { depth: 0, loops: outlined_loops, bodies: Vec::new() };
    full_moon::visitors::Visit::visit(block, &mut bodies);
    // A method's implicit `self` reads as free here; boxing an outer `self`
    // as well is only slower, never wrong.
    bodies.bodies.iter().filter_map(|(parameters, block)| closure_source(parameters, block)).flat_map(|(_, free)| free).collect()
}

fn closure_parameters(body: &FunctionBody, method: bool) -> Vec<String> {
    let mut parameters = Vec::new();
    if method { parameters.push("self".to_owned()); }
    for parameter in body.parameters() {
        parameters.push(match parameter {
            full_moon::ast::Parameter::Name(name) => name.token().to_string(),
            _ => "...".to_owned(),
        });
    }
    parameters
}

/// The closure as `return function(params) body end`, plus the names it uses
/// without binding them.
fn closure_source(parameters: &[String], block: &Block) -> Option<(full_moon::ast::Ast, Vec<String>)> {
    free_names(parse(&format!("return function({}){}\nend", parameters.join(","), block)).ok()?)
}

/// A child left native (an owned kernel, `vm:none`, a wide signature or its
/// own fallback) is copied verbatim, so its parent still compiles. Owned
/// kernels keep their annotation in the parameter parentheses, and the tag
/// lets the statement-VM pass still protect the child inside its parent.
fn verbatim_source(body: &FunctionBody, method: bool, marker: &str) -> Option<(full_moon::ast::Ast, Vec<String>)> {
    use full_moon::ast::punctuated::{Pair, Punctuated};
    use full_moon::tokenizer::{Token, TokenReference, TokenType};
    let body = if method {
        let receiver = full_moon::ast::Parameter::Name(TokenReference::new(Vec::new(), Token::new(TokenType::Identifier { identifier: "self".into() }), Vec::new()));
        let mut parameters = Punctuated::new();
        parameters.push(if body.parameters().is_empty() { Pair::End(receiver) } else { Pair::Punctuated(receiver, TokenReference::symbol(",").ok()?) });
        for pair in body.parameters().pairs() { parameters.push(pair.clone()); }
        body.clone().with_parameters(parameters)
    } else {
        body.clone()
    };
    // The leading newline keeps the tag off the parameter line, where a
    // reparse would attach it to `)` instead of the body.
    let mut tagged = parse(&format!("\n--{marker}{}\n{}",crate::vmify::NATIVE_CHILD_SUFFIX, body.block())).ok()?;
    let body = body.with_block(std::mem::take(tagged.nodes_mut()));
    free_names(parse(&format!("return function{body}")).ok()?)
}

fn free_names(ast: full_moon::ast::Ast) -> Option<(full_moon::ast::Ast, Vec<String>)> {
    let info = crate::scope::analyze(&ast, 0);
    let mut free = info.global_reads.values().chain(info.global_writes.values()).cloned().collect::<Vec<_>>();
    free.sort_unstable();
    free.dedup();
    Some((ast, free))
}

/// Rewrites a generic `for` body into a closure body: `break` returns 1,
/// `continue` returns nothing and `return ...` returns 2 plus the packed values.
/// Statements of nested loops and functions keep their own meaning.
struct OutlinedBody { pack: String, loops: usize, functions: usize }

impl full_moon::visitors::VisitorMut for OutlinedBody {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody { self.functions += 1; body }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody { self.functions -= 1; body }
    fn visit_while(&mut self, node: full_moon::ast::While) -> full_moon::ast::While { self.loops += 1; node }
    fn visit_while_end(&mut self, node: full_moon::ast::While) -> full_moon::ast::While { self.loops -= 1; node }
    fn visit_repeat(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat { self.loops += 1; node }
    fn visit_repeat_end(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat { self.loops -= 1; node }
    fn visit_numeric_for(&mut self, node: full_moon::ast::NumericFor) -> full_moon::ast::NumericFor { self.loops += 1; node }
    fn visit_numeric_for_end(&mut self, node: full_moon::ast::NumericFor) -> full_moon::ast::NumericFor { self.loops -= 1; node }
    fn visit_generic_for(&mut self, node: full_moon::ast::GenericFor) -> full_moon::ast::GenericFor { self.loops += 1; node }
    fn visit_generic_for_end(&mut self, node: full_moon::ast::GenericFor) -> full_moon::ast::GenericFor { self.loops -= 1; node }
    fn visit_last_stmt(&mut self, node: full_moon::ast::LastStmt) -> full_moon::ast::LastStmt {
        use full_moon::ast::LastStmt;
        if self.functions > 0 { return node; }
        let replacement = match &node {
            LastStmt::Break(_) if self.loops == 0 => " return 1 ".to_owned(),
            LastStmt::Continue(_) if self.loops == 0 => " return ".to_owned(),
            LastStmt::Return(ret) => format!(" return 2,{}({}) ", self.pack, ret.returns()),
            _ => return node,
        };
        let ast = parse(&replacement).expect("outlined loop status return");
        ast.nodes().last_stmt().cloned().expect("outlined loop status return")
    }
}

// Quartz instruction ceiling for a function that creates closures or runs
// generic `for`; larger ones compile on Opal. Quartz runs such code about 2.5x
// faster, but its larger rows cost output size and load time. Functions this
// large are mostly run-once setup, so only they move.
const NESTED_FORM_BUDGET: usize = 1024;
// Capture slots at or above this value address a boxed local's cell register.
const CELL_SLOT: usize = 1 << 40;

struct Compiler {
    literal_usage:luaris_ast::provenance::LiteralUsage,
    // Empty constructors whose final shape Luau predicts from later assignments.
    table_shapes: HashMap<usize, i64>,
    locals: Vec<(String, usize)>, // name -> register (scoped: truncated on block exit)
    // Indexed-assignment addresses are already live across their RHS. Reuse
    // that exact key register for reads of the same lexical table/field,
    // without another plaintext materialization or extending its lifetime.
    assignment_keys: Vec<(usize, String, usize)>,
    consts: Vec<String>,          // Lua-literal source per constant
    const_slots: HashMap<String, usize>,
    code: Vec<[i64; 5]>, // [op,a,b,c,d]
    source_lines: Vec<usize>,
    source_line: usize,
    next_reg: usize,
    peak_reg: usize,
    ended: bool,
    rvar: String,
    kvar: String,
    cvar: String,
    pcvar: String,
    ivar: String,
    ovar: String,
    uvar: String,
    vararg_var: String,
    decoded_pc_var: String,
    next_pc_var: String,
    state_key_var: String,
    state_witness_var: String,
    witness_counter_var: String,
    // key*state_mask, carried across the dispatch loop so the identical product
    // is not recomputed at both the pc-mask (loop end) and pc-decode (loop top).
    key_mask_var: String,
    // Loop-invariant part of the per-instruction integrity polynomial
    // (tag + context + layout terms). Hoisted so every instruction is still
    // authenticated, without recomputing the constant subexpression per dispatch.
    integrity_const_var: String,
    layout_seal_var: String,
    lane_var: String,
    ret_slot_var: String,
    dummy_var: String,
    call_base_var: String,
    arg_count_var: String,
    result_count_var: String,
    args_var: String,
    loop_index_var: String,
    results_var: String,
    operand_left_var: String,
    operand_right_var: String,
    selector_var: String,
    capture_setter_var: String,
    captures: Vec<String>, // free names captured by their Lua identifier (globals + upvalues)
    // Locals named inside a nested function live in one-slot cells, so the
    // closure and this frame share every later read and write.
    boxed: HashSet<String>,
    // Set once a closure or generic `for` is compiled; see NESTED_FORM_BUDGET.
    nested_forms: bool,
    error_handling: bool,
    outlined_loops: u64,
    capture_slots: Vec<usize>,
    capture_lookup: HashMap<String, usize>,
    capture_access: HashMap<usize, (u64, u64)>,
    used_capture_slots: HashSet<usize>,
    capture_rng: Rng,
    params_snapshot: Vec<(String, usize)>,
    loops: Vec<LoopCtx>, // stack of enclosing loops for break/continue
    has_vararg: bool,
    opcodes: OpcodeMap,
    opcode_slot_mul: u64,
    opcode_slot_add: u64,
    config: BytecodeVmConfig,
    shared: SharedRuntime,
    state_mul: u64,
    state_add: u64,
    state_mask: u64,
    witness_mul: u64,
    key_witness_mul: u64,
    witness_add: u64,
    instruction_index_mul: u64,
    instruction_field_mul: [u64; 6],
    instruction_tag_add: u64,
    instruction_context_mul: u64,
    instruction_layout_mul: u64,
    layout_index_mul: u64,
    layout_field_mul: [u64; 6],
    layout_seal_add: u64,
    field_layout: [usize; 6],
    dispatch_weights: Option<[usize; 256]>,
    layout_seed: u64,
    loop_variant: u8,
    initial_state_key: u64,
    lane_mul: u64,
    lane_add: u64,
}

#[derive(Clone, Debug)]
struct OpcodeMap {
    semantic: [u8; OPCODE_COUNT],
    decoys: Vec<u8>,
}

impl OpcodeMap {
    fn new(rng: &mut Rng, decoy_count: u8) -> Self {
        let mut pool: Vec<u8> = (1..=250).collect();
        rng.shuffle(&mut pool);
        let mut semantic = [0u8; OPCODE_COUNT];
        semantic.copy_from_slice(&pool[..OPCODE_COUNT]);
        let start = OPCODE_COUNT;
        let end = start + usize::from(decoy_count);
        Self {
            semantic,
            decoys: pool[start..end].to_vec(),
        }
    }

    fn encode(&self, semantic: u8) -> u8 {
        debug_assert!((1..=OPCODE_COUNT as u8).contains(&semantic));
        self.semantic[usize::from(semantic - 1)]
    }
}

#[derive(Default)]
struct LoopCtx {
    breaks: Vec<usize>,    // JMP instruction indices to patch to after-loop
    continues: Vec<usize>, // JMP instruction indices to patch to the continue point
}

impl Compiler {
    fn new(ng: &mut NameGen, seed: u64, config: &BytecodeVmConfig, shared: &SharedRuntime) -> Self {
        let mut rng = Rng::new(seed ^ 0xB17E_C0DE);
        let opcodes = OpcodeMap::new(&mut rng, config.decoy_block_count);
        let state_mul = 17 + rng.next() % 81;
        let state_add = 1009 + rng.next() % 64_513;
        let state_mask = 3 + rng.next() % 29;
        let witness_mul = 17 + rng.next() % 67;
        let key_witness_mul = 19 + rng.next() % 71;
        let witness_add = 4099 + rng.next() % 61_423;
        let instruction_index_mul = 17 + rng.next() % 211;
        let instruction_field_mul = std::array::from_fn(|_| 19 + rng.next() % 223);
        let instruction_tag_add = 4099 + rng.next() % 61_423;
        let instruction_context_mul = 23 + rng.next() % 227;
        let instruction_layout_mul = 29 + rng.next() % 229;
        let layout_index_mul = 31 + rng.next() % 233;
        let layout_field_mul = std::array::from_fn(|_| 37 + rng.next() % 239);
        let layout_seal_add = 6151 + rng.next() % 59_377;
        let mut field_layout = [1usize, 2, 3, 4, 5, 6];
        rng.shuffle(&mut field_layout);
        let layout_seed = seed ^ rng.next() ^ 0x1a70_5ea1_d15c_a7c1;
        let loop_variant = (rng.next() % 3) as u8;
        let initial_state_key = 1024 + rng.next() % (STATE_MOD - 2048);
        const LANE_MULTIPLIERS: [u64; 13] = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
        let lane_mul = LANE_MULTIPLIERS[rng.next() as usize % LANE_MULTIPLIERS.len()];
        let lane_add = 1 + rng.next() % 97;
        // Independent stream: opcode masking does not consume randomness from
        // instruction placement, integrity coefficients or dispatcher layout.
        let mut opcode_rng = Rng::new(seed ^ 0x4F50_434F_4445_0001);
        let opcode_slot_mul = 257 + opcode_rng.next() % 65_279;
        let opcode_slot_add = opcode_rng.next() % STATE_MOD;
        Compiler {
            literal_usage:Default::default(),
            locals: Vec::new(),
            assignment_keys: Vec::new(),
            consts: Vec::new(),
            const_slots: HashMap::new(),
            code: Vec::new(),
            source_lines: Vec::new(),
            source_line: 0,
            next_reg: 0,
            peak_reg: 0,
            ended: false,
            rvar: ng.fresh(),
            kvar: ng.fresh(),
            cvar: ng.fresh(),
            pcvar: ng.fresh(),
            ivar: ng.fresh(),
            ovar: ng.fresh(),
            uvar: ng.fresh(),
            vararg_var: ng.fresh(),
            decoded_pc_var: ng.fresh(),
            next_pc_var: ng.fresh(),
            state_key_var: ng.fresh(),
            state_witness_var: ng.fresh(),
            witness_counter_var: ng.fresh(),
            key_mask_var: ng.fresh(),
            integrity_const_var: ng.fresh(),
            layout_seal_var: ng.fresh(),
            lane_var: ng.fresh(),
            ret_slot_var: ng.fresh(),
            dummy_var: ng.fresh(),
            call_base_var: ng.fresh(),
            arg_count_var: ng.fresh(),
            result_count_var: ng.fresh(),
            args_var: ng.fresh(),
            loop_index_var: ng.fresh(),
            results_var: ng.fresh(),
            operand_left_var: ng.fresh(),
            operand_right_var: ng.fresh(),
            selector_var: ng.fresh(),
            capture_setter_var: ng.fresh(),
            captures: Vec::new(),
            boxed: HashSet::new(),
            nested_forms: false,
            error_handling: false,
            outlined_loops: 0,
            capture_slots: Vec::new(),
            capture_lookup: HashMap::new(),
            capture_access: HashMap::new(),
            used_capture_slots: HashSet::new(),
            capture_rng: Rng::new(seed ^ 0xCA97_0E55),
            params_snapshot: Vec::new(),
            loops: Vec::new(),
            table_shapes: HashMap::new(),
            has_vararg: false,
            opcodes,
            opcode_slot_mul,
            opcode_slot_add,
            config: config.clone(),
            shared: shared.clone(),
            state_mul,
            state_add,
            state_mask,
            witness_mul,
            key_witness_mul,
            witness_add,
            instruction_index_mul,
            instruction_field_mul,
            instruction_tag_add,
            instruction_context_mul,
            instruction_layout_mul,
            layout_index_mul,
            layout_field_mul,
            layout_seal_add,
            field_layout,
            dispatch_weights: None,
            layout_seed,
            loop_variant,
            initial_state_key,
            lane_mul,
            lane_add,
        }
    }

    /// Slot into the upvalue table `u` for a captured free name. Sparse mode
    /// deliberately avoids the sequential closure layout devirtualizers expect.
    fn capture(&mut self, name: &str) -> usize {
        if let Some(cell) = self.cell_reg(name) {
            return CELL_SLOT + cell;
        }
        if let Some(slot) = self.capture_lookup.get(name) {
            return *slot;
        }
        self.captures.push(name.to_string());
        let slot = if self.config.sparse_upvalues {
            loop {
                let candidate = 257 + (self.capture_rng.next() % 16_776_685) as usize;
                if self.used_capture_slots.insert(candidate) {
                    break candidate;
                }
            }
        } else {
            self.captures.len()
        };
        self.capture_slots.push(slot);
        self.capture_lookup.insert(name.to_owned(), slot);
        let read = 1 + self.capture_rng.next() % (STATE_MOD - 257);
        let mut write = 1 + self.capture_rng.next() % (STATE_MOD - 257);
        while write == read {
            write = 1 + self.capture_rng.next() % (STATE_MOD - 257);
        }
        self.capture_access.insert(slot, (read, write));
        slot
    }

    fn alloc(&mut self) -> usize {
        let r = self.next_reg;
        self.next_reg += 1;
        r
    }

    /// 1-based Lua position of the NEXT instruction to be emitted. Jump targets
    /// use this because `pc` indexes the code table 1-based (see the interpreter).
    fn label(&self) -> i64 {
        self.code.len() as i64 + 1
    }

    fn emit(&mut self, op: u8, a: i64, mut b: i64, mut c: i64, d: i64) -> usize {
        if (op == GETUP || op == SETUP) && b as usize >= CELL_SLOT {
            let cell = b - CELL_SLOT as i64;
            let one = self.konst("1".to_owned()) as i64;
            // Scratch above every live register, the cell and the value.
            let scratch = (self.next_reg as i64).max(a + 1).max(cell + 1);
            self.peak_reg = self.peak_reg.max(scratch as usize + 1);
            if op == GETUP {
                let key = if a == cell { scratch } else { a };
                self.emit(LOADK, key, one, 0, 0);
                return self.emit(GETTABLE, a, cell, key, 0);
            }
            self.emit(LOADK, scratch, one, 0, 0);
            return self.emit(SETTABLE, cell, scratch, a, 0);
        }
        if op == GETUP || op == SETUP {
            let access = self.capture_access[&(b as usize)];
            c = if op == GETUP { access.0 } else { access.1 } as i64;
        }
        self.peak_reg = self.peak_reg.max(self.next_reg);
        let op = match op {
            BIN if (1..=BINARY_OPERATORS.len() as i64).contains(&c) => {
                let specialized = BINARY_OPCODE_BASE + c as u8 - 1;
                // The dedicated handler no longer reads an operator selector;
                // do not leave its old, unshuffled semantic number in the row.
                c = 0;
                specialized
            }
            UN if (1..=UNARY_OPERATORS.len() as i64).contains(&b) => {
                let specialized = UNARY_OPCODE_BASE + b as u8 - 1;
                b = 0;
                specialized
            }
            RETCALL if (0..=6).contains(&b) && d == 0 => {
                let specialized = FIXED_RETCALL_BASE + b as u8;
                b = 0;
                specialized
            }
            _ => op,
        };
        self.code
            .push([i64::from(self.opcodes.encode(op)), a, b, c, d]);
        self.source_lines.push(self.source_line);
        self.code.len() - 1
    }

    // Returns a 1-based index (constants render as a Lua array literal `{...}`,
    // which is 1-indexed; registers are a separate table indexed from 0).
    fn konst(&mut self, lit: String) -> usize {
        if let Some(slot) = self.const_slots.get(&lit) {
            return *slot;
        }
        let slot = self.consts.len() + 1;
        self.const_slots.insert(lit.clone(), slot);
        self.consts.push(lit);
        slot
    }

    fn cell_reg(&self, name: &str) -> Option<usize> {
        if !self.boxed.contains(name) { return None; }
        self.locals.iter().rev().find(|(n, _)| n == name).map(|(_, r)| *r)
    }

    /// Replace the value in `register` with a fresh one-slot cell holding it.
    fn box_register(&mut self, register: usize) {
        let cell = self.next_reg.max(register + 1);
        let key = cell + 1;
        self.peak_reg = self.peak_reg.max(key + 1);
        let one = self.konst("1".to_owned()) as i64;
        self.emit(NEWTABLE, cell as i64, 0, 0, 0);
        self.emit(LOADK, key as i64, one, 0, 0);
        self.emit(SETTABLE, cell as i64, key as i64, register as i64, 0);
        self.emit(MOVE, register as i64, cell as i64, 0, 0);
    }

    /// Bind a declared local, boxing it when a nested function may capture it.
    fn declare_local(&mut self, name: String, register: usize) {
        if self.boxed.contains(&name) { self.box_register(register); }
        self.locals.push((name, register));
    }

    /// Create a closure from an already-protected child body. The child keeps
    /// its own VM; captured locals of this frame become cells passed to a
    /// factory that lives in the live capture accessor, so every other free
    /// name still resolves lexically exactly as it did in the source.
    fn closure(&mut self, body: &FunctionBody, method: bool, dst: usize) -> Option<()> {
        let marker = &self.shared.generated_body_marker;
        let generated = body.block().tokens().next().is_some_and(|token| token.leading_trivia().any(|trivia| matches!(trivia.token_type(), full_moon::tokenizer::TokenType::SingleLineComment { comment } if comment.as_str() == marker)));
        // Native children (owned kernels, `vm:none`, fallbacks) embed verbatim.
        if !closure_family(self.config.implementation) { return None; }
        let (ast, free) = if generated { closure_source(&closure_parameters(body, method), body.block())? } else { verbatim_source(body, method, &self.shared.generated_body_marker)? };
        self.nested_forms = true;
        let mut cells = Vec::new();
        for name in free {
            if let Some(cell) = self.cell_reg(&name) {
                cells.push((name, cell));
            } else if self.local_reg(&name).is_some() {
                return None;
            }
        }
        let expression = if cells.is_empty() {
            print(&ast).trim().strip_prefix("return").expect("closure source starts with return").trim().to_owned()
        } else {
            let mut reserved = crate::scope::all_identifier_texts(&ast);
            self.shared.reserved_names(&mut reserved);
            let mut names = NameGen::new(self.layout_seed ^ 0x434C_4F53_5552_4553, reserved);
            let arguments = cells.iter().map(|_| names.fresh()).collect::<Vec<_>>();
            let bindings = cells.iter().zip(&arguments).map(|((name, _), argument)| (name.clone(), format!("{argument}[1]"))).collect();
            let ast = crate::global_proxy::rewrite_free_bindings(ast, &bindings, self.layout_seed);
            format!("function({})\n{}\nend", arguments.join(","), print(&ast))
        };
        let slot = self.capture(&expression);
        if cells.is_empty() {
            self.emit(GETUP, dst as i64, slot as i64, 0, 0);
            return Some(());
        }
        let saved = self.next_reg;
        let factory = saved.max(dst + 1);
        self.next_reg = factory + 1 + cells.len();
        self.emit(GETUP, factory as i64, slot as i64, 0, 0);
        for (offset, (_, cell)) in cells.iter().enumerate() {
            self.emit(MOVE, (factory + 1 + offset) as i64, *cell as i64, 0, 0);
        }
        self.emit(CALL, factory as i64, cells.len() as i64, 1, 0);
        self.emit(MOVE, dst as i64, factory as i64, 0, 0);
        self.next_reg = saved;
        Some(())
    }

    /// Luau formats each `{expression}` with `%*`, as `string.format` does.
    /// The prologue binds the format function, so customer locals named
    /// `string` cannot change it.
    fn interpolate(&mut self, string: &full_moon::ast::luau::InterpolatedString, dst: usize) -> Option<()> {
        let format = crate::onyx_vm::interpolation_format(string)?;
        let expressions = string.expressions().collect::<Vec<_>>();
        let saved = self.next_reg;
        let base = saved.max(dst + 1);
        self.next_reg = base + 2 + expressions.len();
        let slot = self.capture(&self.shared.portable_format.clone());
        self.emit(GETUP, base as i64, slot as i64, 0, 0);
        let literal = self.konst(crate::string_encrypt::lua_bytes(&format));
        self.emit(LOADK, (base + 1) as i64, literal as i64, 0, 0);
        for (offset, expression) in expressions.iter().enumerate() {
            self.expr(expression, base + 2 + offset)?;
        }
        self.emit(CALL, base as i64, (expressions.len() + 1) as i64, 1, 0);
        self.emit(MOVE, dst as i64, base as i64, 0, 0);
        self.next_reg = saved;
        Some(())
    }

    fn local_reg(&self, name: &str) -> Option<usize> {
        if self.boxed.contains(name) { return None; }
        self.locals
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, r)| *r)
    }

    /// Compile expression `e` into register `dst`.
    fn expr(&mut self, e: &Expression, dst: usize) -> Option<()> {
        let previous = self.source_line;
        self.source_line = match e {
            Expression::BinaryOperator { binop, .. } => luaris_ast::source_map::line(binop),
            Expression::UnaryOperator { unop, .. } => luaris_ast::source_map::line(unop),
            _ => luaris_ast::source_map::line(e),
        }.unwrap_or(previous);
        let result = self.expr_at_line(e, dst);
        self.source_line = previous;
        result
    }
    fn expr_at_line(&mut self, e: &Expression, dst: usize) -> Option<()> {
        if let Some(source)=luaris_ast::provenance::literal_reconstruction_source(e).filter(|source|vm_codec::supported_literal(source)) {
            self.literal_usage.consume(e);
            let k=self.konst(source);
            self.emit(LOADK,dst as i64,k as i64,0,0);
            return Some(());
        }
        if self.numeric_packet(e, dst)? { return Some(()); }
        match e {
            Expression::Number(tr) => {
                let k = self.konst(tr.token().to_string());
                self.emit(LOADK, dst as i64, k as i64, 0, 0);
            }
            Expression::String(tr) => {
                let k = self.konst(tr.token().to_string());
                self.emit(LOADK, dst as i64, k as i64, 0, 0);
            }
            Expression::Symbol(sym) => {
                let s = sym.token().to_string();
                let t = s.trim();
                if t == "true" {
                    self.emit(LOADBOOL, dst as i64, 1, 0, 0);
                } else if t == "false" {
                    self.emit(LOADBOOL, dst as i64, 0, 0, 0);
                } else if t == "nil" {
                    self.emit(LOADNIL, dst as i64, 0, 0, 0);
                } else if t == "..." && self.has_vararg {
                    // Scalar context (`local x=(...)`, arithmetic, indexed
                    // reads) observes only the first vararg. Expanding list
                    // contexts are rejected by their callers below.
                    self.emit(VARARG, dst as i64, 1, 0, 0);
                } else {
                    return None;
                }
            }
            Expression::BinaryOperator { lhs, binop, rhs } => {
                // and/or need short-circuit via jumps.
                match binop {
                    BinOp::And(_) => {
                        self.expr(lhs, dst)?;
                        let j = self.emit(TEST, dst as i64, 0, 0, 0); // if not dst -> skip rhs
                        self.expr(rhs, dst)?;
                        self.code[j][2] = self.label();
                    }
                    BinOp::Or(_) => {
                        self.expr(lhs, dst)?;
                        // if dst is truthy, skip rhs: TEST on `not dst` jumps past rhs.
                        let t = self.alloc();
                        self.emit(UN, t as i64, 2 /*not*/, dst as i64, 0);
                        let j = self.emit(TEST, t as i64, 0, 0, 0); // if not(not dst)=dst -> skip
                        self.next_reg -= 1;
                        self.expr(rhs, dst)?;
                        self.code[j][2] = self.label();
                    }
                    other => {
                        let code = binop_code(other)?;
                        // Expression evaluation cannot assign this frame's
                        // lexical locals. Borrow their register addresses;
                        // captures and indexed values still evaluate in order
                        // into snapshots because host calls may change them.
                        let scratch_base = self.next_reg;
                        let rb = if let Some(register) = self.borrowed_register(lhs) {
                            register
                        } else {
                            let register = self.alloc();
                            self.expr(lhs, register)?;
                            register
                        };
                        let rc = if let Some(register) = self.borrowed_register(rhs) {
                            register
                        } else {
                            let register = self.alloc();
                            self.expr(rhs, register)?;
                            register
                        };
                        self.emit(BIN, dst as i64, rb as i64, code as i64, rc as i64);
                        self.next_reg = scratch_base;
                    }
                }
            }
            Expression::UnaryOperator { unop, expression } => {
                let code = match unop {
                    UnOp::Minus(_) => 1,
                    UnOp::Not(_) => 2,
                    UnOp::Hash(_) => 3,
                    _ => return None,
                };
                let scratch_base = self.next_reg;
                let rb = if let Some(register) = self.borrowed_register(expression) {
                    register
                } else {
                    let register = self.alloc();
                    self.expr(expression, register)?;
                    register
                };
                self.emit(UN, dst as i64, code, rb as i64, 0);
                self.next_reg = scratch_base;
            }
            Expression::Parentheses { expression, .. } => {
                self.expr(expression, dst)?;
            }
            // Type assertions are erased at runtime by Luau.  Compiling the
            // underlying expression keeps typed source on the real bytecode
            // path instead of needlessly dropping the whole body to fallback.
            Expression::TypeAssertion { expression, .. } => {
                self.expr(expression, dst)?;
            }
            Expression::IfExpression(if_expression) => {
                self.compile_if_expression(if_expression, dst)?;
            }
            Expression::Var(v) => self.var_get(v, dst)?,
            Expression::FunctionCall(fc) => {
                self.call(fc.prefix(), &fc.suffixes().collect::<Vec<_>>(), dst, 1)?;
            }
            Expression::TableConstructor(tc) => {
                self.table_constructor(tc, dst)?;
            }
            Expression::Function(function) => self.closure(function.body(), false, dst)?,
            Expression::InterpolatedString(string) => self.interpolate(string, dst)?,
            _ => return None,
        }
        Some(())
    }

    fn borrowed_register(&self, expression: &Expression) -> Option<usize> {
        match expression {
            Expression::Var(Var::Name(name)) => self.local_reg(&name.token().to_string()),
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. } => self.borrowed_register(expression),
            _ => None,
        }
    }

    /// Compile Luau's expression-form conditional into ordinary VM jumps.
    /// Exactly one value branch is evaluated and written to `dst`.
    fn compile_if_expression(
        &mut self,
        if_expression: &full_moon::ast::luau::IfExpression,
        dst: usize,
    ) -> Option<()> {
        let scratch_base = self.next_reg.max(dst + 1);
        self.next_reg = scratch_base;
        let condition = self.alloc();
        self.expr(if_expression.condition(), condition)?;
        let mut false_jump = self.emit(TEST, condition as i64, 0, 0, 0);
        self.next_reg = scratch_base;

        self.expr(if_expression.if_expression(), dst)?;
        self.next_reg = self.next_reg.max(scratch_base);
        let mut end_jumps = vec![self.emit(JMP, 0, 0, 0, 0)];

        if let Some(elseifs) = if_expression.else_if_expressions() {
            for elseif in elseifs {
                self.code[false_jump][2] = self.label();
                self.next_reg = scratch_base;
                let condition = self.alloc();
                self.expr(elseif.condition(), condition)?;
                false_jump = self.emit(TEST, condition as i64, 0, 0, 0);
                self.next_reg = scratch_base;
                self.expr(elseif.expression(), dst)?;
                self.next_reg = self.next_reg.max(scratch_base);
                end_jumps.push(self.emit(JMP, 0, 0, 0, 0));
            }
        }

        self.code[false_jump][2] = self.label();
        self.next_reg = scratch_base;
        self.expr(if_expression.else_expression(), dst)?;
        let after = self.label();
        for jump in end_jumps.drain(..) {
            self.code[jump][1] = after;
        }
        self.next_reg = scratch_base;
        Some(())
    }

    fn table_constructor(
        &mut self,
        constructor: &full_moon::ast::TableConstructor,
        dst: usize,
    ) -> Option<()> {
        self.next_reg = self.next_reg.max(dst + 1);
        let predicted = self.table_shapes.get(&(constructor as *const full_moon::ast::TableConstructor as usize)).copied();
        let shape = if self.config.lua51 { 0 } else { predicted.unwrap_or_else(|| crate::onyx_vm::table_shape(constructor)) };
        self.emit(NEWTABLE, dst as i64, shape, 0, 0);
        let mut array_index = 1i64;
        let fields: Vec<&Field> = constructor.fields().iter().collect();
        for (field_index, field) in fields.iter().enumerate() {
            match field {
                Field::NoKey(value) => {
                    if field_index + 1 == fields.len() && expands_in_list(value) {
                        let tuple = self.alloc();
                        self.pack_expression(value, tuple)?;
                        self.emit(SETLIST_EXPAND, dst as i64, array_index, tuple as i64, 0);
                        self.next_reg = tuple;
                        continue;
                    }
                    let value_register = self.alloc();
                    self.expr(value, value_register)?;
                    let key_register = self.alloc();
                    let constant = self.konst(array_index.to_string());
                    self.emit(LOADK, key_register as i64, constant as i64, 0, 0);
                    self.emit(
                        SETTABLE,
                        dst as i64,
                        key_register as i64,
                        value_register as i64,
                        0,
                    );
                    self.next_reg -= 2;
                    array_index += 1;
                }
                Field::NameKey { key, value, .. } => {
                    let value_register = self.alloc();
                    self.expr(value, value_register)?;
                    let key_register = self.alloc();
                    let constant = self.konst(format!("\"{}\"", key.token()));
                    self.emit(LOADK, key_register as i64, constant as i64, 0, 0);
                    self.emit(
                        SETTABLE,
                        dst as i64,
                        key_register as i64,
                        value_register as i64,
                        0,
                    );
                    self.next_reg -= 2;
                }
                Field::ExpressionKey { key, value, .. } => {
                    // Luau evaluates the computed key before its value.  Keep
                    // both live until SETTABLE so side effects retain source
                    // order and each expression executes exactly once.
                    let key_register = self.alloc();
                    self.expr(key, key_register)?;
                    let value_register = self.alloc();
                    self.expr(value, value_register)?;
                    self.emit(
                        SETTABLE,
                        dst as i64,
                        key_register as i64,
                        value_register as i64,
                        0,
                    );
                    self.next_reg -= 2;
                }
                _ => return None,
            }
        }
        Some(())
    }

    /// Evaluate a Lua expression list and adjust it to an exact number of
    /// values.  Only the final unparenthesized call/vararg expands; missing
    /// values become nil and surplus expressions are still evaluated for side
    /// effects.  Output registers are contiguous from the current register.
    fn fixed_expression_list(
        &mut self,
        expressions: &[&Expression],
        value_count: usize,
    ) -> Option<Vec<usize>> {
        let base = self.next_reg;
        let outputs: Vec<usize> = (0..value_count).map(|_| self.alloc()).collect();
        let output_end = base + value_count;

        if expressions.is_empty() {
            for register in &outputs {
                self.emit(LOADNIL, *register as i64, 0, 0, 0);
            }
            return Some(outputs);
        }

        for (index, expression) in expressions.iter().enumerate() {
            let is_last = index + 1 == expressions.len();
            if index < value_count {
                let destination = outputs[index];
                if is_last {
                    let remaining = value_count - index;
                    match expression {
                        Expression::FunctionCall(call) => self.call(
                            call.prefix(),
                            &call.suffixes().collect::<Vec<_>>(),
                            destination,
                            remaining as i64,
                        )?,
                        _ if is_bare_vararg(expression) && self.has_vararg => {
                            for offset in 0..remaining {
                                self.emit(
                                    VARARG,
                                    (destination + offset) as i64,
                                    (offset + 1) as i64,
                                    0,
                                    0,
                                );
                            }
                        }
                        _ => {
                            self.expr(expression, destination)?;
                            for register in outputs.iter().skip(index + 1) {
                                self.emit(LOADNIL, *register as i64, 0, 0, 0);
                            }
                        }
                    }
                } else {
                    self.expr(expression, destination)?;
                }
                self.next_reg = self.next_reg.max(output_end);
            } else if is_last && matches!(expression, Expression::FunctionCall(_)) {
                let scratch = self.alloc();
                let Expression::FunctionCall(call) = expression else {
                    unreachable!()
                };
                self.call(
                    call.prefix(),
                    &call.suffixes().collect::<Vec<_>>(),
                    scratch,
                    0,
                )?;
                self.next_reg = output_end;
            } else if !is_bare_vararg(expression) {
                let scratch = self.alloc();
                self.expr(expression, scratch)?;
                self.next_reg = output_end;
            }
        }
        self.next_reg = output_end;
        Some(outputs)
    }

    fn var_get(&mut self, v: &Var, dst: usize) -> Option<()> {
        match v {
            Var::Name(tr) => {
                let name = tr.token().to_string();
                if let Some(r) = self.local_reg(&name) {
                    if r != dst {
                        self.emit(MOVE, dst as i64, r as i64, 0, 0);
                    }
                } else {
                    let u = self.capture(&name);
                    self.emit(GETUP, dst as i64, u as i64, 0, 0);
                }
            }
            Var::Expression(ve) => {
                // prefix + suffixes ending in an index/field
                self.prefix_suffixes_get(ve.prefix(), &ve.suffixes().collect::<Vec<_>>(), dst)?;
            }
            _ => return None,
        }
        Some(())
    }

    /// Resolve a prefix into `dst`.
    fn prefix_into(&mut self, p: &Prefix, dst: usize) -> Option<()> {
        match p {
            Prefix::Name(tr) => {
                let name = tr.token().to_string();
                if let Some(r) = self.local_reg(&name) {
                    if r != dst {
                        self.emit(MOVE, dst as i64, r as i64, 0, 0);
                    }
                } else {
                    let u = self.capture(&name);
                    self.emit(GETUP, dst as i64, u as i64, 0, 0);
                }
            }
            Prefix::Expression(e) => self.expr(e, dst)?,
            _ => return None,
        }
        Some(())
    }

    /// Resolve a complete scalar suffix chain into `dst`. Intermediate calls
    /// keep one result, enabling common forms such as `factory()().value` and
    /// `builder():finish().result` without leaving the bytecode path.
    fn prefix_suffixes_get(&mut self, p: &Prefix, suffixes: &[&Suffix], dst: usize) -> Option<()> {
        // Lexical frame registers cannot be assigned by host expressions (a
        // captured name uses a getter instead). Read an indexed local directly
        // rather than authenticating a redundant MOVE before every table read.
        // Calls still require their own contiguous argument/result window.
        let mut current = match p {
            Prefix::Name(name) if !suffixes.is_empty() => self.local_reg(&name.token().to_string()),
            _ => None,
        }.unwrap_or(dst);
        if current == dst { self.prefix_into(p, dst)?; }
        self.next_reg = self.next_reg.max(dst + 1); // reserve dst before temp keys
        for s in suffixes {
            match s {
                Suffix::Index(Index::Dot { name, .. }) => {
                    let literal = format!("\"{}\"", name.token());
                    if let Some((_, _, key)) = self.assignment_keys.iter().rev()
                        .find(|(table, field, _)| *table == current && field == &literal)
                    {
                        self.emit(GETTABLE, dst as i64, current as i64, *key as i64, 0);
                        current = dst;
                        continue;
                    }
                    let rk = self.alloc();
                    let ki = self.konst(literal);
                    self.emit(LOADK, rk as i64, ki as i64, 0, 0);
                    self.emit(GETTABLE, dst as i64, current as i64, rk as i64, 0);
                    current = dst;
                    self.next_reg -= 1;
                }
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    let base = self.next_reg;
                    let rk = if let Some(register) = self.borrowed_register(expression) {
                        register
                    } else {
                        let register = self.alloc();
                        self.expr(expression, register)?;
                        register
                    };
                    self.emit(GETTABLE, dst as i64, current as i64, rk as i64, 0);
                    current = dst;
                    self.next_reg = base;
                }
                Suffix::Call(call) => {
                    if current != dst { self.emit(MOVE, dst as i64, current as i64, 0, 0); }
                    self.call_loaded(call, dst, 1)?;
                    current = dst;
                }
                // Luau generic instantiation is erased at runtime.
                Suffix::TypeInstantiation(_) => {}
                _ => return None,
            }
        }
        if current != dst { self.emit(MOVE, dst as i64, current as i64, 0, 0); }
        Some(())
    }

    /// Compile a call expression (prefix + suffixes, last suffix is the call).
    /// Result base register = `dst`; keep `nres` results.
    fn call(&mut self, p: &Prefix, suffixes: &[&Suffix], dst: usize, nres: i64) -> Option<()> {
        let (last, rest) = suffixes.split_last()?;
        self.prefix_suffixes_get(p, rest, dst)?;
        let Suffix::Call(call) = last else {
            return None;
        };
        self.call_loaded(call, dst, nres)
    }

    fn pack_expression(&mut self, expression: &Expression, dst: usize) -> Option<()> {
        match expression {
            Expression::FunctionCall(call) => {
                self.call(call.prefix(), &call.suffixes().collect::<Vec<_>>(), dst, -1)
            }
            _ if is_bare_vararg(expression) && self.has_vararg => {
                self.emit(VARARG_PACK, dst as i64, 0, 0, 0);
                Some(())
            }
            _ => None,
        }
    }

    fn prepare_loaded_call(&mut self, call: &Call, dst: usize) -> Option<(i64, usize)> {
        let mut is_method = false;
        let mut delayed_method = None;
        let args = match call {
            Call::AnonymousCall(fa) => {
                self.next_reg = dst + 1;
                fa
            }
            Call::MethodCall(mc) => {
                is_method = true;
                // SELF: r[dst+1]=receiver(dst); r[dst]=receiver[name]
                let ki = self.konst(format!("\"{}\"", mc.name().token()));
                if self.config.lua51 {
                    self.emit(SELF, dst as i64, dst as i64, ki as i64, 0);
                } else {
                    delayed_method = Some(ki);
                }
                self.next_reg = dst + 2;
                mc.args()
            }
            _ => return None,
        };
        let mut nargs = if is_method { 1 } else { 0 };
        let mut tail = 0;
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                let expressions: Vec<&Expression> = arguments.iter().collect();
                for (index, a) in expressions.iter().enumerate() {
                    let rr = self.alloc();
                    if index + 1 == expressions.len() && expands_in_list(a) {
                        self.pack_expression(a, rr)?;
                        tail = rr + 1;
                    } else {
                        self.expr(a, rr)?;
                        nargs += 1;
                    }
                }
            }
            FunctionArgs::String(tr) => {
                let rr = self.alloc();
                let k = self.konst(tr.token().to_string());
                self.emit(LOADK, rr as i64, k as i64, 0, 0);
                nargs += 1;
            }
            FunctionArgs::TableConstructor(constructor) => {
                let rr = self.alloc();
                self.table_constructor(constructor, rr)?;
                nargs += 1;
            }
            _ => return None,
        }
        if let Some(ki) = delayed_method {
            self.emit(SELF, dst as i64, dst as i64, ki as i64, 0);
        }
        Some((nargs, tail))
    }

    fn call_loaded(&mut self, call: &Call, dst: usize, nres: i64) -> Option<()> {
        let previous = self.source_line;
        self.source_line = luaris_ast::source_map::line(call).unwrap_or(previous);
        let result = self.call_loaded_at_line(call, dst, nres);
        self.source_line = previous;
        result
    }
    fn call_loaded_at_line(&mut self, call: &Call, dst: usize, nres: i64) -> Option<()> {
        let (nargs, tail) = self.prepare_loaded_call(call, dst)?;
        self.emit(CALL, dst as i64, nargs, nres, tail as i64);
        self.next_reg = dst + nres.max(1) as usize;
        Some(())
    }

    fn block(&mut self, block: &Block) -> Option<()> {
        let saved_locals = self.locals.len();
        let saved_reg = self.next_reg;
        self.block_contents(block)?;
        self.locals.truncate(saved_locals);
        self.next_reg = saved_reg;
        Some(())
    }

    fn block_contents(&mut self, block: &Block) -> Option<()> {
        if !self.config.lua51 { crate::onyx_vm::predicted_table_shapes(block, &mut self.table_shapes); }
        for s in block.stmts() {
            self.stmt(s)?;
        }
        if let Some(last) = block.last_stmt() {
            self.source_line = luaris_ast::source_map::line(last).unwrap_or(self.source_line);
            match last {
                LastStmt::Return(r) => {
                    let exprs: Vec<&Expression> = r.returns().iter().collect();
                    self.emit_return(&exprs)?;
                }
                LastStmt::Break(_) => {
                    if self.loops.is_empty() {
                        return None;
                    }
                    let j = self.emit(JMP, 0, 0, 0, 0);
                    self.loops.last_mut().unwrap().breaks.push(j);
                    self.ended = true;
                }
                LastStmt::Continue(_) => {
                    if self.loops.is_empty() {
                        return None;
                    }
                    let j = self.emit(JMP, 0, 0, 0, 0);
                    self.loops.last_mut().unwrap().continues.push(j);
                    self.ended = true;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn emit_return(&mut self, exprs: &[&Expression]) -> Option<()> {
        if exprs.is_empty() {
            self.emit(RETNONE, 0, 0, 0, 0);
            self.ended = true;
            return Some(());
        }
        // `return f(args)` (single call) -> tail-return all results.
        if exprs.len() == 1 {
            if let Expression::FunctionCall(fc) = exprs[0] {
                let base = self.next_reg;
                if self.try_retcall(fc, base).is_some() {
                    self.ended = true;
                    return Some(());
                }
                self.next_reg = base;
            }
        }
        let base = self.next_reg;
        let mut tail = 0;
        let mut count = 0;
        for (i, e) in exprs.iter().enumerate() {
            let r = base + i;
            self.alloc();
            if i + 1 == exprs.len() && expands_in_list(e) {
                self.pack_expression(e, r)?;
                tail = r + 1;
            } else {
                self.expr(e, r)?;
                count += 1;
            }
        }
        self.emit(RET, base as i64, count, 0, tail as i64);
        self.next_reg = base;
        self.ended = true;
        Some(())
    }

    fn try_retcall(&mut self, fc: &full_moon::ast::FunctionCall, base: usize) -> Option<()> {
        let suffixes: Vec<&Suffix> = fc.suffixes().collect();
        let (last, rest) = suffixes.split_last()?;
        self.prefix_suffixes_get(fc.prefix(), rest, base)?;
        let Suffix::Call(call) = last else {
            return None;
        };
        let (nargs, tail) = self.prepare_loaded_call(call, base)?;
        self.emit(RETCALL, base as i64, nargs, 0, tail as i64);
        Some(())
    }

    fn stmt(&mut self, s: &Stmt) -> Option<()> {
        let previous = self.source_line;
        self.source_line = luaris_ast::source_map::line(s).unwrap_or(previous);
        let result = self.stmt_at_line(s);
        self.source_line = previous;
        result
    }
    fn stmt_at_line(&mut self, s: &Stmt) -> Option<()> {
        match s {
            Stmt::LocalAssignment(la) => {
                let names: Vec<String> = la.names().iter().map(|n| n.token().to_string()).collect();
                let exprs: Vec<&Expression> = la.expressions().iter().collect();
                let regs = self.fixed_expression_list(&exprs, names.len())?;
                for (name, r) in names.into_iter().zip(regs) {
                    self.declare_local(name, r);
                }
            }
            Stmt::Assignment(asgn) => {
                let targets: Vec<&Var> = asgn.variables().iter().collect();
                let exprs: Vec<&Expression> = asgn.expressions().iter().collect();
                if targets.len() == 1 && exprs.len() == 1 {
                    self.assign(targets[0], exprs[0])?;
                    return Some(());
                }
                let base = self.next_reg;
                // Snapshot indexed addresses before the RHS or any writes.
                // `i, t[i] = i+1, value` must still write the original key;
                // an RHS callback may also replace the table or key binding.
                let mut addresses = Vec::with_capacity(targets.len());
                for target in &targets {
                    if let Var::Expression(variable) = target {
                        let suffixes: Vec<&Suffix> = variable.suffixes().collect();
                        let (last, rest) = suffixes.split_last()?;
                        let table = self.alloc();
                        self.prefix_suffixes_get(variable.prefix(), rest, table)?;
                        let key = self.alloc();
                        match last {
                            Suffix::Index(Index::Dot { name, .. }) => {
                                let literal = self.konst(format!("\"{}\"", name.token()));
                                self.emit(LOADK, key as i64, literal as i64, 0, 0);
                            }
                            Suffix::Index(Index::Brackets { expression, .. }) => {
                                self.expr(expression, key)?
                            }
                            _ => return None,
                        }
                        addresses.push(Some((table, key)));
                    } else {
                        addresses.push(None);
                    }
                }
                let values = self.fixed_expression_list(&exprs, targets.len())?;
                let mut writes = targets
                    .iter()
                    .zip(addresses)
                    .zip(values)
                    .collect::<Vec<_>>();
                if self.config.lua51 {
                    writes.reverse();
                }
                for ((target, address), value) in writes {
                    if let Some((table, key)) = address {
                        self.emit(SETTABLE, table as i64, key as i64, value as i64, 0);
                    } else {
                        self.assign_from_reg(target, value)?;
                    }
                }
                self.next_reg = base;
            }
            Stmt::FunctionCall(fc) => {
                let base = self.next_reg;
                self.call(fc.prefix(), &fc.suffixes().collect::<Vec<_>>(), base, 0)?;
                self.next_reg = base;
            }
            Stmt::If(iff) => {
                self.compile_if(iff)?;
            }
            Stmt::While(w) => {
                let top = self.label();
                self.loops.push(LoopCtx::default());
                let rc = self.alloc();
                self.expr(w.condition(), rc)?;
                let jout = self.emit(TEST, rc as i64, 0, 0, 0);
                self.next_reg -= 1;
                self.block(w.block())?;
                self.ended = false;
                self.emit(JMP, top, 0, 0, 0);
                let after = self.label();
                self.code[jout][2] = after;
                let ctx = self.loops.pop().unwrap();
                for j in ctx.breaks {
                    self.code[j][1] = after;
                }
                for j in ctx.continues {
                    self.code[j][1] = top; // continue re-evaluates the condition
                }
            }
            Stmt::NumericFor(nf) => {
                self.compile_numeric_for(nf)?;
            }
            // Luau performs generalized iteration even with an explicit
            // triple: its first value may be a table or a locked __iter object.
            // Quartz runs the real native loop and re-enters the bytecode body;
            // Opal re-enters an outlined body closure from a shared native loop.
            Stmt::GenericFor(generic) if closure_family(self.config.implementation) => {
                self.compile_generic_for(generic)?;
            }
            Stmt::GenericFor(_) => return None,
            Stmt::Repeat(repeat) => {
                self.compile_repeat(repeat)?;
            }
            Stmt::CompoundAssignment(compound) => {
                let selector = match compound.compound_operator() {
                    CompoundOp::PlusEqual(_) => 1,
                    CompoundOp::MinusEqual(_) => 2,
                    CompoundOp::StarEqual(_) => 3,
                    CompoundOp::SlashEqual(_) => 4,
                    CompoundOp::PercentEqual(_) => 5,
                    CompoundOp::CaretEqual(_) => 6,
                    CompoundOp::TwoDotsEqual(_) => 7,
                    CompoundOp::DoubleSlashEqual(_) => 14,
                    _ => return None,
                };
                self.compile_compound(compound.lhs(), compound.rhs(), selector)?;
            }
            Stmt::Do(d) => {
                self.block(d.block())?;
                self.ended = false;
            }
            Stmt::LocalFunction(function) => {
                let name = function.name().token().to_string();
                let register = self.alloc();
                if self.boxed.contains(&name) {
                    // Declare the cell first: the body may call itself.
                    self.emit(LOADNIL, register as i64, 0, 0, 0);
                    self.declare_local(name.clone(), register);
                    let value = self.alloc();
                    self.closure(function.body(), false, value)?;
                    let slot = self.capture(&name);
                    self.emit(SETUP, value as i64, slot as i64, 0, 0);
                    self.next_reg = register + 1;
                } else {
                    self.closure(function.body(), false, register)?;
                    self.locals.push((name, register));
                }
            }
            Stmt::FunctionDeclaration(declaration) => {
                let base = self.next_reg;
                let name = declaration.name();
                let value = self.alloc();
                self.closure(declaration.body(), name.method_name().is_some(), value)?;
                let mut path = name.names().iter().map(|token| token.token().to_string()).collect::<Vec<_>>();
                if let Some(method) = name.method_name() { path.push(method.token().to_string()); }
                let first = name.names().iter().next()?;
                if path.len() == 1 {
                    self.assign_from_reg(&Var::Name(first.clone()), value)?;
                } else {
                    let table = self.alloc();
                    self.var_get(&Var::Name(first.clone()), table)?;
                    let key = self.alloc();
                    for (index, field) in path.iter().enumerate().skip(1) {
                        let literal = self.konst(format!("\"{field}\""));
                        self.emit(LOADK, key as i64, literal as i64, 0, 0);
                        if index + 1 == path.len() {
                            self.emit(SETTABLE, table as i64, key as i64, value as i64, 0);
                        } else {
                            self.emit(GETTABLE, table as i64, table as i64, key as i64, 0);
                        }
                    }
                }
                self.next_reg = base;
            }
            // Luau type statements have no runtime effect.
            Stmt::TypeDeclaration(_) | Stmt::ExportedTypeDeclaration(_)
            | Stmt::TypeFunction(_) | Stmt::ExportedTypeFunction(_) => {}
            // `const` binds exactly like `local`; Luau enforces it at compile time.
            // Built as nodes, not reparsed text: a reparse would move a compiled
            // child's body marker onto its `)` and re-virtualize the child.
            Stmt::ConstAssignment(constant) => {
                let local = full_moon::ast::LocalAssignment::new(constant.names().clone())
                    .with_equal_token(constant.equal_token().cloned())
                    .with_expressions(constant.expressions().clone());
                self.stmt(&Stmt::LocalAssignment(local))?;
            }
            Stmt::ConstFunction(function) => {
                let local = full_moon::ast::LocalFunction::new(function.name().clone()).with_body(function.body().clone());
                self.stmt(&Stmt::LocalFunction(local))?;
            }
            _ => return None,
        }
        Some(())
    }

    fn compile_repeat(&mut self, repeat: &full_moon::ast::Repeat) -> Option<()> {
        let top = self.label();
        let saved_locals = self.locals.len();
        let saved_reg = self.next_reg;
        self.loops.push(LoopCtx::default());
        // Repeat-until conditions are inside the body's lexical scope. Keep
        // body locals live through condition compilation, then release them.
        self.block_contents(repeat.block())?;
        self.ended = false;
        let condition_label = self.label();
        let condition = self.alloc();
        self.expr(repeat.until(), condition)?;
        // TEST jumps when false, exactly the repeat-until back edge.
        self.emit(TEST, condition as i64, top, 0, 0);
        self.next_reg -= 1;
        let after = self.label();
        let ctx = self.loops.pop().unwrap();
        for jump in ctx.breaks {
            self.code[jump][1] = after;
        }
        for jump in ctx.continues {
            self.code[jump][1] = condition_label;
        }
        self.locals.truncate(saved_locals);
        self.next_reg = saved_reg;
        Some(())
    }

    fn compile_compound(&mut self, target: &Var, rhs: &Expression, selector: i64) -> Option<()> {
        let base = self.next_reg;
        match target {
            Var::Name(name) => {
                let text = name.token().to_string();
                if let Some(register) = self.local_reg(&text) {
                    let value = if let Some(value) = self.borrowed_register(rhs) { value } else {
                        let value = self.alloc();
                        self.expr(rhs, value)?;
                        value
                    };
                    self.emit(BIN, register as i64, register as i64, selector, value as i64);
                    self.next_reg = base;
                    return Some(());
                }
                let current = self.alloc();
                if let Some(register) = self.local_reg(&text) {
                    self.emit(MOVE, current as i64, register as i64, 0, 0);
                } else {
                    let slot = self.capture(&text);
                    self.emit(GETUP, current as i64, slot as i64, 0, 0);
                }
                let value = self.alloc();
                self.expr(rhs, value)?;
                self.emit(BIN, current as i64, current as i64, selector, value as i64);
                if let Some(register) = self.local_reg(&text) {
                    self.emit(MOVE, register as i64, current as i64, 0, 0);
                } else {
                    let slot = self.capture(&text);
                    self.emit(SETUP, current as i64, slot as i64, 0, 0);
                }
            }
            Var::Expression(variable) => {
                let suffixes: Vec<&Suffix> = variable.suffixes().collect();
                let (last, rest) = suffixes.split_last()?;
                let table = self.alloc();
                self.prefix_suffixes_get(variable.prefix(), rest, table)?;
                let key = self.alloc();
                match last {
                    Suffix::Index(Index::Dot { name, .. }) => {
                        let literal = self.konst(format!("\"{}\"", name.token()));
                        self.emit(LOADK, key as i64, literal as i64, 0, 0);
                    }
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        self.expr(expression, key)?
                    }
                    _ => return None,
                }
                let current = self.alloc();
                self.emit(GETTABLE, current as i64, table as i64, key as i64, 0);
                let value = self.alloc();
                self.expr(rhs, value)?;
                self.emit(BIN, current as i64, current as i64, selector, value as i64);
                self.emit(SETTABLE, table as i64, key as i64, current as i64, 0);
            }
            _ => return None,
        }
        self.next_reg = base;
        Some(())
    }

    /// True when compiling `e` into a destination register writes that register
    /// only after its operands have been read (from borrowed locals or higher
    /// scratch). Such forms may target the assignment's own local register with
    /// no temporary + MOVE. Excluded: calls (the destination is the call base),
    /// `and`/`or` (the destination accumulates), indexed reads, if-expressions
    /// and table constructors — all use the destination as scratch mid-evaluation.
    fn assigns_dst_last(e: &Expression) -> bool {
        match e {
            Expression::Number(_)
            | Expression::String(_)
            | Expression::Symbol(_)
            | Expression::Var(Var::Name(_))
            | Expression::UnaryOperator { .. } => true,
            Expression::BinaryOperator { binop, .. } => {
                !matches!(binop, BinOp::And(_) | BinOp::Or(_))
            }
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. } => Self::assigns_dst_last(expression),
            _ => false,
        }
    }

    fn assign(&mut self, target: &Var, e: &Expression) -> Option<()> {
        let base = self.next_reg;
        // A local target owns a fixed register. When the RHS writes its
        // destination only after reading its operands, compile straight into
        // that register and skip the scratch temp + MOVE-to-local.
        if let Var::Name(tr) = target {
            if Self::assigns_dst_last(e) {
                if let Some(rx) = self.local_reg(&tr.token().to_string()) {
                    self.expr(e, rx)?;
                    self.next_reg = base;
                    return Some(());
                }
            }
        }
        if let Var::Expression(ve) = target {
            // Assignment indexing expressions are evaluated before the RHS in
            // Lua. Preserve that ordering (and evaluate each exactly once).
            let suffixes: Vec<&Suffix> = ve.suffixes().collect();
            let (last, rest) = suffixes.split_last()?;
            let borrowed_table = if rest.is_empty() {
                match ve.prefix() { Prefix::Name(name) => self.local_reg(&name.token().to_string()), _ => None }
            } else { None };
            let table = if let Some(register) = borrowed_table { register } else {
                let register = self.alloc();
                self.prefix_suffixes_get(ve.prefix(), rest, register)?;
                register
            };
            let key = match last {
                Suffix::Index(Index::Dot { name, .. }) => {
                    let key = self.alloc();
                    let literal = self.konst(format!("\"{}\"", name.token()));
                    self.emit(LOADK, key as i64, literal as i64, 0, 0);
                    key
                }
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    if let Some(register) = self.borrowed_register(expression) { register } else {
                        let register = self.alloc();
                        self.expr(expression, register)?;
                        register
                    }
                }
                _ => return None,
            };
            let key_depth = self.assignment_keys.len();
            if borrowed_table.is_some() {
                if let Suffix::Index(Index::Dot { name, .. }) = last {
                    self.assignment_keys.push((table, format!("\"{}\"", name.token()), key));
                }
            }
            let value = if let Some(register) = self.borrowed_register(e) { register } else {
                let register = self.alloc();
                self.expr(e, register)?;
                register
            };
            self.assignment_keys.truncate(key_depth);
            self.emit(SETTABLE, table as i64, key as i64, value as i64, 0);
            self.next_reg = base;
            return Some(());
        }
        let value = self.alloc();
        self.expr(e, value)?;
        self.assign_from_reg(target, value)?;
        self.next_reg = base;
        Some(())
    }

    fn assign_from_reg(&mut self, target: &Var, value: usize) -> Option<()> {
        match target {
            Var::Name(tr) => {
                let name = tr.token().to_string();
                if let Some(r) = self.local_reg(&name) {
                    if r != value {
                        self.emit(MOVE, r as i64, value as i64, 0, 0);
                    }
                } else {
                    let slot = self.capture(&name);
                    self.emit(SETUP, value as i64, slot as i64, 0, 0);
                }
            }
            Var::Expression(ve) => {
                // resolve table + key, then SETTABLE
                let suffixes: Vec<&Suffix> = ve.suffixes().collect();
                let (last, rest) = suffixes.split_last()?;
                let rt = self.alloc();
                self.prefix_suffixes_get(ve.prefix(), rest, rt)?;
                let rk = self.alloc();
                match last {
                    Suffix::Index(Index::Dot { name, .. }) => {
                        let ki = self.konst(format!("\"{}\"", name.token()));
                        self.emit(LOADK, rk as i64, ki as i64, 0, 0);
                    }
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        self.expr(expression, rk)?;
                    }
                    _ => return None,
                }
                self.emit(SETTABLE, rt as i64, rk as i64, value as i64, 0);
                self.next_reg -= 2;
            }
            _ => return None,
        }
        Some(())
    }

    fn compile_if(&mut self, iff: &full_moon::ast::If) -> Option<()> {
        let mut end_jumps = Vec::new();
        // if cond
        let rc = self.alloc();
        self.expr(iff.condition(), rc)?;
        let mut jfalse = self.emit(TEST, rc as i64, 0, 0, 0);
        self.next_reg -= 1;
        self.block(iff.block())?;
        let ended_then = self.ended;
        self.ended = false;
        if !ended_then {
            end_jumps.push(self.emit(JMP, 0, 0, 0, 0));
        }
        // elseifs
        if let Some(elseifs) = iff.else_if() {
            for ei in elseifs {
                self.code[jfalse][2] = self.label();
                let rc = self.alloc();
                self.expr(ei.condition(), rc)?;
                jfalse = self.emit(TEST, rc as i64, 0, 0, 0);
                self.next_reg -= 1;
                self.block(ei.block())?;
                let ended = self.ended;
                self.ended = false;
                if !ended {
                    end_jumps.push(self.emit(JMP, 0, 0, 0, 0));
                }
            }
        }
        // else
        if let Some(else_block) = iff.else_block() {
            self.code[jfalse][2] = self.label();
            self.block(else_block)?;
            self.ended = false;
        } else {
            self.code[jfalse][2] = self.label();
        }
        let after = self.label();
        for j in end_jumps {
            self.code[j][1] = after;
        }
        Some(())
    }

    fn compile_numeric_for(&mut self, nf: &full_moon::ast::NumericFor) -> Option<()> {
        // Keep the hidden induction state separate from the visible local.
        // Control expressions evaluate once and in source order before coercion.
        let saved_reg = self.next_reg;
        let base = self.alloc();
        self.expr(nf.start(), base)?;
        self.next_reg = base + 1;
        let limit = self.alloc();
        self.expr(nf.end(), limit)?;
        self.next_reg = base + 2;
        let step = self.alloc();
        if let Some(value) = nf.step() {
            self.expr(value, step)?;
        } else {
            let one = self.konst("1".to_owned());
            self.emit(LOADK, step as i64, one as i64, 0, 0);
        }
        self.next_reg = base + 3;
        let visible = self.alloc();
        let prep = self.emit(FORPREP, base as i64, 0, 0, 0);
        let body = self.label();
        let saved = self.locals.len();
        self.declare_local(nf.index_variable().token().to_string(), visible);
        self.loops.push(LoopCtx::default());
        self.block(nf.block())?;
        self.ended = false;
        self.locals.truncate(saved);
        self.next_reg = visible + 1;
        let cont = self.label();
        self.emit(FORLOOP, base as i64, body, 0, 0);
        let after = self.label();
        self.code[prep][2] = after;
        let ctx = self.loops.pop().unwrap();
        for jump in ctx.breaks {
            self.code[jump][1] = after;
        }
        for jump in ctx.continues {
            self.code[jump][1] = cont;
        }
        self.next_reg = saved_reg;
        Some(())
    }

    fn compile_generic_for(&mut self, generic: &full_moon::ast::GenericFor) -> Option<()> {
        if self.config.implementation != VmImplementation::Quartz {
            return self.outline_generic_for(generic);
        }
        self.nested_forms = true;
        let saved_reg = self.next_reg;
        let exprs: Vec<&Expression> = generic.expressions().iter().collect();
        // The native loop reads one contiguous (f, s, ctl) triple.
        let base = self.fixed_expression_list(&exprs, 3)?[0];
        let names = generic.names().iter().map(|name| name.token().to_string()).collect::<Vec<_>>();
        let variables = names.iter().map(|_| self.alloc()).collect::<Vec<_>>();
        let head = self.label();
        let iterate = self.emit(ITERATE, base as i64, names.len() as i64, 0, 0);
        let saved = self.locals.len();
        for (name, variable) in names.into_iter().zip(variables) {
            self.declare_local(name, variable);
        }
        self.loops.push(LoopCtx::default());
        self.block(generic.block())?;
        self.ended = false;
        self.locals.truncate(saved);
        self.emit(JMP, head, 0, 0, 0);
        let after = self.label();
        self.code[iterate][3] = after;
        let ctx = self.loops.pop().unwrap();
        for jump in ctx.breaks {
            self.code[jump][1] = after;
        }
        for jump in ctx.continues {
            self.code[jump][1] = head;
        }
        self.next_reg = saved_reg;
        Some(())
    }

    /// Families without ITERATE run the native generic `for` in one shared
    /// helper and re-enter the body as a VM-compiled closure over the loop
    /// variables. `break`, `continue` and `return` come back as status codes,
    /// so iterator protocols, `__iter`, threads and yields stay native.
    fn outline_generic_for(&mut self, generic: &full_moon::ast::GenericFor) -> Option<()> {
        use full_moon::visitors::VisitMut;
        self.nested_forms = true;
        let names = generic.names().iter().map(|name| name.token().to_string()).collect::<Vec<_>>();
        let saved_reg = self.next_reg;
        let saved_locals = self.locals.len();
        let exprs: Vec<&Expression> = generic.expressions().iter().collect();
        let triple = self.fixed_expression_list(&exprs, 3)?;
        // The rewritten block keeps its original tokens, so source lines stay exact.
        let mut rewrite = OutlinedBody { pack: self.shared.portable_pack.clone(), loops: 0, functions: 0 };
        let body = generic.block().clone().visit_mut(&mut rewrite);
        self.outlined_loops += 1;
        let seed = self.layout_seed ^ 0x4F55_544C_494E_4500 ^ self.outlined_loops.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut reserved = crate::scope::all_identifier_texts(&parse(&format!("{body}")).ok()?);
        self.shared.reserved_names(&mut reserved);
        reserved.extend(self.locals.iter().map(|(name, _)| name.clone()));
        let mut names_gen = NameGen::new(seed, reserved);
        // A body reading the enclosing `...` gets it forwarded after the loop
        // variables; a `...` inside a string only costs the copy.
        let forwards = self.has_vararg && format!("{body}").contains("...");
        let compiled = compile_function(&body, &names, forwards, &mut names_gen, seed, &self.config, &self.shared, self.error_handling)?;
        let rest = if forwards { ",..." } else { "" };
        let generated = parse(&format!("return function({}{rest})
{compiled}
end", names.join(","))).ok()?;
        let Some(full_moon::ast::LastStmt::Return(ret)) = generated.nodes().last_stmt() else { return None; };
        let Some(Expression::Function(function)) = ret.returns().iter().next() else { return None; };
        let closure = self.alloc();
        self.closure(function.body(), false, closure)?;
        let iterator = self.alloc();
        // One helper per loop arity, so the iterator sees no extra variables.
        let variables = (1..=names.len()).map(|index| format!("v{index}")).collect::<Vec<_>>().join(",");
        let slot = self.capture(&format!("function(f,s,c,b{rest}) for {variables} in f,s,c do local k,p=b({variables}{rest}) if k==1 then return end if k==2 then return true,p end end end"));
        self.emit(GETUP, iterator as i64, slot as i64, 0, 0);
        let local = |index: usize| format!("_luaris_for{}_{index}", self.outlined_loops);
        for (index, register) in [triple[0], triple[1], triple[2], closure, iterator].into_iter().enumerate() {
            self.locals.push((local(index), register));
        }
        let tail = format!(
            "local {s},{p}={it}({a},{b},{c},{f}{rest}) if {s} then return {unpack}({p},1,{p}.n) end",
            s = local(5), p = local(6), it = local(4), a = local(0), b = local(1), c = local(2), f = local(3),
            unpack = self.shared.portable_unpack,
        );
        self.block(parse(&tail).ok()?.nodes())?;
        self.ended = false;
        self.locals.truncate(saved_locals);
        self.next_reg = saved_reg;
        Some(())
    }

    /// The operand containing a logical control-flow target, if any.
    fn branch_field(&self, opcode: i64) -> Option<usize> {
        let is = |semantic| opcode == i64::from(self.opcodes.encode(semantic));
        if is(JMP) {
            Some(1)
        } else if [TEST, FORPREP, FORLOOP, HOSTCASE].iter().any(|&op| is(op)) {
            Some(2)
        } else if is(ITERATE) {
            Some(3)
        } else if (COMPARE_BRANCH_BASE..COMPARE_BRANCH_BASE + 6).any(is)
            || (CONST_COMPARE_BRANCH_BASE..CONST_COMPARE_BRANCH_BASE + 6).any(is) {
            Some(4)
        } else {
            None
        }
    }

    fn is_return_opcode(&self, opcode: i64) -> bool {
        [RET, RETNONE, RETCALL]
            .into_iter()
            .chain(FIXED_RETCALL_BASE..=FIXED_RETCALL_BASE + 6)
            .any(|semantic| opcode == i64::from(self.opcodes.encode(semantic)))
    }

    /// Fuse only within basic blocks. Preserve every temporary write because
    /// register liveness can extend past the adjacent consumer. Rebuild all
    /// targets after shrinking the stream, including break/continue edges.
    // Numeric literals are immutable program values. Keep frequently reused
    // loop operands in invocation-local registers after one verified decode;
    // the prototype retains only rekeyed ciphertext. No plaintext string cache.
    fn hoist_numeric_loop_constants(&mut self) {
        let mut candidates = HashSet::new();
        for (end, row) in self.code.iter().enumerate() {
            if let Some(field) = self.branch_field(row[0]) {
                if row[field] > 0 && row[field] as usize <= end + 1 {
                    for instruction in &self.code[row[field] as usize - 1..=end] {
                        if instruction[0] == i64::from(self.opcodes.encode(LOADK)) {
                            let slot = instruction[2] as usize;
                            if crate::numbers::parse_number(&self.consts[slot - 1]).is_some() {
                                candidates.insert(slot);
                            }
                        }
                    }
                }
            }
        }
        let mut candidates = candidates.into_iter().collect::<Vec<_>>();
        candidates.sort_unstable();
        if candidates.is_empty() || self.peak_reg + candidates.len() >= STATE_MOD as usize - 256 {
            return;
        }
        let shift = candidates.len() as i64;
        let mut registers = HashMap::new();
        let mut prefix = Vec::new();
        for (index, slot) in candidates.into_iter().enumerate() {
            let register = (self.peak_reg + index) as i64;
            registers.insert(slot as i64, register);
            prefix.push([
                i64::from(self.opcodes.encode(LOADK)),
                register,
                slot as i64,
                0,
                0,
            ]);
        }
        // Hoisted immutable operands occupy real register slots too. Backends
        // that move a live register bank must include them in its extent.
        self.peak_reg += registers.len();
        let fields = self
            .code
            .iter()
            .map(|row| self.branch_field(row[0]))
            .collect::<Vec<_>>();
        for (row, field) in self.code.iter_mut().zip(fields) {
            if let Some(field) = field {
                if row[field] > 0 {
                    row[field] += shift;
                }
            }
            if row[0] == i64::from(self.opcodes.encode(LOADK)) {
                if let Some(register) = registers.get(&row[2]) {
                    row[0] = i64::from(self.opcodes.encode(MOVE));
                    row[2] = *register;
                }
            }
        }
        self.source_lines.splice(0..0, std::iter::repeat_n(0, prefix.len()));
        prefix.append(&mut self.code);
        self.code = prefix;
    }

    fn fuse_instructions(&mut self) {
        let mut targets = HashSet::new();
        for row in &self.code {
            if let Some(field) = self.branch_field(row[0]) {
                targets.insert(row[field] as usize);
            }
        }
        for index in 1..self.source_lines.len() {
            if self.source_lines[index] != self.source_lines[index - 1] { targets.insert(index + 1); }
        }
        let mut remap = vec![0; self.code.len() + 2];
        let mut output = Vec::new();
        let mut index = 0;
        while index < self.code.len() {
            let first = self.code[index];
            remap[index + 1] = output.len() + 1;
            let mut fused = None;
            let mut consumed = 2;
            if index + 2 < self.code.len() && !targets.contains(&(index + 2)) && !targets.contains(&(index + 3))
                && first[0] == i64::from(self.opcodes.encode(LOADK)) {
                let compare = self.code[index + 1];
                let branch = self.code[index + 2];
                if branch[0] == i64::from(self.opcodes.encode(TEST)) && branch[1] == compare[1]
                    && compare[4] == first[1] && (0..4096).contains(&compare[1]) && (0..4096).contains(&first[1])
                    && compare[1] + first[1] * 4096 < STATE_MOD as i64 {
                    for operation in 0..6 {
                        if compare[0] == i64::from(self.opcodes.encode(BINARY_OPCODE_BASE + 7 + operation)) {
                            fused = Some([i64::from(self.opcodes.encode(CONST_COMPARE_BRANCH_BASE + operation)),
                                compare[1] + first[1] * 4096, compare[2], first[2], branch[2]]);
                            consumed = 3;
                        }
                    }
                }
            }
            if fused.is_none() && index + 1 < self.code.len() && !targets.contains(&(index + 2)) {
                let second = self.code[index + 1];
                if first[0] == i64::from(self.opcodes.encode(LOADK)) {
                    for operation in 0..14 {
                        if second[0]
                            == i64::from(self.opcodes.encode(BINARY_OPCODE_BASE + operation))
                            && second[4] == first[1]
                        {
                            fused = Some([
                                i64::from(self.opcodes.encode(CONST_BINARY_BASE + operation)),
                                second[1],
                                second[2],
                                first[1],
                                first[2],
                            ]);
                        }
                    }
                    for (plain, combined, keyfield) in
                        [(GETTABLE, CONST_GETTABLE, 3), (SETTABLE, CONST_SETTABLE, 2)]
                    {
                        if second[0] == i64::from(self.opcodes.encode(plain))
                            && second[keyfield] == first[1]
                        {
                            let other = if keyfield == 3 { second[2] } else { second[3] };
                            fused = Some([
                                i64::from(self.opcodes.encode(combined)),
                                second[1],
                                other,
                                first[1],
                                first[2],
                            ]);
                        }
                    }
                }
                if second[0] == i64::from(self.opcodes.encode(TEST)) && second[1] == first[1] {
                    for operation in 0..6 {
                        if first[0]
                            == i64::from(self.opcodes.encode(BINARY_OPCODE_BASE + 7 + operation))
                        {
                            fused = Some([
                                i64::from(self.opcodes.encode(COMPARE_BRANCH_BASE + operation)),
                                first[1],
                                first[2],
                                first[4],
                                second[2],
                            ]);
                        }
                    }
                }
            }
            if fused.is_none()
                && index + 1 < self.code.len()
                && !targets.contains(&(index + 2))
                && first[0] == i64::from(self.opcodes.encode(MOVE))
            {
                let second = self.code[index + 1];
                for operation in 0..14 {
                    if second[0] == i64::from(self.opcodes.encode(BINARY_OPCODE_BASE + operation))
                        && second[4] == first[1]
                    {
                        fused = Some([
                            i64::from(self.opcodes.encode(REGISTER_BINARY_BASE + operation)),
                            second[1],
                            second[2],
                            first[1],
                            first[2],
                        ]);
                    }
                }
            }
            if fused.is_none() && index + 1 < self.code.len() && !targets.contains(&(index + 2)) {
                let second = self.code[index + 1];
                let family = if first[0] == i64::from(self.opcodes.encode(MOVE)) {
                    Some(REGISTER_CALL_BASE)
                } else if first[0] == i64::from(self.opcodes.encode(LOADK)) {
                    Some(CONSTANT_CALL_BASE)
                } else {
                    None
                };
                if let Some(family) = family {
                    if second[0] == i64::from(self.opcodes.encode(CALL))
                        && (1..=6).contains(&second[2])
                        && (0..=2).contains(&second[3])
                        && second[4] == 0
                        && first[1] == second[1] + second[2]
                    {
                        fused = Some([
                            i64::from(
                                self.opcodes
                                    .encode(family + ((second[2] - 1) * 3 + second[3]) as u8),
                            ),
                            second[1],
                            first[2],
                            0,
                            0,
                        ]);
                    }
                }
            }
            if let Some(row) = fused {
                for offset in 1..consumed { remap[index + offset + 1] = output.len() + 1; }
                output.push(row);
                index += consumed;
            } else {
                let mut row = first;
                if row[0] == i64::from(self.opcodes.encode(CALL))
                    && (0..=6).contains(&row[2])
                    && (0..=2).contains(&row[3])
                    && row[4] == 0
                {
                    row[0] = i64::from(
                        self.opcodes
                            .encode(FIXED_CALL_BASE + (row[2] * 3 + row[3]) as u8),
                    );
                    row[2] = 0;
                    row[3] = 0;
                }
                output.push(row);
                index += 1;
            }
        }
        remap[self.code.len() + 1] = output.len() + 1;
        for row in &mut output {
            if let Some(field) = self.branch_field(row[0]) {
                if row[field] > 0 {
                    row[field] = remap[row[field] as usize] as i64;
                }
            }
        }
        let mut lines = vec![0; output.len()];
        for (index, line) in self.source_lines.iter().enumerate() {
            lines[remap[index + 1] - 1] = *line;
        }
        self.source_lines = lines;
        self.code = output;
    }

    /// Physically permute real instructions and decoys, remap every branch, and
    /// independently permute the opcode/operand/fallthrough columns. Logical
    /// program order is therefore absent from the emitted table.
    fn laid_out_instructions(&self) -> (Vec<[i64; 6]>, Vec<usize>, usize, u64) {
        let logical_count = self.code.len();
        let mut rng = Rng::new(self.layout_seed);
        let mut entries: Vec<(Option<usize>, [i64; 5])> = self
            .code
            .iter()
            .copied()
            .enumerate()
            .map(|(index, instruction)| (Some(index + 1), instruction))
            .collect();
        for opcode in &self.opcodes.decoys {
            entries.push((
                None,
                [
                    i64::from(*opcode),
                    17 + (rng.next() % 4093) as i64,
                    31 + (rng.next() % 8191) as i64,
                    47 + (rng.next() % 12_277) as i64,
                    61 + (rng.next() % 16_381) as i64,
                ],
            ));
        }
        rng.shuffle(&mut entries);

        let mut logical_to_physical = vec![0usize; logical_count + 1];
        for (physical, (logical, _)) in entries.iter().enumerate() {
            if let Some(logical) = logical {
                logical_to_physical[*logical] = physical + 1;
            }
        }
        let remap = |target: i64| -> i64 {
            if target <= 0 {
                return target;
            }
            logical_to_physical
                .get(target as usize)
                .copied()
                .unwrap_or_default() as i64
        };
        let total = entries.len();
        let mut physical_rows = Vec::with_capacity(total);
        for (index, (logical, mut fields)) in entries.into_iter().enumerate() {
            if logical.is_some() {
                if let Some(field) = self.branch_field(fields[0]) {
                    fields[field] = remap(fields[field]);
                }
            }
            let fallthrough = match logical {
                Some(logical) if logical < logical_count => logical_to_physical[logical + 1] as i64,
                Some(_) => 0,
                None if total > 0 => 1 + (rng.next() % total as u64) as i64,
                None => 0,
            };
            let logical_row = [
                self.encode_slot_opcode(fields[0] as u8, index + 1),
                fields[1],
                fields[2],
                fields[3],
                fields[4],
                fallthrough,
            ];
            let mut physical_row = [0i64; 6];
            for (logical_field, physical_position) in self.field_layout.iter().enumerate() {
                physical_row[*physical_position - 1] = logical_row[logical_field];
            }
            physical_rows.push(physical_row);
        }
        let start = logical_to_physical.get(1).copied().unwrap_or_default();
        let seal = self.layout_seal(&physical_rows);
        (physical_rows, logical_to_physical, start, seal)
    }

    fn layout_seal(&self, instructions: &[[i64; 6]]) -> u64 {
        let mut seal = self.layout_seal_add % STATE_MOD;
        for (index, instruction) in instructions.iter().enumerate() {
            seal = (seal + ((index + 1) as u64 * self.layout_index_mul) % STATE_MOD) % STATE_MOD;
            for (field, multiplier) in instruction.iter().zip(self.layout_field_mul) {
                let normalized = field.rem_euclid(STATE_MOD as i64) as u64;
                seal = (seal + normalized * multiplier) % STATE_MOD;
            }
        }
        seal
    }

    fn field(&self, logical_field: usize) -> usize {
        self.field_layout[logical_field]
    }

    /// Encode the per-function shuffled opcode again for its physical slot.
    /// Repeated operations have different stored values; copying an opcode map
    /// between VMs or treating raw row values as fixed operations is invalid.
    /// This reversible mask is obfuscation, not encryption. Integrity tags and
    /// the layout seal authenticate the masked value, never a decoded copy.
    fn encode_slot_opcode(&self, opcode: u8, physical: usize) -> i64 {
        ((u64::from(opcode)
            + (physical as u64 % STATE_MOD) * self.opcode_slot_mul
            + self.opcode_slot_add)
            % STATE_MOD) as i64
    }

    /// Emit the final Lua interpreter for this function.
    fn render(&self) -> String {
        if self.config.implementation == VmImplementation::Quartz { return quartz::render(self); }
        let (r, k, c, pc, i, o) = (
            &self.rvar,
            &self.kvar,
            &self.cvar,
            &self.pcvar,
            &self.ivar,
            &self.ovar,
        );
        let decoded = &self.decoded_pc_var;
        let prepare = &self.key_mask_var;
        let next_pc = &self.next_pc_var;
        let codec_seed = self.layout_seed % STATE_MOD;
        let codec_key = (if self.shared.context_value.is_some() {
            self.shared.context_expected
        } else {
            0
        } + self.initial_state_key)
            % STATE_MOD;
        let key_expression = self
            .shared
            .context_value
            .as_ref()
            .map(|name| format!("({name}+{})%{STATE_MOD}", self.initial_state_key))
            .unwrap_or_else(|| self.initial_state_key.to_string());
        let consts = vm_codec::seal_constants(&self.consts, codec_key, codec_seed);
        let (instructions, logical_to_physical, start_pc, layout_seal) =
            self.laid_out_instructions();
        let shared_instructions = self.shared.executor.is_some();
        let wire = if shared_instructions {
            Vec::new()
        } else if self.shared.context_value.is_some() {
            vm_codec::seal_rows(&instructions, codec_key, codec_seed)
        } else {
            instructions.clone()
        };
        let code: Vec<String> = wire
            .iter()
            .enumerate()
            .map(|(index, ins)| {
                let fields = ins.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
                if shared_instructions {
                    format!(
                        "{{{fields},{},{}}}",
                        self.instruction_tag(index + 1, &instructions[index], layout_seal),
                        vm_codec::instruction_nonce(codec_seed, index + 1)
                    )
                } else if self.config.instruction_integrity {
                    format!(
                        "{{{fields},{}}}",
                        self.instruction_tag(index + 1, &instructions[index], layout_seal)
                    )
                } else {
                    format!("{{{fields}}}")
                }
            })
            .collect();
        let mut s = format!("--{}\n", self.shared.generated_body_marker);
        if self.shared.executor.is_some() {
            if let Some(dynamic)=&self.shared.dynamic_environment { s.push_str(&dynamic.entry_prefix()); }
        }
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        if let Some(context) = &self.shared.context_value {
            s.push_str(&format!(
                "if {context}~={} then {failure}(\"LUARIS_VM_BOOT\",0) end\n",
                self.shared.context_expected
            ));
        }
        if let Some(revoked) = self.shared.revoked() {
            s.push_str(&format!("if {revoked} then return end\n"));
        }
        let owned = self
            .shared
            .revocation_state
            .as_ref()
            .map(|state| format!("{state}.v"))
            .unwrap_or_else(|| "nil".to_owned());
        let prototype_start = s.len();
        s.push_str(&format!(
            "local {k}={}[2]({{{consts}}},{key_expression},{codec_seed},{owned},true)\n",
            self.shared.codec
        ));
        if shared_instructions {
            let plain=instructions.iter().map(|row|row.to_vec()).collect::<Vec<_>>();
            let bootstrap=crate::cell_vm::record::bootstrap_packet(&plain,self.layout_seed^self.shared.executor_seed,codec_key)
                .expect("verified register instructions must fit bootstrap transport")
                .filter(|packet|packet.len()+128<instructions.len()*32);
            if let Some(packet)=bootstrap {
                self.shared.program.lock().expect("shared VM program").paged_register_bootstrap = true;
                let allowed=onyx_guard(&self.shared);
                s.push_str(&format!("local {c}={}[8]({packet},{key_expression},{codec_seed},{owned},{allowed},{}) if not {c} then return end\n",self.shared.codec,self.field(0)));
            }else{
            let wire=vm_codec::seal_instruction_rows(&instructions,codec_key,codec_seed);
            let records = wire
                .iter()
                .enumerate()
                .map(|(index, row)| {
                    let mut record = [0u64; 8];
                    for (destination, value) in record.iter_mut().zip(row) {
                        *destination = u64::try_from(*value).expect("sealed instruction word");
                    }
                    record[6] = self.instruction_tag(index + 1, &instructions[index], layout_seal);
                    record[7] = vm_codec::instruction_nonce(codec_seed, index + 1);
                    record
                })
                .collect::<Vec<_>>();
            let packed = vm_codec::pack_instruction_words(&records, self.shared.executor_seed);
            s.push_str(&format!(
                "local {c}={}[8](\"{packed}\")\n",
                self.shared.codec
            ));
            }
        } else {
            s.push_str(&format!("local {c}={{{}}}\n", code.join(",")));
        }
        // Register payload tables before startup validation, so failures clear
        // them as well as already-running frames. Never clear customer tables.
        if let Some(state) = &self.shared.revocation_state {
            s.push_str(&format!("{state}.v[{c}]=true\n"));
        }
        if shared_instructions {
            let descriptor = shared_vm::descriptor(self, layout_seal, start_pc);
            let layout = if self.config.instruction_integrity {
                format!(
                    "{{{layout_seal},{},{},{}}}",
                    self.layout_seal_add,
                    self.layout_index_mul,
                    self.layout_field_mul
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            } else {
                "nil".to_owned()
            };
            // Consume private wire maps before publishing the prototype. The
            // cached prototype retains a reader capability, not its decode map.
            s.push_str(&format!("local {pc},{i},{o},{prepare}={descriptor}\n"));
            s.push_str(&format!(
                "{c}={}[7]({c},{key_expression},{codec_seed},{},{owned},{},{pc},{i},{o},{prepare},{layout})\n",
                self.shared.codec,
                self.field(0),
                self.config.instruction_integrity
            ));
            s.push_str(&format!(
                "{prepare}={}\n",
                shared_vm::policy(self, start_pc, k, c, &owned)
            ));
        } else if self.shared.context_value.is_some() {
            s.push_str(&format!(
                "{}[1]({c},{key_expression},{codec_seed},{})\n",
                self.shared.codec,
                self.field(0)
            ));
        }
        if self.config.instruction_integrity && !shared_instructions {
            let seal = &self.layout_seal_var;
            let scan = &self.loop_index_var;
            let row = &self.ivar;
            let field_terms = self
                .layout_field_mul
                .iter()
                .enumerate()
                .map(|(index, multiplier)| format!("+{row}[{}]*{multiplier}", index + 1))
                .collect::<String>();
            let read = format!("{c}[{scan}]");
            s.push_str(&format!(
                "local {seal}={}\ndo local {row}={{}}\nfor {scan}=1,#{c} do {row}={read} {seal}=({seal}+{scan}*{}{field_terms})%{STATE_MOD} end\nend\nif {seal}~={layout_seal} then {failure}(\"LUARIS_VM_LAYOUT\",0) end\n",
                self.layout_seal_add, self.layout_index_mul
            ));
        }
        if self.shared.executor.is_some() {
            let initializer = s.split_off(prototype_start);
            if std::env::var_os("LUARIS_PROFILE").is_some() {
                eprintln!("[profile] Opal prototype: {} instructions, {} constants, {} constant bytes, {} initializer bytes", instructions.len(), self.consts.len(), consts.len(), initializer.len());
            }
            let mut program = self.shared.program.lock().expect("shared VM program");
            let lines = if self.source_lines.iter().any(|line| *line > 0) {
                let entries = self.source_lines.iter().enumerate().filter(|(_, line)| **line > 0)
                    .map(|(index,line)| format!("[{}]={line}", logical_to_physical[index + 1])).collect::<Vec<_>>().join(",");
                format!("{{{entries}}}")
            } else { "nil".to_owned() };
            program.prototypes.push(format!(
                "function()\n{initializer}return {{{k},{c},{prepare},{lines}}}\nend"
            ));
            let index = program.prototypes.len();
            s.push_str(&format!(
                "local {}={}[{index}]\nlocal {k},{c}={}[1],{}[2]\n",
                self.layout_seal_var,
                self.shared.prototypes,
                self.layout_seal_var,
                self.layout_seal_var
            ));
        }
        if self.shared.executor.is_some() {
            if let Some(entry) = shared_vm::terminal_case(self) {
                s.push_str(&entry);
                return s;
            }
        }
        self.activation_prelude(&mut s, shared_instructions);

        if self.shared.executor.is_some() {
            s.push_str(&shared_vm::entry(self, layout_seal, start_pc));
            return s;
        }

        if self.config.state_chaining {
            let key = &self.state_key_var;
            let witness = &self.state_witness_var;
            let counter = &self.witness_counter_var;
            let initial_key = if let Some(context) = &self.shared.context_value {
                format!("({}+{context})%{STATE_MOD}", self.initial_state_key)
            } else {
                self.initial_state_key.to_string()
            };
            let km = &self.key_mask_var;
            s.push_str(&format!("local {key}={initial_key}\n"));
            s.push_str(&format!("local {km}={key}*{}\n", self.state_mask));
            // pc, decoded and witness are carried unreduced. km cancels exactly
            // in decoded = pc - km (= next), and the witness is only ever
            // compared against its own recomputation, so the per-dispatch modulo
            // on all three was pure overhead — the dominant cost in the dispatch
            // loop by profiling. Values stay well inside float-exact range
            // (bounded by the key, which alone keeps its modulo to cap growth),
            // so behaviour and the state-tamper check are byte-identical.
            s.push_str(&format!("local {pc}={start_pc}+{km}\n"));
            s.push_str(&format!(
                "local {witness}={start_pc}*{}+{key}*{}+{}\n",
                self.witness_mul, self.key_witness_mul, self.witness_add
            ));
            s.push_str(&format!("local {counter}=512\n"));
        } else {
            s.push_str(&format!("local {pc}={start_pc}\n"));
        }

        // Four-lane builds use randomized table-threaded basic blocks. Each
        // handler contains a bounded run of already-decoded instructions, so
        // there is no centralized opcode switch and we avoid paying a Lua
        // function call for every individual instruction. Three-lane builds
        // retain the lower-overhead centralized backend for compatibility.
        let threaded_dispatch = self.config.dispatch_lanes == 4;
        if threaded_dispatch {
            s.push_str(&self.threaded_blocks(
                r,
                k,
                c,
                &instructions,
                &logical_to_physical,
                layout_seal,
            ));
        }

        // Hoist the loop-invariant terms of the per-instruction integrity
        // polynomial (tag + context + layout). Every instruction is still
        // authenticated per dispatch against its build-specific slot; only the
        // constant subexpression is lifted out of the loop. Reduced mod
        // STATE_MOD so the per-dispatch sum keeps its magnitude and result.
        if self.config.instruction_integrity && !threaded_dispatch {
            let ic = &self.integrity_const_var;
            let context_term = self
                .shared
                .context_value
                .as_ref()
                .map(|context| format!("+{context}*{}", self.instruction_context_mul))
                .unwrap_or_default();
            s.push_str(&format!(
                "local {ic}=({}{context_term}+{}*{})%{STATE_MOD}\n",
                self.instruction_tag_add, self.layout_seal_var, self.instruction_layout_mul
            ));
        }

        match self.loop_variant {
            0 => s.push_str("while true do\n"),
            1 => s.push_str("repeat\n"),
            _ => s.push_str(&format!("while {c} do\n")),
        }
        if let Some(revoked) = self.shared.revoked() {
            s.push_str(&format!("if {revoked} then return end\n"));
        }
        if self.config.state_chaining {
            let key = &self.state_key_var;
            let witness = &self.state_witness_var;
            let counter = &self.witness_counter_var;
            s.push_str(&format!("local {decoded}={pc}-{}\n", self.key_mask_var));
            s.push_str(&format!("{counter}={counter}-1\n"));
            s.push_str(&format!(
                "if {counter}<1 then if {witness}~={decoded}*{}+{key}*{}+{} then {failure}(\"LUARIS_VM_STATE\") end {counter}=512 end\n",
                self.witness_mul, self.key_witness_mul, self.witness_add
            ));
        } else {
            s.push_str(&format!("local {decoded}={pc}\n"));
        }
        if threaded_dispatch {
            s.push_str(&format!("local {next_pc}=0\n"));
            s.push_str(&self.threaded_dispatch_call(decoded, next_pc));
        } else {
            s.push_str(&format!(
                "local {i}={c}[{decoded}]\nif not {i} then {failure}(\"LUARIS_VM_STATE\",0) end\n"
            ));
            if self.config.instruction_integrity {
                let field_terms = self
                    .instruction_field_mul
                    .iter()
                    .enumerate()
                    .map(|(index, multiplier)| format!("+{i}[{}]*{multiplier}", index + 1))
                    .collect::<String>();
                s.push_str(&format!(
                    "if {i}[7]~=({decoded}*{}{field_terms}+{})%{STATE_MOD} then {failure}(\"LUARIS_VM_INSTRUCTION\",0) end\n",
                    self.instruction_index_mul, self.integrity_const_var,
                ));
            }
            s.push_str(&format!(
                "local {o}=({i}[{}]-{decoded}*{}-{})%{STATE_MOD}\nlocal {next_pc}={i}[{}]\n",
                self.field(0),
                self.opcode_slot_mul,
                self.opcode_slot_add,
                self.field(5),
            ));
            s.push_str(&self.dispatch(r, k, i, next_pc));
        }

        if self.config.state_chaining {
            let key = &self.state_key_var;
            let witness = &self.state_witness_var;
            let km = &self.key_mask_var;
            s.push_str(&format!(
                "{key}=({key}*{}+{})%{STATE_MOD}\n",
                self.state_mul, self.state_add
            ));
            s.push_str(&format!("{km}={key}*{}\n", self.state_mask));
            s.push_str(&format!("{pc}={next_pc}+{km}\n"));
            s.push_str(&format!(
                "{witness}={next_pc}*{}+{key}*{}+{}\n",
                self.witness_mul, self.key_witness_mul, self.witness_add
            ));
        } else {
            s.push_str(&format!("{pc}={next_pc}\n"));
        }
        s.push_str(match self.loop_variant {
            1 => "until false\n",
            _ => "end\n",
        });
        s
    }

    /// One activation ABI for live captures, exact varargs and revocation ownership.
    /// Quartz changes register addressing after this entry-only initialization.
    fn activation_prelude(&self, s: &mut String, shared_instructions: bool) {
        let r=&self.rvar;
        let c=&self.cvar;
        let failure=self.shared.integrity_failure.as_deref().unwrap_or("error");
        // Preallocate the register file's array part in one shot. `#r` is never
        // observed and every slot is nil-initialized either way, so this is
        // behaviour-identical to `{}` while avoiding the geometric rehash churn
        // (and its garbage) as registers 1..peak are populated per call.
        if self.config.implementation==VmImplementation::Quartz {
            // Quartz's per-edge bank addresses occupy the hash part. Reserving
            // a peak-sized array here would leave that entire array unused.
            s.push_str(&format!("local {r}={{}}\n"));
        } else {
            s.push_str(&format!(
                "local {r}={create}({peak})\n",
                create = self.shared.portable_create,
                peak = self.peak_reg
            ));
        }
        // params were assigned regs 0..nparams in order; load them into r[reg].
        for (name, reg) in &self.params_snapshot {
            s.push_str(&format!("{r}[{reg}]={name}\n"));
        }
        // Positional executor arguments do not require an allocated object.
        // Only prototypes which read varargs need their per-invocation tuple.
        let needs_vararg = self.code.iter().any(|row| {
            let op = row[0];
            op == i64::from(self.opcodes.encode(VARARG))
                || op == i64::from(self.opcodes.encode(VARARG_PACK))
                || op == i64::from(self.opcodes.encode(HOSTCASE))
        });
        // Capture free names through live getter/setter cells. Snapshotting the
        // value once would miscompile `mutate(); return captured`, recursion,
        // and sibling closures that share a scalar upvalue.
        let u = &self.uvar;
        let reads = self
            .code
            .iter()
            .filter(|row| row[0] == i64::from(self.opcodes.encode(GETUP)))
            .map(|row| row[2] as usize)
            .collect::<HashSet<_>>();
        let writes = self
            .code
            .iter()
            .filter(|row| row[0] == i64::from(self.opcodes.encode(SETUP)))
            .map(|row| row[2] as usize)
            .collect::<HashSet<_>>();
        let access = &self.selector_var;
        let capture_gate = self
            .shared
            .revoked()
            .map(|revoked| format!("if {revoked} then return end\n"))
            .unwrap_or_default();
        let capture_slot = &self.call_base_var;
        let setter_value = &self.capture_setter_var;
        let mut capture_routes = Vec::new();
        for (index, name) in self.captures.iter().enumerate() {
            let slot = self.capture_slots[index];
            let (read, write) = self.capture_access[&slot];
            let mut routes = Vec::new();
            if reads.contains(&slot) {
                routes.push(format!("if {access}=={read} then return {name} end\n"));
            }
            if writes.contains(&slot) {
                routes.push(format!(
                    "if {access}=={write} then {name}={setter_value} return end\n"
                ));
            }
            capture_routes.push((
                slot,
                format!("if {capture_slot}=={slot} then {} end\n", routes.join("")),
            ));
        }
        // One live accessor per invocation replaces the capture table and its
        // per-name closures. Both the shuffled slot and its read/write token
        // are still checked. Balanced routing bounds lookup depth; no captured
        // value is cached or shared between invocations.
        fn capture_tree(routes: &[(usize, String)], slot: &str) -> String {
            if routes.len() == 1 {
                return routes[0].1.clone();
            }
            let middle = routes.len() / 2;
            format!(
                "if {slot}<{} then {} else {} end\n",
                routes[middle].0,
                capture_tree(&routes[..middle], slot),
                capture_tree(&routes[middle..], slot)
            )
        }
        if capture_routes.is_empty() {
            s.push_str(&format!("local {u}=nil\n"));
        } else {
            capture_routes.sort_by_key(|route| route.0);
            s.push_str(&format!(
                "local function {u}({capture_slot},{access},{setter_value})--{}\n{capture_gate}{}{failure}(\"LUARIS_VM_CAPTURE\",0) end\n",
                self.shared.generated_body_marker, capture_tree(&capture_routes, capture_slot)
            ));
        }
        if needs_vararg {
            if self.has_vararg {
                s.push_str(&format!(
                    "local {}={}(...)\n",
                    self.vararg_var, self.shared.portable_pack
                ));
            } else {
                s.push_str(&format!("local {}={{n=0}}\n", self.vararg_var));
            }
        } else {
            s.push_str(&format!("local {}=nil\n", self.vararg_var));
        }
        if let Some(state) = &self.shared.revocation_state {
            let mut reg = format!("{state}.v[{r}]=true");
            if !shared_instructions {
                reg.push_str(&format!(" {state}.v[{c}]=true"));
            }
            if needs_vararg {
                reg.push_str(&format!(" {state}.v[{}]=true", self.vararg_var));
            }
            reg.push('\n');
            s.push_str(&reg);
        }
        s.push_str(&format!("local {}=0\n", self.dummy_var));

    }

    /// Exact tuples stay in one owned register instead of an unbounded live
    /// register range. This covers nested expandable calls and nil holes while
    /// keeping recursive/yielding invocations and their temporaries separate.
    fn tuple_operation_bodies(&self, r: &str, i: &str, threaded: bool) -> Vec<(u8, String)> {
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let d = format!("{i}[{}]", self.field(4));
        let base = &self.call_base_var;
        let count = &self.arg_count_var;
        let nres = &self.result_count_var;
        let args = &self.args_var;
        let n = &self.loop_index_var;
        let results = &self.results_var;
        let tail = &self.operand_left_var;
        let pack = &self.shared.portable_pack;
        let unpack = &self.shared.portable_unpack;
        let denied = if threaded {
            format!("{}={pack}() return 0", self.ret_slot_var)
        } else {
            "return".to_owned()
        };
        let gate = self
            .shared
            .revocation_state
            .as_ref()
            .map(|state| {
                format!("if {state}.r and {state}D() then {denied} end ")
            })
            .unwrap_or_default();
        let own = |value: &str| {
            self.shared
                .revocation_state
                .as_ref()
                .map(|state| format!("{state}.v[{value}]=true "))
                .unwrap_or_default()
        };
        let append = format!("if {d}~=0 then local {tail}={r}[{d}-1] for {n}=1,{tail}.n do {args}[{count}+{n}]={tail}[{n}] end {count}={count}+{tail}.n end ");
        let arguments = format!("local {base}={a} local {count}={b} local {nres}={c} local {args}={{}} {}for {n}=1,{count} do {args}[{n}]={r}[{base}+{n}] end {append}", own(args));
        let invoke = format!(
            "local {results}={pack}({r}[{base}]({unpack}({args},1,{count}))) {gate}{}",
            own(results)
        );
        let finish = if threaded {
            format!("{}={results} return 0", self.ret_slot_var)
        } else {
            format!("return {unpack}({results},1,{results}.n)")
        };
        let direct = if threaded {
            format!(
                "{}={pack}({unpack}({r},{a},{a}+{b}-1)) return 0",
                self.ret_slot_var
            )
        } else if self.shared.executor_lanes == 4 {
            // The shared threaded dispatcher can transfer these fixed arities
            // without allocating a pack table on every predicate/helper call.
            format!("if {b}==0 then return elseif {b}==1 then return {r}[{a}] elseif {b}==2 then return {r}[{a}],{r}[{a}+1] elseif {b}==3 then return {r}[{a}],{r}[{a}+1],{r}[{a}+2] end return {unpack}({r},{a},{a}+{b}-1)")
        } else {
            format!("return {unpack}({r},{a},{a}+{b}-1)")
        };
        let returns = format!("if {d}==0 then {direct} end local {base}={a} local {count}={b} local {args}={{}} for {n}=1,{count} do {args}[{n}]={r}[{base}+{n}-1] end {append}local {results}={args} {results}.n={count} {finish}");
        vec![
            (self.opcodes.encode(CALL), format!("{arguments}{invoke}if {nres}<0 then {r}[{base}]={results} else for {n}=1,{nres} do {r}[{base}+{n}-1]={results}[{n}] end end")),
            (self.opcodes.encode(RETCALL), format!("{arguments}{invoke}{finish}")),
            (self.opcodes.encode(RET), returns),
            (self.opcodes.encode(VARARG_PACK), format!("{r}[{a}]={}", self.vararg_var)),
            // table.move sizes the array part to the tuple, so nil holes stay inside `#` as in Luau.
            (self.opcodes.encode(SETLIST_EXPAND), if self.config.lua51 { format!("local {tail}={r}[{c}] for {n}=1,{tail}.n do {r}[{a}][{b}+{n}-1]={tail}[{n}] end") } else { format!("local {tail}={r}[{c}] if {move} then {move}({tail},1,{tail}.n,{b},{r}[{a}]) else for {n}=1,{tail}.n do {r}[{a}][{b}+{n}-1]={tail}[{n}] end end", move = self.shared.table_move()) }),
        ]
    }

    fn threaded_blocks(
        &self,
        r: &str,
        k: &str,
        cvar: &str,
        instructions: &[[i64; 6]],
        logical_to_physical: &[usize],
        layout_seal: u64,
    ) -> String {
        let i = &self.ivar;
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        let u = &self.uvar;
        let operand = &self.operand_left_var;
        let selector = &self.selector_var;
        let pack = &self.shared.portable_pack;
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let ret_slot = &self.ret_slot_var;
        let op = |semantic| self.opcodes.encode(semantic);
        let mut operation_bodies: HashMap<u8, String> = vec![
            (op(LOADK), format!("{r}[{a}]={k}({b})")),
            (op(LOADBOOL), format!("{r}[{a}]=({b}~=0)")),
            (op(LOADNIL), format!("{r}[{a}]=nil")),
            (op(MOVE), format!("{r}[{a}]={r}[{b}]")),
            (op(GETUP), format!("{r}[{a}]={u}({b},{c})")),
            (op(SETUP), format!("{u}({b},{c},{r}[{a}])")),
            (op(VARARG), format!("{r}[{a}]={}[{b}]", self.vararg_var)),
            (op(GETTABLE), format!("{r}[{a}]={r}[{b}][{r}[{c}]]")),
            (op(SETTABLE), format!("{r}[{a}][{r}[{b}]]={r}[{c}]")),
            (op(NEWTABLE), self.new_table_body(r, &a, &b)),
            (
                op(SELF),
                format!("{r}[{a}+1]={r}[{b}] {r}[{a}]={r}[{b}][{k}({c})]"),
            ),
            (op(RETNONE), format!("{ret_slot}={pack}() return 0")),
            (op(JMP), format!("return {a}")),
            (op(TEST), format!("if not {r}[{a}] then return {b} end")),
            (op(BIN), self.bin_dispatch(r, i)),
            (op(UN), format!("local {operand}={r}[{c}] local {selector}={b} if {selector}==1 then {r}[{a}]=-{operand} elseif {selector}==2 then {r}[{a}]=not {operand} else {r}[{a}]=#{operand} end")),
        ]
        .into_iter()
        .collect();
        operation_bodies.extend(self.specialized_operation_bodies(r, i));
        operation_bodies.extend(self.extended_operation_bodies(r, k, i, None));
        operation_bodies.extend(self.tuple_operation_bodies(r, i, true));

        // Start a handler at every control-flow target and after every branch
        // or return. Long straight-line runs are split at build-varying bounded
        // intervals; this keeps the generated functions small and changes the
        // threaded graph from one build to the next without reintroducing a
        // central opcode decoder.
        let instruction_count = self.code.len();
        let mut leaders = HashSet::new();
        if instruction_count > 0 {
            leaders.insert(1usize);
        }
        for (offset, row) in self.code.iter().enumerate() {
            let logical = offset + 1;
            if let Some(field) = self.branch_field(row[0]) {
                if row[field] > 0 && row[field] as usize <= instruction_count {
                    leaders.insert(row[field] as usize);
                }
                if logical < instruction_count {
                    leaders.insert(logical + 1);
                }
            } else if self.is_return_opcode(row[0]) && logical < instruction_count {
                leaders.insert(logical + 1);
            }
        }

        let mut natural_leaders = leaders.iter().copied().collect::<Vec<_>>();
        natural_leaders.sort_unstable();
        let mut split_rng = Rng::new(self.layout_seed ^ 0x424C_4F43_4B53);
        for (position, start) in natural_leaders.iter().copied().enumerate() {
            let end = natural_leaders
                .get(position + 1)
                .copied()
                .unwrap_or(instruction_count + 1);
            let mut cursor = start;
            while cursor < end {
                // Larger straight-line runs per handler mean far fewer Lua
                // function calls through the dispatch table on hot loops, while
                // still fragmenting long runs so no single handler mirrors a
                // whole function and no central opcode decoder reappears.
                cursor += 28 + (split_rng.next() % 20) as usize;
                if cursor < end {
                    leaders.insert(cursor);
                }
            }
        }

        let mut ordered_leaders = leaders.into_iter().collect::<Vec<_>>();
        ordered_leaders.sort_unstable();
        let mut blocks = ordered_leaders
            .iter()
            .copied()
            .enumerate()
            .map(|(position, start)| {
                let end = ordered_leaders
                    .get(position + 1)
                    .copied()
                    .unwrap_or(instruction_count + 1);
                (start, end)
            })
            .collect::<Vec<_>>();
        split_rng.shuffle(&mut blocks);

        let revocation_gate = self
            .shared
            .revocation_state
            .as_ref()
            .map(|state| {
                format!("if {state}.r and {state}D() then {ret_slot}={pack}() return 0 end\n")
            })
            .unwrap_or_default();

        let table = &self.lane_var;
        // Shared return slot: handlers store packed results here and return the
        // sentinel 0, so the common fall-through/jump path is a single-value
        // return (no multi-value tuple) through the dispatch driver.
        let mut output = format!("local {ret_slot}\nlocal {table}={{}}\n");
        for (start, end) in blocks {
            let physical_start = logical_to_physical[start];
            output.push_str(&format!(
                "{table}[{physical_start}]=function({r},{k},{cvar},{u})--{}\nlocal {i}\n",
                self.shared.generated_body_marker
            ));
            let mut unconditional_return = false;
            for (logical, &physical) in logical_to_physical.iter().enumerate().take(end).skip(start)
            {
                let encoded_opcode = self.code[logical - 1][0] as u8;
                let body = operation_bodies
                    .get(&encoded_opcode)
                    .expect("every real opcode must have a threaded operation body");
                // Fetch the authenticated instruction row. The per-instruction
                // opcode re-check is redundant here: threaded dispatch only ships
                // with instruction integrity on, and the i[7] tag below binds the
                // opcode and every operand to this physical slot. A tampered or
                // missing row fails closed when the operation body indexes it.
                output.push_str(&format!("{i}={cvar}[{physical}]\n"));
                if !self.config.instruction_integrity {
                    let stored_opcode = self.encode_slot_opcode(encoded_opcode, physical);
                    output.push_str(&format!(
                        "if not {i} or {i}[{}]~={stored_opcode} then return end\n",
                        self.field(0)
                    ));
                }
                if self.config.instruction_integrity {
                    let field_terms = self
                        .instruction_field_mul
                        .iter()
                        .enumerate()
                        .map(|(index, multiplier)| format!("+{i}[{}]*{multiplier}", index + 1))
                        .collect::<String>();
                    let context_term = self
                        .shared
                        .context_value
                        .as_ref()
                        .map(|context| format!("+{context}*{}", self.instruction_context_mul))
                        .unwrap_or_default();
                    let layout_term = format!("+{layout_seal}*{}", self.instruction_layout_mul);
                    output.push_str(&format!(
                        "if {i}[7]~=({physical}*{}{field_terms}+{}{context_term}{layout_term})%{STATE_MOD} then {failure}(\"LUARIS_VM_INSTRUCTION\",0) end\n",
                        self.instruction_index_mul, self.instruction_tag_add
                    ));
                }
                output.push_str(body);
                output.push('\n');
                unconditional_return =
                    self.is_return_opcode(i64::from(encoded_opcode)) || encoded_opcode == op(JMP);
                if unconditional_return {
                    break;
                }
                output.push_str(&revocation_gate);
            }
            if !unconditional_return {
                let last_logical = end - 1;
                let last_physical = logical_to_physical[last_logical];
                let last_row = &instructions[last_physical - 1];
                output.push_str(&format!("return {}\n", last_row[self.field(5) - 1]));
            }
            output.push_str("end\n");
        }
        // Include real, bounded decoy interpreters in the threaded table too.
        // No customer edge points here, and they use only private registers.
        for (physical, row) in instructions.iter().enumerate() {
            let opcode = (row[self.field(0) - 1]
                - (physical as i64 + 1) * self.opcode_slot_mul as i64
                - self.opcode_slot_add as i64)
                .rem_euclid(STATE_MOD as i64) as u8;
            if let Some(index) = self
                .opcodes
                .decoys
                .iter()
                .position(|candidate| *candidate == opcode)
            {
                output.push_str(&format!("{table}[{}]=function({r},{k},{cvar},{u})--{}\nlocal {i}={cvar}[{}]\n{}\n{ret_slot}={pack}() return 0\nend\n", physical+1, self.shared.generated_body_marker, physical+1, self.decoy_body(i,index)));
            }
        }
        output
    }

    fn threaded_dispatch_call(&self, decoded: &str, next_pc: &str) -> String {
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        let table = &self.lane_var;
        let ret_slot = &self.ret_slot_var;
        let unpack = &self.shared.portable_unpack;
        let r = &self.rvar;
        let k = &self.kvar;
        let c = &self.cvar;
        let u = &self.uvar;
        // Single-value dispatch: a handler returns the next program counter, or
        // the sentinel 0 when the function has returned (its packed results wait
        // in the shared return slot). The handler is called directly off the
        // shuffled table; a corrupt pc indexes nil and fails closed on the call.
        format!(
            "if not {table}[{decoded}] then {failure}(\"LUARIS_VM_STATE\",0) end\n{next_pc}={table}[{decoded}]({r},{k},{c},{u})\nif {next_pc}==0 then return {unpack}({ret_slot},1,{ret_slot}.n) end\n"
        )
    }

    fn instruction_tag(&self, index: usize, instruction: &[i64; 6], layout_seal: u64) -> u64 {
        let mut tag = (self.instruction_tag_add
            + (index as u64 * self.instruction_index_mul) % STATE_MOD)
            % STATE_MOD;
        for (field, multiplier) in instruction.iter().zip(self.instruction_field_mul) {
            let normalized = field.rem_euclid(STATE_MOD as i64) as u64;
            tag = (tag + normalized * multiplier) % STATE_MOD;
        }
        if self.shared.context_value.is_some() {
            tag = (tag + self.shared.context_expected * self.instruction_context_mul % STATE_MOD)
                % STATE_MOD;
        }
        tag = (tag + layout_seal * self.instruction_layout_mul % STATE_MOD) % STATE_MOD;
        tag
    }

    fn operation_handlers(&self, r: &str, k: &str, i: &str, next_pc: &str) -> Vec<(u8, String)> {
        let u = &self.uvar;
        let operand = &self.operand_left_var;
        let selector = &self.selector_var;
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let op = |semantic| self.opcodes.encode(semantic);
        let mut handlers: Vec<(u8, String)> = vec![
            (op(LOADK), format!("{r}[{a}]={k}({b})")),
            (op(LOADBOOL), format!("{r}[{a}]=({b}~=0)")),
            (op(LOADNIL), format!("{r}[{a}]=nil")),
            (op(MOVE), format!("{r}[{a}]={r}[{b}]")),
            (op(GETUP), format!("{r}[{a}]={u}({b},{c})")),
            (op(SETUP), format!("{u}({b},{c},{r}[{a}])")),
            (op(VARARG), format!("{r}[{a}]={}[{b}]", self.vararg_var)),
            (op(GETTABLE), format!("{r}[{a}]={r}[{b}][{r}[{c}]]")),
            (op(SETTABLE), format!("{r}[{a}][{r}[{b}]]={r}[{c}]")),
            (op(NEWTABLE), self.new_table_body(r, &a, &b)),
            (
                op(SELF),
                format!("{r}[{a}+1]={r}[{b}] {r}[{a}]={r}[{b}][{k}({c})]"),
            ),
            (op(RETNONE), "return".to_string()),
            (op(JMP), format!("{next_pc}={a}")),
            (op(TEST), format!("if not {r}[{a}] then {next_pc}={b} end")),
            (op(BIN), self.bin_dispatch(r, i)),
            (op(UN), format!("local {operand}={r}[{c}] local {selector}={b} if {selector}==1 then {r}[{a}]=-{operand} elseif {selector}==2 then {r}[{a}]=not {operand} else {r}[{a}]=#{operand} end")),
        ];
        handlers.extend(self.specialized_operation_bodies(r, i));
        handlers.extend(self.extended_operation_bodies(r, k, i, Some(next_pc)));
        handlers.extend(self.tuple_operation_bodies(r, i, false));
        let used: HashSet<_> = self.code.iter().map(|row| row[0] as u8).collect();
        handlers.retain(|(opcode, _)| used.contains(opcode));
        for (index, opcode) in self.opcodes.decoys.iter().enumerate() {
            handlers.push((*opcode, self.decoy_body(i, index)));
        }

        handlers
    }

    fn dispatch(&self, r: &str, k: &str, i: &str, next_pc: &str) -> String {
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        let handlers = self.operation_handlers(r, k, i, next_pc);
        let mut lane_count = usize::from(self.config.dispatch_lanes)
            .min(handlers.len())
            .max(1);
        let lanes = loop {
            let mut candidate = vec![Vec::<(u8, String)>::new(); lane_count];
            for handler in &handlers {
                let lane = ((u64::from(handler.0) * self.lane_mul + self.lane_add)
                    % lane_count as u64) as usize;
                candidate[lane].push(handler.clone());
            }
            if lane_count == 1 || candidate.iter().all(|lane| !lane.is_empty()) {
                break candidate;
            }
            lane_count -= 1;
        };

        let weights = self.opcode_weights();
        let render_handlers = |items: &[(u8, String)]| {
            // A small hot prefix avoids a tree walk for dominant operations.
            // The remaining real and decoy operations use a bounded binary tree.
            let mut items = items.to_vec();
            items.sort_by_key(|(op, _)| (std::cmp::Reverse(weights[usize::from(*op)]), *op));
            let hot_count = items
                .iter()
                .take(2)
                .take_while(|(op, _)| weights[usize::from(*op)] >= 3)
                .count();
            let cold = &items[hot_count..];
            let mut output = String::new();
            for (index, (opcode, body)) in items[..hot_count].iter().enumerate() {
                output.push_str(if index == 0 { "if " } else { "elseif " });
                output.push_str(&format!("{}=={opcode} then {body}\n", self.ovar));
            }
            if hot_count > 0 {
                output.push_str("else\n");
            }
            output.push_str(&self.binary_dispatch_tree(cold));
            if hot_count > 0 {
                output.push_str("end\n");
            }
            output
        };
        if lane_count == 1 {
            return render_handlers(&lanes[0]);
        }

        let lane_var = &self.lane_var;
        let mut output = format!(
            "local {lane_var}=({}*{}+{})%{lane_count}\n",
            self.ovar, self.lane_mul, self.lane_add
        );
        for (lane, handlers) in lanes.iter().enumerate() {
            output.push_str(if lane == 0 { "if " } else { "elseif " });
            output.push_str(&format!("{lane_var}=={lane} then\n"));
            output.push_str(&render_handlers(handlers));
        }
        output.push_str(&format!("else {failure}(\"LUARIS_VM_STATE\",0) end\n"));
        output
    }

    /// `b` carries Luau's allocation shape; zero keeps the plain constructor.
    pub(super) fn new_table_body(&self, r: &str, a: &str, b: &str) -> String {
        if self.config.lua51 { return format!("{r}[{a}]={{}}"); }
        format!("if {b}==0 then {r}[{a}]={{}} else {r}[{a}]={}({b}) end", self.shared.table_factory())
    }

    /// Luau owns `//` and its `__idiv` metamethod; Lua 5.1 has neither.
    fn floor_divide(&self, left: &str, right: &str) -> String {
        if self.config.lua51 { format!("{}({left}/{right})", self.shared.portable_floor) } else { format!("{left}//{right}") }
    }

    fn decoy_body(&self, i: &str, index: usize) -> String {
        if self.config.poison_decoys {
            let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
            format!("{failure}(\"LUARIS_VM_DECOY_{}\")", index + 1)
        } else {
            format!(
                "{}={}[5]({i}[{}],{i}[{}],{i}[{}],{i}[{}],{})",
                self.dummy_var,
                self.shared.codec,
                self.field(1),
                self.field(2),
                self.field(3),
                self.field(4),
                self.dummy_var
            )
        }
    }

    fn opcode_weights(&self) -> [usize; 256] {
        if let Some(weights) = self.dispatch_weights {
            return weights;
        }
        let mut weights = [0usize; 256];
        let mut depth_delta = vec![0i64; self.code.len() + 1];
        for (index, row) in self.code.iter().enumerate() {
            if let Some(field) = self.branch_field(row[0]) {
                if row[field] > 0 && row[field] as usize <= index + 1 {
                    depth_delta[row[field] as usize - 1] += 1;
                    depth_delta[index + 1] -= 1;
                }
            }
        }
        let mut depth = 0i64;
        for (index, row) in self.code.iter().enumerate() {
            depth += depth_delta[index];
            weights[row[0] as usize] += 1usize << (depth.clamp(0, 3) * 3);
        }
        weights
    }

    fn binary_dispatch_tree(&self, handlers: &[(u8, String)]) -> String {
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        if handlers.is_empty() {
            return format!("{failure}(\"LUARIS_VM_OPCODE\",0)\n");
        }
        if handlers.len() == 1 {
            let (op, body) = &handlers[0];
            return format!(
                "if {}=={op} then {body}\nelse {failure}(\"LUARIS_VM_OPCODE\",0) end\n",
                self.ovar
            );
        }
        let mut sorted = handlers.to_vec();
        sorted.sort_by_key(|(opcode, _)| *opcode);
        let middle = sorted.len() / 2;
        let pivot = sorted[middle].0;
        let left = self.binary_dispatch_tree(&sorted[..middle]);
        let right = self.binary_dispatch_tree(&sorted[middle..]);
        if (self.layout_seed ^ u64::from(pivot)) & 1 == 0 {
            format!("if {}<{pivot} then\n{left}else\n{right}end\n", self.ovar)
        } else {
            format!("if {}>={pivot} then\n{right}else\n{left}end\n", self.ovar)
        }
    }

    fn extended_operation_bodies(
        &self,
        r: &str,
        k: &str,
        i: &str,
        next: Option<&str>,
    ) -> Vec<(u8, String)> {
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let d = format!("{i}[{}]", self.field(4));
        let jump = |target: &str| match next {
            Some(pc) => format!("{pc}={target}"),
            None => format!("return {target}"),
        };
        let op = |semantic| self.opcodes.encode(semantic);
        let mut handlers = Vec::new();
        // Numeric reconstruction packets preserve the randomized decomposition
        // and every authenticated constant read. Only redundant dispatches go.
        let x = &self.operand_left_var;
        let y = &self.operand_right_var;
        let value = &self.results_var;
        let numeric_type = self.shared.numeric_type();
        let failure = self.shared.integrity_failure.as_deref().unwrap_or("error");
        handlers.push((op(LITERAL_SUBTRACT), format!("local {x}={k}({b}) local {y}={k}({c}) {r}[{a}]={x}-{y}")));
        handlers.push((op(RADIX_ACCUMULATE), format!("if {numeric_type}({r}[{a}])~='number' then {failure}(\"LUARIS_VM_NUMERIC\",0) end local {x}={k}({b}) local {value}={r}[{a}]*{x} local {x}={k}({c}) local {y}={k}({d}) {r}[{a}]={value}+({x}-{y})")));
        handlers.push((op(LITERAL_POWER_SCALE), format!("if {numeric_type}({r}[{a}])~='number' then {failure}(\"LUARIS_VM_NUMERIC\",0) end local {x}={k}({b}) local {y}={k}({c}) if {d}==1 then {y}=-{y} end {r}[{a}]={r}[{a}]*({x}^{y})")));
        for (index, operator) in BINARY_OPERATORS.iter().enumerate() {
            let expression = if *operator == "//" {
                self.floor_divide(&format!("{r}[{b}]"), &format!("{r}[{c}]"))
            } else {
                format!("{r}[{b}]{operator}{r}[{c}]")
            };
            handlers.push((
                op(CONST_BINARY_BASE + index as u8),
                format!("{r}[{c}]={k}({d}) {r}[{a}]={expression}"),
            ));
        }
        for (index, operator) in BINARY_OPERATORS.iter().enumerate() {
            let expression = if *operator == "//" {
                self.floor_divide(&format!("{r}[{b}]"), &format!("{r}[{c}]"))
            } else {
                format!("{r}[{b}]{operator}{r}[{c}]")
            };
            handlers.push((
                op(REGISTER_BINARY_BASE + index as u8),
                format!("{r}[{c}]={r}[{d}] {r}[{a}]={expression}"),
            ));
        }
        handlers.push((
            op(CONST_GETTABLE),
            format!("{r}[{c}]={k}({d}) {r}[{a}]={r}[{b}][{r}[{c}]]"),
        ));
        handlers.push((
            op(CONST_SETTABLE),
            format!("{r}[{c}]={k}({d}) {r}[{a}][{r}[{c}]]={r}[{b}]"),
        ));
        for (index, operator) in BINARY_OPERATORS[7..13].iter().enumerate() {
            handlers.push((
                op(COMPARE_BRANCH_BASE + index as u8),
                format!(
                    "{r}[{a}]={r}[{b}]{operator}{r}[{c}] if not {r}[{a}] then {} end",
                    jump(&d)
                ),
            ));
            handlers.push((
                op(CONST_COMPARE_BRANCH_BASE + index as u8),
                format!("local {x}={a}%4096 local {y}=({a}-{x})/4096 {r}[{y}]={k}({c}) {r}[{x}]={r}[{b}]{operator}{r}[{y}] if not {r}[{x}] then {} end", jump(&d)),
            ));
        }
        let call_gate = self
            .shared
            .revocation_state
            .as_ref()
            .map(|state| {
                let denied = if next.is_some() {
                    "return".to_owned()
                } else {
                    format!(
                        "{}={}() return 0",
                        self.ret_slot_var, self.shared.portable_pack
                    )
                };
                format!("if {state}.r and {state}D() then {denied} end ")
            })
            .unwrap_or_default();
        for nargs in 0..=6 {
            for nres in 0..=2 {
                let arguments = (1..=nargs)
                    .map(|offset| format!("{r}[{a}+{offset}]"))
                    .collect::<Vec<_>>()
                    .join(",");
                let call = format!("{r}[{a}]({arguments})");
                let body = match nres {
                    0 => format!("{call} {call_gate}"),
                    1 => format!(
                        "local {}={call} {call_gate}{r}[{a}]={}",
                        self.operand_left_var, self.operand_left_var
                    ),
                    _ => format!(
                        "local {},{}={call} {call_gate}{r}[{a}]={} {r}[{a}+1]={}",
                        self.operand_left_var,
                        self.operand_right_var,
                        self.operand_left_var,
                        self.operand_right_var
                    ),
                };
                handlers.push((op(FIXED_CALL_BASE + nargs * 3 + nres), body.clone()));
                if nargs > 0 {
                    // Preserve the final argument write and the post-read
                    // revocation boundary. The combined instruction seals the
                    // source, destination, arities and fallthrough together.
                    // No host value, decrypted constant or tag is cached.
                    for (family, source) in [(REGISTER_CALL_BASE, r), (CONSTANT_CALL_BASE, k)] {
                        let argument = if family == CONSTANT_CALL_BASE {
                            format!("{source}({b})")
                        } else {
                            format!("{source}[{b}]")
                        };
                        handlers.push((
                            op(family + (nargs - 1) * 3 + nres),
                            format!(
                                "local {}={argument} {call_gate}{r}[{a}+{nargs}]={} {body}",
                                self.call_base_var, self.call_base_var
                            ),
                        ));
                    }
                }
            }
        }
        let base = &self.call_base_var;
        let tonumber = format!("{}[3]", self.shared.codec);
        let failure = format!("{}[6]", self.shared.codec);
        // Match Luau FORNPREP/FORNLOOP exactly, including zero and NaN steps.
        let condition = format!("(({r}[{base}+2]>0 and {r}[{base}]<={r}[{base}+1]) or (not ({r}[{base}+2]>0) and {r}[{base}+1]<={r}[{base}]))");
        // A rejected control value reaches a native `for`, which raises Luau's own catchable error.
        let mut prepare = format!("local {x},{y},{value}={tonumber}({r}[{base}]),{tonumber}({r}[{base}+1]),{tonumber}({r}[{base}+2]) if not ({x} and {y} and {value}) then for {x}={r}[{base}],{r}[{base}+1],{r}[{base}+2] do break end {failure}(\"invalid numeric for control\",0) end {r}[{base}]={x} {r}[{base}+1]={y} {r}[{base}+2]={value} if {condition} then {r}[{base}+3]={r}[{base}] else {} end", jump(&b));
        let mut advance = format!("{r}[{base}]={r}[{base}]+{r}[{base}+2] if {condition} then {r}[{base}+3]={r}[{base}] {} end", jump(&b));
        if self.config.lua51 {
            let modern = format!("{}[9]", self.shared.codec);
            prepare = format!("if {modern} then {r}[{base}],{r}[{base}+1],{r}[{base}+2]={modern}[1]({r}[{base}],{r}[{base}+1],{r}[{base}+2]) if {r}[{base}]==nil then {} else {r}[{base}+3]={r}[{base}] end else {prepare} end", jump(&b));
            advance = format!("if {modern} then {r}[{base}]={modern}[2]({r}[{base}],{r}[{base}+1],{r}[{base}+2]) if {r}[{base}]~=nil then {r}[{base}+3]={r}[{base}] {} end else {advance} end", jump(&b));
        }
        handlers.push((op(FORPREP), format!("local {base}={a} {prepare}")));
        handlers.push((op(FORLOOP), format!("local {base}={a} {advance}")));
        let results = &self.results_var;
        let unpack = &self.shared.portable_unpack;
        let varargs = &self.vararg_var;
        let gate = self
            .shared
            .revocation_state
            .as_ref()
            .map(|state| {
                format!("if {state}.r and {state}D() then return end ")
            })
            .unwrap_or_default();
        for nargs in 0..=6 {
            let arguments = (1..=nargs)
                .map(|offset| format!("{r}[{a}+{offset}]"))
                .collect::<Vec<_>>()
                .join(",");
            let finish = match next {
                Some(_) => format!("return {unpack}({results},1,{results}.n)"),
                None => format!("{}={results} return 0", self.ret_slot_var),
            };
            let denied = match next {
                Some(_) => gate.clone(),
                None => gate.replace(
                    "then return end",
                    &format!(
                        "then {}={}() return 0 end",
                        self.ret_slot_var, self.shared.portable_pack
                    ),
                ),
            };
            handlers.push((
                op(FIXED_RETCALL_BASE + nargs),
                format!(
                    "local {results}={}({r}[{a}]({arguments})) {denied}{finish}",
                    self.shared.portable_pack
                ),
            ));
        }
        handlers.push((op(HOSTCASE), format!("if {c}==1 then local {results}={r}[0][{a}]({unpack}({varargs},1,{varargs}.n)) {gate}if {results}~={r}[1] then {failure}(\"LUARIS_VM_CASE\",0) end else local {results}={}({r}[0][{a}]({unpack}({varargs},1,{varargs}.n))) {gate}if {results}[1]~={r}[1] then return {unpack}({results},1,{results}.n) end end if {b}==0 then return end {}",self.shared.portable_pack,jump(&b))));
        handlers
    }

    fn specialized_operation_bodies(&self, r: &str, i: &str) -> Vec<(u8, String)> {
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let d = format!("{i}[{}]", self.field(4));
        let mut handlers = Vec::with_capacity(BINARY_OPERATORS.len() + UNARY_OPERATORS.len());
        for (index, operator) in BINARY_OPERATORS.iter().enumerate() {
            let expression = if *operator == "//" {
                self.floor_divide(&format!("{r}[{b}]"), &format!("{r}[{d}]"))
            } else {
                format!("{r}[{b}]{operator}{r}[{d}]")
            };
            handlers.push((
                self.opcodes.encode(BINARY_OPCODE_BASE + index as u8),
                format!("{r}[{a}]={expression}"),
            ));
        }
        for (index, operator) in UNARY_OPERATORS.iter().enumerate() {
            handlers.push((
                self.opcodes.encode(UNARY_OPCODE_BASE + index as u8),
                format!("{r}[{a}]={operator}{r}[{c}]"),
            ));
        }
        handlers
    }

    fn bin_dispatch(&self, r: &str, i: &str) -> String {
        let lhs = &self.operand_left_var;
        let rhs = &self.operand_right_var;
        let selector = &self.selector_var;
        let floor_divide = self.floor_divide(lhs, rhs);
        let a = format!("{i}[{}]", self.field(1));
        let b = format!("{i}[{}]", self.field(2));
        let c = format!("{i}[{}]", self.field(3));
        let d = format!("{i}[{}]", self.field(4));
        format!(
            "local {lhs}={r}[{b}] local {rhs}={r}[{d}] local {selector}={c} \
             if {selector}==1 then {r}[{a}]={lhs}+{rhs} elseif {selector}==2 then {r}[{a}]={lhs}-{rhs} \
             elseif {selector}==3 then {r}[{a}]={lhs}*{rhs} elseif {selector}==4 then {r}[{a}]={lhs}/{rhs} \
             elseif {selector}==5 then {r}[{a}]={lhs}%{rhs} elseif {selector}==6 then {r}[{a}]={lhs}^{rhs} \
             elseif {selector}==7 then {r}[{a}]={lhs}..{rhs} elseif {selector}==8 then {r}[{a}]=({lhs}=={rhs}) \
             elseif {selector}==9 then {r}[{a}]=({lhs}~={rhs}) elseif {selector}==10 then {r}[{a}]=({lhs}<{rhs}) \
             elseif {selector}==11 then {r}[{a}]=({lhs}<={rhs}) elseif {selector}==12 then {r}[{a}]=({lhs}>{rhs}) \
             elseif {selector}==13 then {r}[{a}]=({lhs}>={rhs}) else {r}[{a}]={floor_divide} end",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::global_proxy::GlobalProxy;
    use crate::string_encrypt::SharedStringPool;
    use luaris_ast::{parse, print};
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn startup_bindings(source:&str)->Vec<(usize,String)> {
        source.match_indices("=(function(").filter_map(|(start,_)| {
            let line=source[..start].rfind('\n').map_or(0,|index|index+1);
            let raw=source[line..start].trim();let name=raw.strip_prefix("local ").unwrap_or(raw).trim();
            let mut chars=name.chars();
            if !chars.next().is_some_and(|ch|ch.is_ascii_alphabetic()||ch=='_') || !chars.all(|ch|ch.is_ascii_alphanumeric()||ch=='_') {return None;}
            Some((start,name.to_owned()))
        }).collect()
    }

    #[test]
    fn guard_inlining_preserves_renamed_member_callbacks_and_literal_bytes() {
        let source="local ctx={check=function()return true end} local renamed=ctx local text='check() ctx.check() 🚀' local function doublecheck()return 7 end check(); check ( ) assert(ctx.check() and renamed.check() and doublecheck()==7) assert(text=='check() ctx.check() 🚀') return true";
        let output=inline_owned_check_calls(source,"guard()");
        assert!(parse(&output).is_ok());
        for lua51 in [false,true] {
            let harness=format!("local calls=0 local function guard()calls=calls+1 end local result=(function() {output} end)() assert(result and calls==2) return true");
            assert_eq!(crate::onyx_vm::language::tests::execute(&harness,lua51),crate::onyx_vm::language::tests::execute("return true",lua51));
        }
    }

    #[test]
    fn runtime_graft_matches_concatenation_with_eof_and_origin_metadata() {
        let prefix="-- runtime\nreturn(function(anchor,...)\nlocal initialized=true;\n";
        let suffix="\nend)(1,...)\n-- runtime end\n";
        for source in ["", "-- EOF only", "return ...", "return nil,false; -- EOF", "local x=1;\nreturn function(...) return x,... end;\n-- tail\n", "\nlocal function outer(value)\n return function() return value end\nend\nreturn outer(3)\n"] {
            let _scope=luaris_ast::source_map::Scope::enter(source);
            let body=luaris_ast::source_map::mark_original(parse(source).unwrap());
            let expected=parse(&format!("{prefix}{}{suffix}",print(&body))).unwrap();
            let actual=graft_runtime_body(parse(&format!("{prefix}{suffix}")).unwrap(),body,None).update_positions();
            assert_eq!(print(&actual),print(&expected),"source: {source}");
            let syntax=|ast:&full_moon::ast::Ast|ast.nodes().tokens().map(|token|(token.token().to_string(),token.token().start_position(),token.token().end_position())).collect::<Vec<_>>();
            assert_eq!(syntax(&actual),syntax(&expected),"global syntax positions");
            struct Lines(Vec<Option<usize>>);
            impl full_moon::visitors::Visitor for Lines {
                fn visit_function_body(&mut self,body:&FunctionBody){self.0.push(luaris_ast::source_map::line(body));}
            }
            let lines=|ast:&full_moon::ast::Ast|{let mut lines=Lines(Vec::new());full_moon::visitors::Visitor::visit_ast(&mut lines,ast);lines.0};
            assert_eq!(lines(&actual),lines(&expected),"source origins");
        }
    }

    pub(super) fn transform(src: &str, vm: BytecodeVm) -> String {
        let source = src.to_owned();
        std::thread::Builder::new()
            .name("luaris-bytecode-vm-test".to_owned())
            .stack_size(256 * 1024 * 1024)
            .spawn(move || {
                let output = print(&vm.apply(parse(&source).unwrap()));
                assert!(parse(&output).is_ok(), "must re-parse: {output}");
                output
            })
            .expect("spawn bytecode VM test worker")
            .join()
            .expect("bytecode VM test worker must not panic")
    }

    fn roundtrips(src: &str) -> String {
        transform(src, BytecodeVm::new(1))
    }

    #[test]
    fn automatic_mixed_vm_executes_customer_families_with_shared_templates() {
        let source=(0..20).map(|i|format!("local function f{i}(x) return x+{i} end\n")).collect::<String>()
            + &(0..20).map(|i|format!("print(f{i}({i}))\n")).collect::<String>();
        let repeated=(1..128).find(|&seed|crate::mixed_vm::admission_families(seed,8+(seed%4) as usize).iter().filter(|&&family|family==VmImplementation::Onyx).count()>1).unwrap();
        for seed in [1,73,334462,repeated] {
            let output=transform(&source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Mixed,..Default::default()}));
            let boots=crate::mixed_vm::admission_families(seed,8+(seed%4) as usize).into_iter().filter(|&family|family==VmImplementation::Onyx).count();
            assert_eq!(output.matches("local function execute(frame,prototype,up,...)").count(),1+usize::from(boots>0),"customer and admission Onyx groups each share code while slot state stays independent");
            let observed=output.replace("local function execute(frame,prototype,up,...)","local function execute(frame,prototype,up,...) __mixed_onyx=(__mixed_onyx or 0)+1");
            assert_eq!(run_luau(&format!("local function protected(...)\n{observed}\nend protected() assert(__mixed_onyx>{boots})")),run_luau(&source));
        }
        let fixture=include_str!("../../../../scripts/fixtures/vm-optimization-fidelity.luau");
        for seed in [1,73] {
            let output=transform(fixture,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Mixed,..Default::default()}));
            assert_eq!(run_luau(&output),run_luau(fixture));
        }
    }

    #[test]
    fn repeated_admission_shares_code_keeps_private_state_and_requires_every_slot() {
        let seeds=(1..128).filter(|&seed|crate::mixed_vm::admission_families(seed,8+(seed%4) as usize).iter().filter(|&&family|family==VmImplementation::Onyx).count()>1).take(2).collect::<Vec<_>>();
        assert_eq!(seeds.len(),2);
        for seed in seeds { for intense in [false,true] {
            let output=transform("print('ADMISSION_SHARE_OK')",BytecodeVm::with_config(seed,BytecodeVmConfig {
                implementation:VmImplementation::Mixed,intense_structure:intense,..Default::default()
            }));
            let marker="local offsets,generations=own({own({}),own({})}),own({})";
            assert!(output.contains(marker));
            let tracked=output.replace(marker,&format!("{marker} __admission_states[#__admission_states+1]={{code,auth,p.constants,offsets,generations}}"));
            let harness=format!("__admission_states={{}} local function boot(...)\n{tracked}\nend boot() assert(#__admission_states>=2) for i=1,#__admission_states do for j=i+1,#__admission_states do for slot=1,5 do assert(__admission_states[i][slot]~=__admission_states[j][slot],'shared mutable admission state') end end end print('STATE_ISOLATED')");
            assert_eq!(run_luau(&harness),"ADMISSION_SHARE_OK\nSTATE_ISOLATED\n");
            let mut slots=0;
            for (start,_) in output.match_indices("=(function(") {
                let line=output[..start].rfind('\n').map_or(0,|index|index+1);
                let name=output[line..start].trim();
                if name.is_empty() || !name.chars().all(|ch|ch.is_ascii_alphanumeric()||ch=='_') { continue; }
                let Some(invocation)=output[start..].find(&format!("end)({name},")) else {continue;};
                let tail=start+invocation;
                let end=tail+output[tail..].find('\n').expect("admission stage newline")+1;
                let mut corrupt=output.clone();
                corrupt.insert_str(end,&format!("{name}=0\n"));
                assert!(parse(&corrupt).is_ok(),"admission mutation must remain valid Lua");
                let harness=format!("local ok=pcall(function(...)\n{corrupt}\nend) assert(not ok,'removed admission contribution') print('DENIED')");
                assert_eq!(run_luau(&harness),"DENIED\n","seed={seed},slot={name}");
                slots+=1;
            }
            assert_eq!(slots,8+(seed%4) as usize);
        }}
    }

    #[test]
    fn batched_admission_keeps_every_slot_and_key_dependency_without_explicit_gates() {
        for seed in [1,3] { for intense in [false,true] { for lua51 in [false,true] {
            let source="print('BATCHED_ADMISSION_OK')";
            let output=transform(source,BytecodeVm::with_config(seed,BytecodeVmConfig {
                implementation:VmImplementation::Mixed,intense_structure:intense,lua51,..Default::default()
            }));
            assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),crate::onyx_vm::language::tests::execute(source,lua51));
            assert!((1..=2).contains(&output.matches("function(pack0,unpack,floor,protect,raise,next,rawset,setmeta,select,type_of,number,byte,char,sub,concat,find,read_context)").count()));
            let no_gates=output.lines().filter(|line|!line.contains("LUARIS_VM_BOOT")).collect::<Vec<_>>().join("\n");
            let mut slots=0;
            for (start,_) in no_gates.match_indices("=(function(") {
                let line=no_gates[..start].rfind('\n').map_or(0,|index|index+1);
                let name=no_gates[line..start].trim();
                if name.is_empty() || !name.chars().all(|ch|ch.is_ascii_alphanumeric()||ch=='_') {continue;}
                let Some(invocation)=no_gates[start..].find(&format!("end)({name},")) else {continue;};
                let tail=start+invocation;
                let end=tail+no_gates[tail..].find('\n').unwrap_or(no_gates.len()-tail)+usize::from(no_gates[tail..].contains('\n'));
                let mut corrupt=no_gates.clone();
                corrupt.insert_str(end,&format!("{name}=0\n"));
                assert!(parse(&corrupt).is_ok(),"admission mutation must remain valid Lua");
                let harness=format!("local ok=pcall(function(...)\n{corrupt}\nend) assert(not ok,'slot key dependency removed') return true");
                assert_eq!(crate::onyx_vm::language::tests::execute(&harness,lua51),crate::onyx_vm::language::tests::execute("return true",lua51),"seed={seed},intense={intense},lua51={lua51},slot={name}");
                slots+=1;
            }
            assert_eq!(slots,8+(seed%4) as usize);
        }}}
    }

    #[test]
    fn mixed_owner_revocation_is_quiet_without_masking_user_errors() {
        let source=r#"local total=40
future=function(--[[!luaris:function:vm:onyx]] x) total=total+x return total end
suspended=function(--[[!luaris:function:vm:onyx]]) coroutine.yield('paused') continued=true return total end
faulty=function(--[[!luaris:function:vm:onyx]]) error('ONYX_REVOKED',0) end
faultyObject=function(--[[!luaris:function:vm:onyx]] marker) error(marker,0) end"#;
        let driver=r#"local ok,reason=pcall(faulty) assert(not ok and tostring(reason):find('ONYX_REVOKED',1,true))
local marker=setmetatable({}, {__eq=function() error('unexpected equality') end})
ok,reason=pcall(faultyObject,marker) assert(not ok and rawequal(reason,marker))
assert(future(2)==42)
local co=coroutine.create(suspended) local started,value=coroutine.resume(co) assert(started and value=='paused')
assert(getfenv().__mixed_quiet()) assert(not getfenv().__mixed_quiet())
assert(select('#',future(1))==0)
local resumed,result=coroutine.resume(co) assert(resumed and result==nil and coroutine.status(co)=='dead' and not continued)
print('quiet owner')"#;
        for seed in [1,73] {
            let output=transform(source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Mixed,revocation_key:"__mixed_quiet".into(),..Default::default()}));
            assert_eq!(run_luau(&format!("local function boot(...)\n{output}\nend boot()\n{driver}")),"quiet owner\n");
        }
    }

    #[test]
    fn mixed_lua51_owner_abort_preserves_yield_identity_and_user_errors() {
        let source=r#"local total=40
future=function(--[[!luaris:function:vm:onyx]] x) total=total+x return total end
suspended=function(--[[!luaris:function:vm:onyx]] callback) local value=callback(coroutine.running()) continued=true return value,nil,false end
mapped=function(--[[!luaris:function:vm:onyx]]--[[!luaris:function:errors:true]] callback) callback() continued=true return 7 end
mappedError=function(--[[!luaris:function:vm:onyx]]--[[!luaris:function:errors:true]] marker) error(marker,0) end
faulty=function(--[[!luaris:function:vm:onyx]]) error('ONYX_REVOKED',0) end
faultyObject=function(--[[!luaris:function:vm:onyx]] marker) error(marker,0) end"#;
        let driver=r#"local ok,reason=pcall(faulty) assert(not ok and reason=='ONYX_REVOKED','plain string: '..tostring(ok)..'/'..tostring(reason))
local marker=setmetatable({}, {__eq=function() error('unexpected equality') end})
ok,reason=pcall(faultyObject,marker) assert(not ok and rawequal(reason,marker),'plain object: '..tostring(ok)..'/'..tostring(reason))
assert(future(2)==42,'future before denial')
local function callback(current) assert(current==coroutine.running(),'coroutine identity') return coroutine.yield('paused') end
local co=coroutine.create(function() return suspended(callback) end)
local started,value=coroutine.resume(co) assert(started and value=='paused' and not continued,'normal first resume: '..tostring(started)..'/'..tostring(value))
local resumed,result,hole,last=coroutine.resume(co,7) assert(resumed and result==7 and hole==nil and last==false and continued and coroutine.status(co)=='dead','normal completion: '..tostring(resumed)..'/'..tostring(result))
continued=nil
co=coroutine.create(function() return suspended(callback) end)
started,value=coroutine.resume(co) assert(started and value=='paused','revoked first resume: '..tostring(started)..'/'..tostring(value))
assert(getfenv().__mixed_lua51_abort()) assert(not getfenv().__mixed_lua51_abort())
assert(select('#',future(1))==0)
resumed,result=coroutine.resume(co,9) assert(not resumed and result=='ONYX_REVOKED' and coroutine.status(co)=='dead' and not continued,'revoked completion: '..tostring(resumed)..'/'..tostring(result))
return true"#;
        // Revocation purges line metadata; preceding user errors retain their origins.
        let mapped_driver=r#"local marker=setmetatable({}, {__eq=function() error('unexpected equality') end})
local function detail(ok,reason) return tostring(ok)..'/'..type(reason)..'/'..tostring(reason) end
local ok,reason=pcall(mappedError,marker) assert(not ok and rawequal(reason,marker),'mapped object: '..detail(ok,reason))
ok,reason=pcall(mappedError,'ONYX_REVOKED') assert(not ok and reason=='ONYX_REVOKED','mapped user string: '..detail(ok,reason))
ok,reason=pcall(mapped,function() local stopped=getfenv().__mixed_lua51_abort() assert(stopped,'mapped callback stop: '..tostring(stopped)) end)
assert(not ok and reason=='ONYX_REVOKED' and not continued,'mapped owner cancellation: '..detail(ok,reason)..'/continued='..tostring(continued))
local count=select('#',future(1)) assert(count==0,'mapped future entry count='..tostring(count)) local repeated=getfenv().__mixed_lua51_abort() assert(not repeated,'mapped repeated stop: '..tostring(repeated)) return true"#;
        for seed in [1,73] {
            let source=source.to_owned();
            let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&source);
                let ast=luaris_ast::source_map::mark_original(parse(&source).unwrap()).update_positions();
                let vm=BytecodeVm::with_config(seed,BytecodeVmConfig {
                    implementation:VmImplementation::Mixed,lua51:true,revocation_key:"__mixed_lua51_abort".into(),..Default::default()
                });
                let output=print(&vm.apply(ast));
                assert!(parse(&output).is_ok());
                output
            }).unwrap().join().unwrap();
            for driver in [driver,mapped_driver] {
                let harness=format!("local function boot(...)\n{output}\nend boot()\n{driver}");
                assert_eq!(crate::onyx_vm::language::tests::execute(&harness,true),crate::onyx_vm::language::tests::execute("return true",true));
            }
        }
    }

    #[test]
    fn onyx_wide_signatures_forward_nil_holes_without_register_overflow() {
        for count in [184,200] { for duplicates in [false,true] { for varargs in [false,true] { for implementation in [VmImplementation::Mixed,VmImplementation::Onyx] {
            let params=(1..=count).map(|i|if duplicates {"arg1".into()}else{format!("arg{i}")}).collect::<Vec<_>>().join(",");
            let last=if duplicates {"arg1".into()}else{format!("arg{count}")};
            let signature=if varargs {",..."}else{""};
            let tail=if varargs {",select('#',...),..."}else{""};
            let source=format!("wide=function(--[[!luaris:function:vm:onyx]]{params}{signature}) return arg1,{last}{tail} end");
            let end=count+2;
            let first=if duplicates {9}else{7};
            let expected=if varargs {"values.n==5 and values[3]==2 and values[4]==nil and values[5]==false"}else{"values.n==2"};
            let driver=format!("local args={{}} args[1]=7 args[{count}]=9 args[{end}]=false local values=table.pack(wide(table.unpack(args,1,{end}))) assert({expected} and values[1]=={first} and values[2]==9) print('wide owner')");
            assert_eq!(run_luau(&format!("{source}\n{driver}")),"wide owner\n");
            let output=transform(&source,BytecodeVm::with_config(73,BytecodeVmConfig {implementation,..Default::default()}));
            assert_eq!(run_luau(&format!("local function boot(...)\n{output}\nend boot()\n{driver}")),"wide owner\n");
        }}}}
    }

    #[test]
    fn onyx_root_and_nested_profile_boundaries_preserve_results() {
        let source="--[[!luaris:root:preset:onyx]]\nlocal n=3 local function add(x) n=n+x return n,nil end print(add(4)) print(add(2))";
        let first = transform(source, BytecodeVm::new(413));
        assert!(first.contains("ONYX_CODE"));
        assert_eq!(
            first,
            transform(source, BytecodeVm::new(413)),
            "fixed seeds must be reproducible with captured cells"
        );
        assert_eq!(run_luau(&first), run_luau(source));
        let nested="local function outer(--[[!luaris:function:preset:onyx]]) local function inner(--[[!luaris:function:preset:fast]] x) return x+4 end return inner(3) end print(outer())";
        let output = transform(nested, BytecodeVm::new(413));
        assert!(
            output.contains("ONYX_CODE"),
            "an explicit child boundary must not downgrade the outer Onyx function"
        );
        assert_eq!(run_luau(&output), run_luau(nested));
    }

    #[test]
    fn onyx_global_selection_and_intensity_are_independent() {
        let source =
            "local function add(--[[!luaris:function:preset:fast]] x) return x+4 end print(add(8))";
        let config = BytecodeVmConfig {
            implementation: VmImplementation::Onyx,
            ..Default::default()
        };
        let output = transform(source, BytecodeVm::with_config(13, config));
        assert!(output.contains("ONYX_CODE"));
        assert_eq!(run_luau(&output), run_luau(source));
    }

    #[test]
    fn onyx_mixed_vm_boundaries_preserve_captures_and_native_children() {
        let sources = [
            r#"local function outer(--[[!luaris:function:vm:onyx]])
                local x=3
                local function opal(--[[!luaris:function:vm:opal]] d) x=x+d return x,nil end
                local function native(--[[!luaris:function:vm:none]] d)
                    x=x+d
                    local function again(--[[!luaris:function:vm:onyx]] d) x=x+d return x end
                    return again
                end
                return opal,native
            end
            local a,b=outer() print(a(4)) local c=b(2) print(c(5),a(1))"#,
            r#"--[[!luaris:root:vm:none]]
            local n=1
            local function native(--[[!luaris:function:vm:none]] x)
                n=n+x
                local function opal(--[[!luaris:function:vm:opal]] ...) return n,... end
                local function onyx(--[[!luaris:function:vm:onyx]] x) n=n+x return n,opal(nil,4) end
                return onyx
            end
            print(native(3)(5))"#,
            r#"local function outer(--[[!luaris:function:vm:onyx]])
                local t={n=2}
                function t:opal(--[[!luaris:function:vm:opal]] d) self.n=self.n+d return self.n end
                function t:native(--[[!luaris:function:vm:none]] d) self.n=self.n+d return self.n end
                return t
            end
            local t=outer() print(t:opal(3),t:native(4))"#,
        ];
        for source in sources {
            for seed in [7, 491] {
                let output = transform(source, BytecodeVm::new(seed));
                assert!(output.contains("ONYX_CODE"));
                assert_eq!(run_luau(&output), run_luau(source));
            }
        }
    }

    #[test]
    fn onyx_opal_child_uses_shared_revocation_after_yield() {
        let source = r#"local function outer(--[[!luaris:function:vm:onyx]])
            local n=0
            local function step(--[[!luaris:function:vm:opal]] x) n=n+x return n end
            local function suspend(--[[!luaris:function:vm:opal]]) coroutine.yield(8) touched=true return 9 end
            return step,suspend
        end escaped,suspended=outer()"#;
        let mut vm = BytecodeVm::new(119);
        vm.config.revocation_key = "__mixed_owner".into();
        let output = transform(source, vm);
        let driver = r#"assert(escaped(2)==2)
            local co=coroutine.create(suspended) local ok,value=coroutine.resume(co) assert(ok and value==8)
            assert(getfenv().__mixed_owner())
            assert(not pcall(escaped,1)) assert(not coroutine.resume(co)) assert(not touched)
            print('mixed owner revoked')"#;
        assert_eq!(
            run_luau(&format!(
                "local function boot(...)\n{output}\nend\nboot()\n{driver}"
            )),
            "mixed owner revoked\n"
        );
    }

    #[test]
    fn onyx_routes_independently_and_preserves_outer_cells() {
        let source = r#"
local outer=3
local function make(--[[!luaris:function:preset:onyx]] n)
 local function step(x) n=n+x outer=outer+1 return n,outer,nil end
 return step
end
local a,b=make(2),make(10)
print(a(3)) print(b(4)) print(a(5)) print(outer)
"#;
        for seed in [1, 42, 98765] {
            let output = transform(source, BytecodeVm::new(seed));
            assert!(
                output.contains("ONYX_CODE"),
                "must route through the independent interpreter"
            );
            assert_eq!(run_luau(&output), run_luau(source));
        }
    }

    #[test]
    fn onyx_shared_revoker_denies_escaped_closures_and_suspended_calls() {
        let source = r#"
local function make(--[[!luaris:function:preset:onyx]])
 local n=0
 return function(x) n=n+x return n end,function() coroutine.yield(7) return 99 end
end
escaped,suspended=make()
"#;
        let mut vm = BytecodeVm::new(71);
        vm.config.revocation_key = "__onyx_owner_test".into();
        let output = transform(source, vm);
        let driver = r#"
assert(escaped(3)==3)
local co=coroutine.create(suspended)
local ok,value=coroutine.resume(co)
assert(ok and value==7)
assert(getfenv().__onyx_owner_test())
ok,value=pcall(escaped,4)
assert(not ok and value=='ONYX_REVOKED')
ok,value=coroutine.resume(co)
assert(not ok and value=='ONYX_REVOKED')
print('owner revoked')
"#;
        assert_eq!(
            run_luau(&format!(
                "local function boot(...)\n{output}\nend boot()\n{driver}"
            )),
            "owner revoked\n"
        );
    }

    /// The state-chain modulus STATE_MOD (16777213) is emitted either inline
    /// (`%16777213`) or, as a size optimization, hoisted into a local alias
    /// (`local X=16777213` ... `%X`). Accept either form, but require it is
    /// actually used as a modulus, not merely present as a constant.
    fn uses_state_modulus(code: &str) -> bool {
        if code.contains("%16777213") {
            return true;
        }
        for line in code.lines() {
            let Some(rest) = line.trim_start().strip_prefix("local ") else {
                continue;
            };
            let Some((name, value)) = rest.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() || name.contains(',') {
                continue;
            }
            if value.trim_start_matches('(').starts_with("16777213")
                && code.contains(&format!("%{name}"))
            {
                return true;
            }
        }
        false
    }

    fn codec_runtime(name: &str, failure: &str, seed: u64) -> String {
        let name = name.to_owned();
        let failure = failure.to_owned();
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(move || vm_codec::runtime(&name, &failure, seed))
            .unwrap()
            .join()
            .unwrap()
    }

    pub(super) fn run_luau(source: &str) -> String {
        let id = TEST_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-bytecode-vm-{}-{id}.luau",
            std::process::id()
        ));
        fs::write(&path, source).expect("write Luau test input");
        let result = Command::new("luau.exe")
            .arg(&path)
            .output()
            .expect("run luau.exe");
        let _ = fs::remove_file(path);
        assert!(
            result.status.success(),
            "Luau failed:\n{}\nsource:\n{source}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout)
            .expect("Luau stdout must be UTF-8")
            .replace("\r\n", "\n")
    }

    fn assert_differential(source: &str, config: BytecodeVmConfig, seeds: &[u64]) {
        let expected = run_luau(source);
        for seed in seeds {
            let output = transform(source, BytecodeVm::with_config(*seed, config.clone()));
            assert_eq!(run_luau(&output), expected, "seed={seed}\n{output}");
        }
    }

    fn corrupt_packed_instruction_word(source: &str, field: usize) -> Option<String> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let start = source.rfind("[8](\"")? + "[8](\"".len() + field * 4;
        let end = start + 4;
        let word = source.as_bytes()[start..end]
            .iter()
            .fold(0u64, |value, byte| {
                value * 64
                    + ALPHABET
                        .iter()
                        .position(|digit| digit == byte)
                        .expect("packed digit") as u64
            });
        let changed = (word + 1) % STATE_MOD;
        let replacement = [18, 12, 6, 0]
            .iter()
            .map(|shift| ALPHABET[((changed >> shift) & 63) as usize] as char)
            .collect::<String>();
        Some(format!(
            "{}{}{}",
            &source[..start],
            replacement,
            &source[end..]
        ))
    }

    fn corrupt_first_instruction_tag(source: &str) -> String {
        if let Some(corrupted) = corrupt_packed_instruction_word(source, 6) {
            return corrupted;
        }
        let table_start = source
            .rfind("={{")
            .expect("protected output must contain an instruction table");
        let instruction_start = table_start + "={{".len();
        let instruction_end = source[instruction_start..]
            .find('}')
            .map(|offset| instruction_start + offset)
            .expect("instruction must close");
        let fields = source[instruction_start..instruction_end]
            .split(',')
            .collect::<Vec<_>>();
        assert!(
            fields.len() == 7 || fields.len() == 8,
            "instruction record shape"
        );
        let tag_start = instruction_start
            + fields[..6]
                .iter()
                .map(|field| field.len() + 1)
                .sum::<usize>();
        let tag_end = tag_start + fields[6].len();
        let tag = fields[6].parse::<u64>().expect("numeric instruction tag");
        format!(
            "{}{}{}",
            &source[..tag_start],
            (tag + 1) % STATE_MOD,
            &source[tag_end..]
        )
    }

    fn corrupt_first_instruction_field(source: &str) -> String {
        if let Some(corrupted) = corrupt_packed_instruction_word(source, 0) {
            return corrupted;
        }
        let table_start = source
            .rfind("={{")
            .expect("protected output must contain an instruction table");
        let field_start = table_start + "={{".len();
        let field_end = source[field_start..]
            .find(',')
            .map(|offset| field_start + offset)
            .expect("instruction must contain fields");
        let field = source[field_start..field_end]
            .parse::<i64>()
            .expect("instruction field must be numeric");
        format!(
            "{}{}{}",
            &source[..field_start],
            field.saturating_add(1),
            &source[field_end..]
        )
    }

    #[test]
    fn original_error_locations_survive_maximum_pipeline() {
        let source = "local function value(x)\n return x.missing\nend\nlocal ok,message=pcall(value,nil)\nassert(not ok and string.find(message,'Luaris source line 2:',1,true),message)\nprint('mapped')\n";
        let _origin = luaris_ast::source_map::Scope::enter(source);
        let marked = print(&luaris_ast::source_map::mark_original(parse(source).unwrap()));
        let macroed = crate::macros::apply_macros(&marked, &Default::default()).unwrap();
        let passes = crate::maximum_pipeline(42, false);
        let refs = passes.iter().map(|pass| pass.as_ref()).collect::<Vec<_>>();
        let output = luaris_ast::run(&macroed, &refs).unwrap();
        assert!(!output.contains("luaris:origin:"));
        assert_eq!(run_luau(&output), "mapped\n");
    }

    #[test]
    fn minified_literals_touching_keywords_survive_maximum_pipeline() {
        // Literal replacements used to fuse with an adjacent keyword
        // (`orNAME`, `NAMEand`) and abort the build in a later reparse.
        let source = r#"local t={}for i=1,6 do t[i]=i%2==0 and"evenvalue"or"oddvalue"end local function f(x)if x=="evenvalue"and t[2]=="evenvalue"then return"matched"elseif x~="oddvalue"or not t[1]then return"other"end return"oddmatch"end print(f(t[2]),f(t[1]),f"zzzzzz")"#;
        for seed in [42, 4242, 7] {
            let passes = crate::maximum_pipeline(seed, false);
            let refs = passes.iter().map(|pass| pass.as_ref()).collect::<Vec<_>>();
            let output = luaris_ast::run(source, &refs).unwrap();
            assert_eq!(run_luau(&output), "matched\toddmatch\tother\n", "seed {seed}");
        }
    }

    #[test]
    fn compiles_simple_function() {
        let out = roundtrips("local function add(a,b) return a+b end\nprint(add(2,3))\n");
        assert!(
            out.contains("while true do"),
            "add body should be a VM: {out}"
        );
    }

    #[test]
    fn four_lane_builds_use_table_threaded_dispatch_with_behavioral_parity() {
        let source = r#"
local function values(seed)
  local total=0
  for index=1,12 do
    if index%2==0 then total+=seed*index else total-=index end
  end
  if total>40 then return total,"high",nil,seed+1 end
  return total,"low",nil,seed-1
end
local a,b,c,d=values(7)
print(a,b,tostring(c),d)
"#;
        let config = BytecodeVmConfig {
            dispatch_lanes: 4,
            instruction_integrity: true,
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(0x7a_b1e, config));
        assert_eq!(run_luau(&output), run_luau(source));
        assert!(
            output.matches("]=function(").count() >= 2 && output.contains("LUARIS_VM_INSTRUCTION"),
            "threaded builds must publish checked basic-block handlers: {output}"
        );
        // Basic-block threading does not require one handler per opcode. The
        // old count accidentally relied on fallback revirtualizing handlers.
        use full_moon::visitors::Visitor;
        struct DispatchLoops(usize);
        impl Visitor for DispatchLoops {
            fn visit_while(&mut self,node:&full_moon::ast::While) {
                if node.block().to_string().contains("LUARIS_VM_STATE") {self.0+=1;}
            }
        }
        let mut loops=DispatchLoops(0);loops.visit_ast(&parse(&output).unwrap());
        assert_eq!(
            loops.0,
            1,
            "bytecode and root fallback share one dispatcher, with no nested revirtualization"
        );
        assert!(
            output.contains("=function(") && output.contains("LUARIS_VM_OPCODE"),
            "threaded builds must select handlers by table lookup: {output}"
        );
    }

    #[test]
    #[ignore = "release evidence benchmark; run explicitly before shipping VM changes"]
    fn benchmark_onyx_against_shared_interpreter() {
        for (label, body) in [
            ("numeric", "local total=0 for i=1,n do total=(total+i*7-i%11)%100003 end return total"),
            ("calls", "local total=0 for i=1,n do total=total+math.max(i,7) end return total"),
            ("closures", "local total=0 local function add(x) total=total+x end for i=1,n do add(i) end return total"),
        ] {
            let config=BytecodeVmConfig { anti_emulation:true, instruction_integrity:true,dispatch_lanes:4,decoy_block_count:48,poison_decoys:true,..Default::default() };
            let base=format!("work=function(n) {body} end");
            let onyx=base.replace("function(n)","function(--[[!luaris:function:preset:onyx]] n)");
            let shared_output=transform(&base,BytecodeVm::with_config(991,config.clone()));
            let onyx_output=transform(&onyx,BytecodeVm::with_config(991,config));
            assert!(onyx_output.contains("ONYX_CODE"));
            let mut times=[Vec::new(),Vec::new()];
            for sample in 0..5 {
                for index in if sample%2==0 {[0,1]}else{[1,0]} {
                    let output=if index==0 {&shared_output}else{&onyx_output};
                    let run=run_luau(&format!("local function boot(...) {output} end boot()\nlocal start=os.clock() local result=0 for i=1,100 do result=result+work(1000) end print('RESULT='..result) print('TIME='..(os.clock()-start))"));
                    times[index].push(metric(&run,"TIME"));
                    let expected=run_luau(&format!("{base} local result=0 for i=1,100 do result=result+work(1000) end print('RESULT='..result)"));
                    assert_eq!(metric(&run,"RESULT"),metric(&expected,"RESULT"));
                }
            }
            for values in &mut times {values.sort_by(f64::total_cmp);}
            let ratio=times[1][2]/times[0][2];
            println!("ONYX_BENCH {label} shared={:.6}s onyx={:.6}s ratio={ratio:.3} shared_bytes={} onyx_bytes={}",times[0][2],times[1][2],shared_output.len(),onyx_output.len());
            assert!(ratio<=2.5,"Onyx {label} exceeded the existing VM strategy ceiling: {ratio:.3}x");
        }
    }

    #[test]
    #[ignore = "release evidence benchmark; run explicitly before shipping VM changes"]
    fn benchmark_table_threaded_dispatch_against_legacy_lanes() {
        let source = r#"
local function work(limit)
  local total=0
  for index=1,limit do
    total=(total+index*7-index%11)%1000003
  end
  return total
end
local started=os.clock()
local result=work(25000)
print("RESULT="..tostring(result))
print("VM_TIME="..tostring(os.clock()-started))
"#;
        let legacy = BytecodeVmConfig {
            decoy_block_count: 8,
            dispatch_lanes: 3,
            instruction_integrity: true,
            ..BytecodeVmConfig::default()
        };
        let threaded = BytecodeVmConfig {
            dispatch_lanes: 4,
            ..legacy.clone()
        };
        let legacy_output = transform(source, BytecodeVm::with_config(0x51_a7e, legacy));
        let threaded_output = transform(source, BytecodeVm::with_config(0x51_a7e, threaded));
        let mut legacy_times = Vec::new();
        let mut threaded_times = Vec::new();
        for _ in 0..5 {
            let legacy_run = run_luau(&legacy_output);
            let threaded_run = run_luau(&threaded_output);
            assert_eq!(
                metric(&legacy_run, "RESULT"),
                metric(&threaded_run, "RESULT")
            );
            legacy_times.push(metric(&legacy_run, "VM_TIME"));
            threaded_times.push(metric(&threaded_run, "VM_TIME"));
        }
        legacy_times.sort_by(f64::total_cmp);
        threaded_times.sort_by(f64::total_cmp);
        let legacy_median = legacy_times[legacy_times.len() / 2];
        let threaded_median = threaded_times[threaded_times.len() / 2];
        let ratio = threaded_median / legacy_median.max(f64::EPSILON);
        println!(
            "VM_DISPATCH_BENCH legacy={legacy_median:.6}s threaded={threaded_median:.6}s ratio={ratio:.3} legacy_bytes={} threaded_bytes={}",
            legacy_output.len(),
            threaded_output.len()
        );
        // Compare equivalent protection settings; production-plan benchmarks
        // additionally cover the other passes and build-dependent VM coverage.
        // A new dispatch strategy must remain inside the historical 2.5x cap.
        assert!(
            ratio <= 2.5,
            "table-threaded dispatch regressed beyond the performance ceiling: {ratio:.3}x"
        );
    }

    fn metric(output: &str, name: &str) -> f64 {
        output
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or_else(|| panic!("missing {name} metric in {output}"))
    }

    #[test]
    fn compiles_luau_if_expressions_type_assertions_and_table_call_sugar() {
        let source = r#"
accept=function(payload) return payload.value end
local function identity<T>(value: T): T return value end
local function scenario(x: number)
  local typed=identity<<number>>(x :: number)
  local selected=if typed<0 then -1 elseif typed==7 then 20 else 3
  local lazy=if false then missing_function() else typed+2
  return accept {value=selected+lazy}
end
print(scenario(7),scenario(-4),scenario(2))
"#;
        let output = transform(source, BytecodeVm::new(0x1f_e15e));
        assert!(
            !output.contains(":: number")
                && !output.contains("identity<<number>>")
                && !output.contains("if typed<0")
                && !output.contains("accept {"),
            "supported Luau expressions must be emitted as bytecode: {output}"
        );
        assert_eq!(run_luau(&output), run_luau(source));
    }

    #[test]
    fn fallback_preserves_predeclaration_reads_shadowing_and_varargs() {
        let source = r#"
shadowed=41
local function inspect(...)
  local before=shadowed
  local shadowed=shadowed
  return select('#',...),before,shadowed,...
end
local count,before,inner,a,b,c=inspect(5,nil,9)
print(count,before,inner,a,tostring(b),c)
"#;
        assert_differential(source, BytecodeVmConfig::default(), &[3, 71]);
    }

    #[test]
    fn compiles_adjusted_expression_lists_and_generic_iterator_expansion() {
        let source = r#"
local side_effects=0
local function values() return 4,nil,9,12 end
local function bump() side_effects+=1 return 99 end
local data={11,13,17}
local function iterator(state,index)
  index+=1
  if state[index] then return index,state[index] end
end
local function iterator_state() return data,0,"discarded" end
local function adjusted(...)
  local a,b,c,d,e=values()
  local x,y=0,0
  x,y=values()
  local only=values(),bump()
  local p,q,r,s=...
  local rendered_s=tostring(s)
  print(a,tostring(b),c,d,tostring(e),x,tostring(y),only,p,tostring(q),r,rendered_s,side_effects)
end
local function scenario(...)
  adjusted(...)
  local total=0
  for index,value in iterator,iterator_state() do total+=index*value end
  print(total)
end
scenario(8,nil,10)
"#;
        let output = transform(source, BytecodeVm::new(0xad_1a57));
        assert!(
            !output.contains("local a,b,c,d,e=values()"),
            "adjusted lists must stay on the bytecode path: {output}"
        );
        assert_eq!(run_luau(&output), run_luau(source));
    }

    #[test]
    fn compiles_intermediate_call_and_method_suffix_chains() {
        let source = r#"
local function make()
  return function(value) return {value=value} end
end
local function object()
  return {step=function(self,left)
    return function(right) return {result=left+right} end
  end}
end
local function scenario()
  local first=make()(5).value
  local second=object():step(7)(8).result
  return first,second
end
local first,second=scenario()
print(first,second)
"#;
        let output = transform(source, BytecodeVm::new(0xca_115));
        assert!(
            !output.contains("make()(5).value") && !output.contains(":step(7)(8).result"),
            "scalar call chains must stay on the bytecode path: {output}"
        );
        assert_eq!(run_luau(&output), run_luau(source));
    }

    #[test]
    fn every_security_setting_preserves_runtime_behavior() {
        let source = r#"
local value=3
repeat value+=2 until value>=9
local total=0
for i=1,25 do if i%4==0 then continue end total+=i//2 end
local t={n=5}
function t:add(x) self.n+=x return self.n end
local function bitwork(x) return bit32.bxor(bit32.band(x,255),90) end
print(value,total,t:add(7),bitwork(173))
"#;
        let mut configs = vec![BytecodeVmConfig::default()];
        for lanes in 1..=4 {
            configs.push(BytecodeVmConfig {
                decoy_block_count: 12,
                poison_decoys: true,
                dispatch_lanes: lanes,
                ..BytecodeVmConfig::default()
            });
        }
        configs.push(BytecodeVmConfig {
            state_chaining: false,
            sparse_upvalues: false,
            ..BytecodeVmConfig::default()
        });
        configs.push(BytecodeVmConfig {
            anti_emulation: true,
            ..BytecodeVmConfig::default()
        });
        for config in configs {
            assert_differential(source, config, &[1, 7, 31]);
        }
    }

    #[test]
    fn each_setting_materially_changes_its_runtime_shape() {
        let source = "local captured=2\nlocal function f(x) captured=captured+x return captured end\nprint(f(3))\n";
        let chained = transform(source, BytecodeVm::new(101));
        let plain_state = transform(
            source,
            BytecodeVm::with_config(
                101,
                BytecodeVmConfig {
                    state_chaining: false,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        assert!(uses_state_modulus(&chained));
        assert_ne!(chained, plain_state);
        // Opcode masking also uses modular arithmetic now. Check the actual
        // state-key declaration, not absence of every modulo in the program.
        let mut compiler = opcode_test_compiler(
            101,
            &BytecodeVmConfig {
                state_chaining: false,
                ..Default::default()
            },
        );
        compiler.emit(RETNONE, 0, 0, 0, 0);
        assert!(!compiler
            .render()
            .contains(&format!("local {}=", compiler.state_key_var)));
        compiler.config.state_chaining = true;
        assert!(compiler
            .render()
            .contains(&format!("local {}=", compiler.state_key_var)));

        let sequential = transform(
            source,
            BytecodeVm::with_config(
                101,
                BytecodeVmConfig {
                    sparse_upvalues: false,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        assert_ne!(chained, sequential);

        let poison = transform(
            source,
            BytecodeVm::with_config(
                101,
                BytecodeVmConfig {
                    decoy_block_count: 9,
                    poison_decoys: true,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        assert!(poison.matches("LUARIS_VM_DECOY").count() >= 9);

        let lane_one = transform(
            source,
            BytecodeVm::with_config(
                101,
                BytecodeVmConfig {
                    dispatch_lanes: 1,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        let lane_four = transform(
            source,
            BytecodeVm::with_config(
                101,
                BytecodeVmConfig {
                    dispatch_lanes: 4,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        assert_ne!(lane_one, lane_four);
        assert_eq!(run_luau(&lane_one), run_luau(source));
        assert_eq!(run_luau(&lane_four), run_luau(source));
    }

    #[test]
    fn instruction_integrity_is_seeded_and_preserves_behavior() {
        let source = "local function calculate(a,b)return a*b+7 end\nprint(calculate(4,9))\n";
        let config = BytecodeVmConfig {
            anti_emulation: true,
            instruction_integrity: true,
            ..BytecodeVmConfig::default()
        };
        let first = transform(source, BytecodeVm::with_config(0x51_aa, config.clone()));
        let second = transform(source, BytecodeVm::with_config(0x51_ab, config));
        assert!(first.contains("LUARIS_VM_INSTRUCTION"));
        assert_ne!(first, second, "instruction tags must vary by build seed");
        assert_eq!(run_luau(&first), run_luau(source));
        assert_eq!(run_luau(&second), run_luau(source));
    }

    #[test]
    fn changed_instruction_tag_fails_before_customer_code() {
        let marker = "CUSTOMER_INSTRUCTION_INTEGRITY_RAN";
        let source = format!("print('{marker}')\n");
        let protected = transform(
            &source,
            BytecodeVm::with_config(
                0x71_91,
                BytecodeVmConfig {
                    anti_emulation: true,
                    instruction_integrity: true,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        let corrupted = corrupt_first_instruction_tag(&protected);
        let harness = format!(
            "local ok,message=pcall(function(...)\n{corrupted}\nend)\nprint(ok,tostring(message):find('LUARIS_VM_INSTRUCTION',1,true)~=nil)\n"
        );
        let output = run_luau(&harness);
        assert_eq!(output, "false\ttrue\n");
        assert!(!output.contains(marker));
    }

    #[test]
    fn changed_instruction_layout_fails_before_customer_code() {
        let marker = "CUSTOMER_LAYOUT_INTEGRITY_RAN";
        let source = format!("print('{marker}')\n");
        let protected = transform(
            &source,
            BytecodeVm::with_config(
                0x72_92,
                BytecodeVmConfig {
                    anti_emulation: true,
                    instruction_integrity: true,
                    decoy_block_count: 8,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        let corrupted = corrupt_first_instruction_field(&protected);
        let harness = format!(
            // The fused bootstrap checks the record tag before the full layout
            // seal; either authenticated boundary must stop customer execution.
            "local ok,message=pcall(function(...)\n{corrupted}\nend)\nprint(ok,tostring(message):find('LUARIS_VM_LAYOUT',1,true)~=nil or tostring(message):find('LUARIS_VM_INSTRUCTION',1,true)~=nil)\n"
        );
        let output = run_luau(&harness);
        assert_eq!(output, "false\ttrue\n");
        assert!(!output.contains(marker));
    }

    #[test]
    fn dispatcher_loop_shells_rotate_across_build_seeds() {
        let mut variants = [false; 3];
        for seed in 0..96 {
            let shared = SharedRuntime {
                dynamic_environment: None,
                codec: "__test_codec".to_owned(),
                executor: None,
                executor_seed: 0,
                executor_lanes: 3,
                prototypes: "__test_prototypes".into(),
                onyx: "__test_onyx".into(),
                onyx_programs: Default::default(),
                cells: "test_cell_vms".into(),cells_check:"__lg_test_check".into(),cells_expected:"__lg_test_expected".into(),
                cell_programs: Default::default(),
                quiet_onyx_revocation: false,
                program: Default::default(),
                revocation_state: None,
                revocation_current_thread: None,
                integrity_failure: None,
                context_value: None,
                context_expected: 0,
                portable_pack: "table.pack".to_owned(),
                portable_unpack: "table.unpack".to_owned(),
                portable_floor: "math.floor".to_owned(),
                portable_create: "table.create".to_owned(),
            portable_format: "string.format".to_owned(),
                generated_body_marker: "__LUARIS_VM_TEST_MARKER".to_owned(),
                native_source_errors: Default::default(),
            };
            let mut names = NameGen::new(seed ^ 0x5eed, HashSet::new());
            let mut compiler =
                Compiler::new(&mut names, seed, &BytecodeVmConfig::default(), &shared);
            compiler.emit(RETNONE, 0, 0, 0, 0);
            let variant = usize::from(compiler.loop_variant);
            let expected_shell = match variant {
                0 => "while true do".to_owned(),
                1 => "repeat\n".to_owned(),
                _ => format!("while {} do", compiler.cvar),
            };
            let output = compiler.render();
            assert!(
                output.contains(&expected_shell),
                "seed={seed} variant={variant}\n{output}"
            );
            assert_eq!(
                run_luau(&format!(
                    "{}\n{output}",
                    codec_runtime(&compiler.shared.codec, "error", seed)
                )),
                "",
                "seed={seed}\n{output}"
            );
            variants[variant] = true;
            if variants.into_iter().all(|seen| seen) {
                break;
            }
        }
        assert_eq!(variants, [true, true, true]);
    }

    #[test]
    fn runtime_revocation_zeroizes_active_vm_state() {
        let marker = "CUSTOMER_AFTER_REVOCATION_RAN";
        let source = format!(
            "local environment=getfenv()\nenvironment.luaris_revocation_test()\nprint('{marker}')\n"
        );
        let output = transform(
            &source,
            BytecodeVm::with_config(
                0x73_93,
                BytecodeVmConfig {
                    revocation_key: "luaris_revocation_test".to_owned(),
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        assert!(output.contains("__mode=\"k\""));
        let runtime = run_luau(&output);
        assert_eq!(runtime, "");
        assert!(!runtime.contains(marker));
    }

    #[test]
    fn rejects_invalid_vm_setting_ranges() {
        assert!(BytecodeVmConfig {
            decoy_block_count: 65,
            ..BytecodeVmConfig::default()
        }
        .validate()
        .is_err());
        for dispatch_lanes in [0, 5] {
            assert!(BytecodeVmConfig {
                dispatch_lanes,
                ..BytecodeVmConfig::default()
            }
            .validate()
            .is_err());
        }
        assert!(BytecodeVmConfig {
            revocation_sink_key: "sink".to_owned(),
            ..BytecodeVmConfig::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn live_capture_cells_preserve_recursion_and_cross_closure_mutation() {
        let source = r#"
local n=1
local v=10
local function mutate() n=n+4 end
local function read_after_mutation() mutate() return n end
local function mutate_v(x) v=v+x return v end
local function factorial(x) if x<2 then return 1 end return x*factorial(x-1) end
print(read_after_mutation(),read_after_mutation(),mutate_v(7),mutate_v(2),factorial(8))
"#;
        assert_differential(source, BytecodeVmConfig::default(), &[2, 19, 31337]);
    }

    #[test]
    fn capture_accessors_enforce_rights_and_revoke_escaped_handles() {
        let mut compiler = opcode_test_compiler(421, &BytecodeVmConfig::default());
        compiler.shared.revocation_state = Some("__state".into());
        compiler.shared.revocation_current_thread = Some("coroutine.running".into());
        let ast = parse("outside_write=outside_read\noutside_rw=outside_rw+1\nreturn outside_rw")
            .unwrap();
        compiler.block(ast.nodes()).unwrap();
        let source = compiler.render();
        // Export the generated accessor before entering the interpreter,
        // modeling a handle retained by a host instrumentation hook.
        let prefix = source
            .split(&format!("local {}=0", compiler.dummy_var))
            .next()
            .unwrap();
        let read_slot = compiler.capture_lookup["outside_read"];
        let write_slot = compiler.capture_lookup["outside_write"];
        let rw_slot = compiler.capture_lookup["outside_rw"];
        let (read, read_write) = compiler.capture_access[&read_slot];
        let (write_read, write) = compiler.capture_access[&write_slot];
        let (rw_read, rw_write) = compiler.capture_access[&rw_slot];
        let codec = codec_runtime("__test_codec", "error", 421);
        let harness = format!(
            r#"
local __state={{r=false,v={{}}}}
local function __stateD() return __state.o==nil or coroutine.running()~=__state.o end
{codec}
local outside_read,outside_write,outside_rw=3,4,5
local function build() {prefix} return {} end
local access=build()
print(access({read_slot},{read}))
outside_read=19 print(access({read_slot},{read}))
print(pcall(access,{read_slot},{read_write},100),outside_read)
print(pcall(access,{write_slot},{write_read}),outside_write)
print(pcall(access,{rw_slot},0,100),outside_rw)
assert(not pcall(access,-1,{read}))
assert(not pcall(access,16777213,{write},100))
assert(not pcall(access,{read_slot},{rw_write},100))
access({write_slot},{write},nil) access({rw_slot},{rw_write},false)
print(tostring(outside_write),tostring(access({rw_slot},{rw_read})))
__state.r=true
access({rw_slot},{rw_write},100)
print(tostring((access({read_slot},{read}))),tostring(outside_rw))
"#,
            compiler.uvar
        );
        let actual = run_luau(&harness);
        let lines = actual.lines().collect::<Vec<_>>();
        assert_eq!(&lines[..2], &["3", "19"]);
        assert!(lines[2].starts_with("false\t") && lines[2].ends_with("\t19"));
        assert!(lines[3].starts_with("false\t") && lines[3].ends_with("\t4"));
        assert!(lines[4].starts_with("false\t") && lines[4].ends_with("\t5"));
        assert_eq!(&lines[5..], &["nil\tfalse", "nil\tfalse"]);
    }

    #[test]
    fn prepared_calls_preserve_argument_writes_results_and_suspension() {
        for (source, family) in [
            (
                "local value=7 local x=host(value) return x",
                REGISTER_CALL_BASE,
            ),
            (
                "local value=7 local x,y=host(value,17) return x,y",
                CONSTANT_CALL_BASE,
            ),
        ] {
            let mut compiler = opcode_test_compiler(819, &BytecodeVmConfig::default());
            compiler.block(parse(source).unwrap().nodes()).unwrap();
            compiler.fuse_instructions();
            assert!(compiler.code.iter().any(|row| (family..family + 18)
                .any(|op| row[0] == i64::from(compiler.opcodes.encode(op)))));
        }
        let source = r#"
local calls=0
local host=setmetatable({}, {__call=function(_,...) calls=calls+1 return nil,select('#',...),... end})
local function work(value,...)
 local a,b=host(value)
 local c,d=host(value,17)
 host(value,nil,false,17,value,31)
 local e,f=host(...)
 coroutine.yield(a,b,c,d,e,f)
 return calls,a,b,c,d,e,f
end
local x,y=coroutine.create(work),coroutine.create(work)
print(coroutine.resume(x,false,1,nil,3)) print(coroutine.resume(y,nil))
print(coroutine.resume(x)) print(coroutine.resume(y))
"#;
        for lanes in [1, 3, 4] {
            assert_differential(
                source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    anti_emulation: true,
                    ..Default::default()
                },
                &[19, 819],
            );
        }
    }

    #[test]
    fn prepared_constant_call_checks_revocation_before_register_write_and_host_call() {
        let mut compiler = opcode_test_compiler(421, &BytecodeVmConfig::default());
        compiler.shared.revocation_state = Some("state".into());
        compiler.shared.revocation_current_thread = Some("coroutine.running".into());
        for nargs in 1..=6 {
            for nres in 0..=2 {
                let op = compiler
                    .opcodes
                    .encode(CONSTANT_CALL_BASE + (nargs - 1) * 3 + nres);
                let body = compiler
                    .extended_operation_bodies("r", "k", "i", Some("pc"))
                    .into_iter()
                    .find(|(code, _)| *code == op)
                    .unwrap()
                    .1;
                let source = format!(
                    r#"
local state={{r=false}} local calls=0
local function stateD() return state.o==nil or coroutine.running()~=state.o end
local r={{function() calls=calls+1 end}}
local function k()
 state.r=true for key in pairs(r) do r[key]=nil end return 99
end
local i={{[{}]=1,[{}]=7}}
local function run() {body} end
run() assert(calls==0 and next(r)==nil) print('DENIED')
"#,
                    compiler.field(1),
                    compiler.field(2)
                );
                assert_eq!(run_luau(&source), "DENIED\n");
            }
        }
    }

    #[test]
    fn prototype_policy_binds_readers_and_revokes_substitution() {
        for field in [1, 2, 3] {
            let output = transform(
                "future=function(x) return x+7 end other=function(x) return x+19 end",
                BytecodeVm::with_config(
                    7301,
                    BytecodeVmConfig {
                        dispatch_lanes: 4,
                        instruction_integrity: true,
                        revocation_key: "__policy_revoke".into(),
                        ..Default::default()
                    },
                ),
            );
            let harness = format!(
                r#"
local environment=getfenv(0)
local real=setmetatable
local retained={{}}
environment.setmetatable=function(value,meta)
 if meta.__mode=='k' then meta.__newindex=function(owner,record,present)
  if type(record)=='table' and type(rawget(record,1))=='function' and type(rawget(record,2))=='function' and type(rawget(record,3))=='function' then retained[#retained+1]=record end
  rawset(owner,record,present)
 end end
 return real(value,meta)
end
local function boot(...) {output} end
boot()
assert(future(5)==12)
local first=retained[#retained]
assert(other(5)==24)
local second=retained[#retained]
assert(#retained>=2,'missing prototype capabilities')
assert(first~=second)
first[{field}]=second[{field}]
local ok,message=pcall(first[3],first[2],first[1])
assert(not ok and tostring(message):find('LUARIS_VM_POLICY',1,true),'substitution accepted')
assert(select('#',future(5))==0 and select('#',other(5))==0,'caught failure left protected execution alive')
environment.setmetatable=real
print('POLICY DENIED')
"#
            );
            assert_eq!(run_luau(&harness), "POLICY DENIED\n");
        }
    }

    #[test]
    fn invalid_cached_packet_revokes_owned_execution() {
        let output = transform(
            "future=function(n) local x=0 for i=1,n do x=x+i x=x+1 x=x+2 x=x+3 x=x+4 x=x+5 x=x+6 x=x+7 x=x+8 end return x end",
            BytecodeVm::with_config(7301, BytecodeVmConfig {
                dispatch_lanes: 4, instruction_integrity: true,
                revocation_key: "__packet_revoke".into(), ..Default::default()
            }),
        );
        let source = format!(
            r#"
local real=setmetatable local retained={{}}
setmetatable=function(value,meta)
 if meta.__mode=='k' then meta.__newindex=function(owner,record,present)
  if type(record)=='table' and type(rawget(record,3))=='function' then retained[#retained+1]=record end
  rawset(owner,record,present)
 end end return real(value,meta)
end
local function boot(...) {output} end
boot() assert(future(40)==2260)
local changed=0
for _,prototype in ipairs(retained) do
 local cache=select(12,prototype[3](prototype[2],prototype[1]))
 for slot,id in pairs(cache) do if type(id)=='number' then cache[slot]=99999 changed=changed+1 end end
end
assert(changed>0,'no packet exercised')
local ok,message=pcall(future,40)
assert(not ok and tostring(message):find('LUARIS_VM_POLICY',1,true))
assert(select('#',future(40))==0,'caught packet failure left VM alive')
print('PACKET DENIED')
"#
        );
        assert_eq!(run_luau(&source), "PACKET DENIED\n");
    }

    #[test]
    fn revocation_clears_shared_descriptors_and_retained_instruction_rows() {
        let output = transform(
            "future=function(x) return x+7 end",
            BytecodeVm::with_config(
                7301,
                BytecodeVmConfig {
                    dispatch_lanes: 4,
                    instruction_integrity: true,
                    revocation_key: "__audit_revoke".into(),
                    ..Default::default()
                },
            ),
        );
        let harness = format!(
            r#"
local environment=getfenv(0)
local real=setmetatable
local retained={{}}
environment.setmetatable=function(value,meta)
 if meta.__mode=="k" then
  meta.__newindex=function(owner,record,present)
   retained[#retained+1]=record
   rawset(owner,record,present)
  end
 end
 return real(value,meta)
end
local function boot(...) {output} end
boot()
assert(future(5)==12)
environment.setmetatable=real
assert(#retained>10)
assert(environment.__audit_revoke())
for _,value in ipairs(retained) do assert(next(value)==nil,'owned VM table survived revocation') end
print('CLEARED')
"#
        );
        assert_eq!(run_luau(&harness), "CLEARED\n");
    }

    #[test]
    fn adversarial_control_and_capture_matrix() {
        let sources = [
            r#"local counter=0
local function mutate(x) counter=counter+1 return x,nil,counter end
local function test(...) local a,b,c=mutate(...); a,b=b,a; return select('#',...),a,b,c end
print(test(false,nil,7)); print(test()); print(counter)"#,
            r#"local callbacks={}
for i=1,4 do local value=i; callbacks[i]=function(delta) value=value+delta return value,i end end
for i=4,1,-1 do print(callbacks[i](10)); print(callbacks[i](-1)) end"#,
            r#"local value=0
local function work(n) for i=1,n do if i%3==0 then continue end value=value+i if i>8 then break end end return value end
print(work(20),work(5))"#,
            r#"local outer=3
local function work(n) local v=outer repeat local old=v; v=v+1; if v%2==0 then continue end until v>n and old>2; outer=v return v end
print(work(7),work(9))"#,
            r#"local state=0
local obj=setmetatable({}, {__index=function(_,k) state=state+1 return state end,__newindex=function(_,k,v) state=state+v end})
local function work() obj.x+=obj.y; local a,b=obj.a,obj.b; return a,b,state end
print(work()); print(work())"#,
            r#"local value=1
local function step(x) value=x coroutine.yield(x,nil,value) value=value+2 return value end
local a=coroutine.create(function() return step(10) end)
local b=coroutine.create(function() return step(30) end)
print(coroutine.resume(a)); print(coroutine.resume(b)); print(coroutine.resume(a)); print(coroutine.resume(b)); print(value)"#,
            r#"local keys={false,'a','b'}
local function iterator(_,key) if key==nil then return false,nil,9 elseif key==false then return 'a',false,8 elseif key=='a' then return 'b',7,6 end end
local function work() local count=0 for key,value,extra in iterator,nil,nil do count=count+1 print(key,value,extra) end return count end
print(work())"#,
        ];
        for lanes in 1..=4 {
            for source in sources {
                assert_differential(
                    source,
                    BytecodeVmConfig {
                        dispatch_lanes: lanes,
                        instruction_integrity: true,
                        anti_emulation: true,
                        decoy_block_count: 12,
                        ..Default::default()
                    },
                    &[1, 7, 1337, 334462],
                );
            }
        }
    }

    #[test]
    fn randomized_runtime_names_never_shadow_handler_temporaries() {
        let source = r#"
local a,n,m,ar,j,rr,x,y,co,v=1,2,3,4,5,6,7,8,9,10
local function calculate(value)
  v=v+value
  local t={value=v}
  return math.floor(-(-t.value))+a+n+m+ar+j+rr+x+y+co
end
print(calculate(5),calculate(2),v)
"#;
        let seeds: Vec<u64> = (0..96).collect();
        assert_differential(source, BytecodeVmConfig::default(), &seeds);
    }

    #[test]
    fn state_witness_executes_past_its_512_instruction_interval() {
        let mut source = String::from("local function long_run()\nlocal total=0\n");
        for _ in 0..600 {
            source.push_str("total=total+1\n");
        }
        source.push_str("return total\nend\nprint(long_run())\n");
        assert_differential(&source, BytecodeVmConfig::default(), &[17, 991]);
    }

    #[test]
    fn fallback_preserves_varargs_multi_return_and_nested_function_forms() {
        let source = r#"
local function spread(...) return select('#',...),... end
local function pair() return 10,nil,30 end
local function outer(base)
  return function(...) local n,a,b,c=spread(...) return base+n,a,b,c end
end
local f=outer(7)
local n,a,b,c=f(1,nil,3)
local x,y,z=pair()
print(n,a,tostring(b),c,x,tostring(y),z)
"#;
        assert_differential(source, BytecodeVmConfig::default(), &[5, 29]);
    }

    #[test]
    fn global_proxy_observes_globals_initialized_and_replaced_by_other_code() {
        std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(|| {
                let source = r#"
local environment = getfenv(0)
local function read() return HOPPER and HOPPER.value end
print(tostring(read()))
environment.HOPPER = { value = 17 }
print(HOPPER.value, read())
environment.HOPPER = { value = 73 }
print(HOPPER.value, read())
"#;
                let expected = run_luau(source);
                for seed in [5, 29] {
                    let proxied = GlobalProxy { seed }.apply(parse(source).unwrap());
                    assert_eq!(run_luau(&print(&proxied)), expected);
                    let transformed = BytecodeVm::with_config(seed, BytecodeVmConfig::default())
                        .apply(SharedStringPool::new(seed).apply(proxied));
                    assert_eq!(run_luau(&print(&transformed)), expected);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn global_proxy_separates_indexed_writes_after_calls() {
        let source = r#"
factory=function() return {} end
function build()
 global=factory()
 global.value=41
 global[1]=false
 global.value+=1
 return global.value,global[1]
end
print(build())
"#;
        let expected = run_luau(source);
        for seed in [1, 73, 334462] {
            let output = luaris_ast::run(
                source,
                &[
                    &crate::method_proxy::MethodProxy { seed },
                    &crate::global_proxy::GlobalProxy { seed },
                    &crate::minify::Minify,
                ],
            )
            .unwrap();
            assert_eq!(run_luau(&output), expected);
        }
    }

    #[test]
    fn global_proxy_string_pool_and_vm_preserve_dynamic_global_calls() {
        let source = r#"
local function counter(start)
  local value = start
  return function(step) value = value + step return value end
end
local nextValue = counter(10)
local total = 0
for i = 1, 700 do
  total = (total + nextValue(i % 5 + 1) * i) % 1000003
end
local function spread(...) return select('#', ...), ... end
local count, first, second = spread(total, nextValue(3), "whole")
print("ANTI_EMULATION_INTACT", count, first, second)
"#;
        let expected = run_luau(source);
        for seed in [5, 29] {
            let source = source.to_owned();
            let (pooled_source, transformed) = std::thread::Builder::new()
                .name("luaris-bytecode-pass-composition-test".to_owned())
                .stack_size(256 * 1024 * 1024)
                .spawn(move || {
                    let proxied = GlobalProxy { seed }.apply(parse(&source).unwrap());
                    let pooled = SharedStringPool::new(seed).apply(proxied);
                    let pooled_source = print(&pooled);
                    let transformed = print(
                        &BytecodeVm::with_config(
                            seed,
                            BytecodeVmConfig {
                                anti_emulation: true,
                                ..BytecodeVmConfig::default()
                            },
                        )
                        .apply(pooled),
                    );
                    (pooled_source, transformed)
                })
                .expect("spawn composed pass test")
                .join()
                .expect("composed pass test must not panic");
            assert_eq!(
                run_luau(&pooled_source),
                expected,
                "pooled seed={seed}\n{pooled_source}"
            );
            assert_eq!(
                run_luau(&transformed),
                expected,
                "seed={seed}\n{transformed}"
            );
        }
    }

    #[test]
    fn generated_runtime_uses_portable_floor_pack_and_unpack_shims() {
        let source = r#"
local function portable(a,...)
  local first=(...)
  return a//2,first
end
local quotient,first=portable(-5,42,nil)
print(quotient,first)
"#;
        let output = transform(source, BytecodeVm::with_config(0x510051, BytecodeVmConfig { lua51: true, ..Default::default() }));
        assert!(!output.contains("//"), "generated VM must parse on Lua 5.1");
        assert!(
            !output.contains("table.pack(") && !output.contains("table.unpack("),
            "generated VM calls must use portable aliases"
        );
        // Emulate a 5.1 library surface in Luau: table.pack/table.unpack are
        // absent while the global unpack function exists.
        let harness = format!(
            "local function boot(...)\n{output}\nend\nlocal base=getfenv()\nlocal compatibility={{}}\ncompatibility.table=setmetatable({{}},{{__index=function(_,key) if key=='pack' or key=='unpack' then return nil end return table[key] end}})\ncompatibility.unpack=table.unpack\nsetmetatable(compatibility,{{__index=base}})\nsetfenv(boot,compatibility)\nboot()\n"
        );
        assert_eq!(run_luau(&harness), "-3\t42\n");
    }

    #[test]
    fn dedicated_opcodes_are_emitted_and_preserve_operators() {
        let mut compiler = opcode_test_compiler(71, &BytecodeVmConfig::default());
        for selector in 1..=14 {
            let index = compiler.emit(BIN, 0, 1, selector, 2);
            assert_eq!(compiler.code[index][3], 0, "erase the old binary selector");
            assert_eq!(
                compiler.code[index][0],
                i64::from(
                    compiler
                        .opcodes
                        .encode(BINARY_OPCODE_BASE + selector as u8 - 1)
                )
            );
        }
        for selector in 1..=3 {
            let index = compiler.emit(UN, 0, selector, 1, 0);
            assert_eq!(compiler.code[index][2], 0, "erase the old unary selector");
            assert_eq!(
                compiler.code[index][0],
                i64::from(
                    compiler
                        .opcodes
                        .encode(UNARY_OPCODE_BASE + selector as u8 - 1)
                )
            );
        }
        let source = r#"
local function work(a,b)
    return a+b,a-b,a*b,a/b,a%b,a^b,a..b,a==b,a~=b,a<b,a<=b,a>b,a>=b,a//b,-a,not a,#('hello')
end
print(work(-7,3))
print(work(0,2))
local mt={__add=function(a,b) return a.v+b.v+100 end,__unm=function(a) return -a.v end}
local function meta(a,b) return a+b,-a end
print(meta(setmetatable({v=2},mt),setmetatable({v=3},mt)))
"#;
        for lanes in 1..=4 {
            assert_differential(
                source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    decoy_block_count: 8,
                    ..Default::default()
                },
                &[0, 71, u64::MAX],
            );
        }
    }

    #[test]
    fn opcode_maps_are_independent_per_function_and_build() {
        let mut maps = HashSet::new();
        let mut seeds = HashSet::new();
        for build in [0, 1, 42, u64::MAX] {
            for ordinal in 1..=64 {
                let seed = function_seed(build, ordinal);
                assert!(seeds.insert(seed), "function seeds must not repeat");
                let map = OpcodeMap::new(&mut Rng::new(seed ^ 0xB17E_C0DE), 64);
                let repeat = OpcodeMap::new(&mut Rng::new(seed ^ 0xB17E_C0DE), 64);
                assert_eq!(
                    map.semantic, repeat.semantic,
                    "explicit seeds remain reproducible"
                );
                assert!(
                    maps.insert(map.semantic),
                    "do not share an opcode map between VMs"
                );
                let unique: HashSet<_> = map.semantic.iter().chain(&map.decoys).copied().collect();
                assert_eq!(unique.len(), OPCODE_COUNT + 64);
                assert!(!unique.contains(&0));
            }
        }
    }

    #[test]
    fn indexed_multi_assignment_compiles_and_preserves_addresses_and_effects() {
        let body = r#"
local original = t
i, t[i] = i+1, 11
t, original[i] = replacement, 22
original[key()], original[key()] = rhs()
original.same, original.same = 31, 32
i, i = 41, 42
print(original[1], original[2], original[3], original.same, i, t==replacement)
"#;
        let ast = parse(body).unwrap();
        let mut compiler = opcode_test_compiler(7, &BytecodeVmConfig::default());
        assert!(
            compiler.block(ast.nodes()).is_some(),
            "must compile, not fall back"
        );
        let source = format!(
            r#"
local t, replacement, i = {{}}, {{}}, 1
local cursor=1
local function key() cursor+=1 print("key",cursor) return cursor end
local function rhs() print("rhs") return 51,nil,53 end
local function exercise()
{body}
end
exercise()
"#
        );
        for lanes in [1, 3, 4] {
            assert_differential(
                &source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    ..BytecodeVmConfig::default()
                },
                &[1, 42, 999],
            );
        }
    }

    #[test]
    fn numeric_packets_keep_separate_sealed_shares_and_reject_host_operands() {
        let mut compiler = opcode_test_compiler(17, &BytecodeVmConfig::default());
        let ast = parse("return (((70000-69999)*4096+(71000-70998))*(2^(-7)))").unwrap();
        assert!(compiler.block(ast.nodes()).is_some());
        for opcode in [LITERAL_SUBTRACT, RADIX_ACCUMULATE, LITERAL_POWER_SCALE] {
            assert_eq!(compiler.code.iter().filter(|row| row[0] == i64::from(compiler.opcodes.encode(opcode))).count(), 1);
        }
        assert_eq!(compiler.consts, ["70000", "69999", "4096", "71000", "70998", "2", "7"]);
        let mut compiler = opcode_test_compiler(17, &BytecodeVmConfig::default());
        let ast = parse("return value*4096+(71000-70998)").unwrap();
        assert!(compiler.block(ast.nodes()).is_some());
        assert!(!compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(RADIX_ACCUMULATE))));
        for source in ["local n=0 while n<(70000-69999) do n=n+1 end", "for n=1,9 do local value=(70000-69999) end", "local n=0 repeat n=n+(70000-69999) until n>9"] {
            let mut compiler = opcode_test_compiler(17, &BytecodeVmConfig::default());
            assert!(compiler.block(parse(source).unwrap().nodes()).is_some());
            assert!(!compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(LITERAL_SUBTRACT))), "loop constants must remain eligible for hoisting");
        }
    }

    pub(super) fn opcode_test_compiler(seed: u64, config: &BytecodeVmConfig) -> Compiler {
        let shared = SharedRuntime {
            dynamic_environment: None,
            codec: "__test_codec".to_owned(),
            executor: None,
            executor_seed: 0,
            executor_lanes: 3,
            prototypes: "__test_prototypes".into(),
            onyx: "__test_onyx".into(),
            onyx_programs: Default::default(),
            cells: "test_cell_vms".into(),cells_check:"__lg_test_check".into(),cells_expected:"__lg_test_expected".into(),
            cell_programs: Default::default(),
            quiet_onyx_revocation: false,
            program: Default::default(),
            revocation_state: None,
            revocation_current_thread: None,
            integrity_failure: None,
            context_value: None,
            context_expected: 0,
            portable_pack: "table.pack".to_owned(),
            portable_unpack: "table.unpack".to_owned(),
            portable_floor: "math.floor".to_owned(),
            portable_create: "table.create".to_owned(),
            portable_format: "string.format".to_owned(),
            generated_body_marker: "__LUARIS_VM_TEST_MARKER".to_owned(),
            native_source_errors: Default::default(),
        };
        Compiler::new(
            &mut NameGen::new(seed, HashSet::new()),
            seed,
            config,
            &shared,
        )
    }

    #[test]
    fn expandable_tuples_compile_into_primitive_operations() {
        for source in [
            "local value=f(1,g()) return value",
            "return object:method(1,g(...))",
            "return 1,nil,f(2,...)",
            "return ...",
            "local values={1,nil,f(...)} return values",
            "local value=bit32.band(796978,bit32.bnot(796978)) for i=1,10 do value=value+i end return value",
        ] {
            let mut compiler = opcode_test_compiler(73, &BytecodeVmConfig::default());
            compiler.has_vararg = true;
            assert!(compiler.block(parse(source).unwrap().nodes()).is_some(), "must use primitive bytecode: {source}");
            assert!(!compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(HOSTCASE))));
        }
    }

    #[test]
    fn expandable_tuples_preserve_nil_holes_methods_yields_and_evaluation_order() {
        let source = r#"
local function values(...) return 17,nil,... end
local function echo(...) return select('#',...),... end
local function nested(f,g,...) return f('head',nil,g(...)) end
local function prefix(...) return 'prefix',nil,values(...) end
local function list(...) local t={7,nil,values(...)} for i=1,7 do print(i,t[i]) end end
local function method(t,...) return t:call('method',values(...)) end
local object={call=function(self,...) return echo(...) end}
print(nested(echo,values,23,nil,29,nil))
print(prefix(false,nil,'tail',nil))
print(method(object,31,nil,37,nil))
list(41,nil,43,nil)
local events={}
local function event(x) events[#events+1]=x return x,nil,x+1 end
local function order(f,g) return f(g(1),g(2),g(3)) end
print(order(echo,event)) print(table.concat(events,','))
local function suspend(...) return coroutine.yield('pause',...),nil end
local function yielding(...) return echo('resume',suspend(...)) end
local thread=coroutine.create(yielding)
print(coroutine.resume(thread,47,nil,53))
print(coroutine.resume(thread,59,nil,61,nil))
local callable=setmetatable({}, {__call=function(self,...) return echo(...) end})
print(nested(callable,values,nil,'last',nil))
local function none() end
print(nested(echo,none))
local function scalar(f) return echo((f())) end
print(scalar(values))
"#;
        for lanes in 1..=4 {
            assert_differential(
                source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    decoy_block_count: 8,
                    ..Default::default()
                },
                &[1, 73, 334462],
            );
        }
    }

    #[test]
    fn identical_sibling_functions_emit_different_instruction_tables() {
        let tables = std::thread::Builder::new()
            .stack_size(256 * 1024 * 1024)
            .spawn(|| {
                let ast =
                    parse("local function f(a) return a+7 end\nlocal function g(a) return a+7 end")
                        .unwrap();
                let mut visitor = FnVisitor {
                    reserved: all_identifier_texts(&ast),
                    seed: 42,
                    config: BytecodeVmConfig::default(),
                    shared: opcode_test_compiler(42, &BytecodeVmConfig::default()).shared,
                    n: 0,
                    opaque_depth: 0,
                };
                let out = visitor.visit_ast(ast);
                out.nodes()
                    .stmts()
                    .map(|stmt| {
                        let Stmt::LocalFunction(function) = stmt else {
                            panic!("expected source function")
                        };
                        let Some(Stmt::LocalAssignment(code)) =
                            function.body().block().stmts().nth(1)
                        else {
                            panic!("expected bytecode table")
                        };
                        code.expressions().iter().next().unwrap().to_string()
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(tables.len(), 2);
        assert!(tables.iter().all(|table| table.starts_with("{{")));
        assert_ne!(
            tables[0], tables[1],
            "identical sibling bodies must not share wire instructions"
        );
    }

    #[test]
    fn repeated_opcodes_are_slot_bound_and_exact_under_lua_numbers() {
        for seed in [0, 1, u64::MAX] {
            let mut compiler = opcode_test_compiler(seed, &BytecodeVmConfig::default());
            for _ in 0..256 {
                compiler.emit(LOADNIL, 0, 0, 0, 0);
            }
            compiler.emit(RETNONE, 0, 0, 0, 0);
            let (rows, mapping, _, _) = compiler.laid_out_instructions();
            let mut raw_opcodes = HashSet::new();
            for &physical in &mapping[1..=256] {
                let stored = rows[physical - 1][compiler.field(0) - 1];
                assert!(
                    raw_opcodes.insert(stored),
                    "repeated operations must not share raw opcodes"
                );
                let decoded = (stored
                    - physical as i64 * compiler.opcode_slot_mul as i64
                    - compiler.opcode_slot_add as i64)
                    .rem_euclid(STATE_MOD as i64);
                assert_eq!(decoded, i64::from(compiler.opcodes.encode(LOADNIL)));
            }
            for physical in [1, 255, 65_521, STATE_MOD as usize - 1, STATE_MOD as usize] {
                for opcode in [1, 7, 250] {
                    let stored = compiler.encode_slot_opcode(opcode, physical);
                    let lua_number = (stored as f64
                        - physical as f64 * compiler.opcode_slot_mul as f64
                        - compiler.opcode_slot_add as f64)
                        .rem_euclid(STATE_MOD as f64);
                    assert_eq!(lua_number, f64::from(opcode));
                }
            }
            assert_eq!(
                run_luau(&format!(
                    "{}\n{}",
                    codec_runtime(&compiler.shared.codec, "error", seed),
                    compiler.render()
                )),
                ""
            );
        }
    }

    #[test]
    fn slot_opcode_encoding_preserves_all_dispatch_modes() {
        let source = "local function f(a) local x=0 for i=1,7 do x=x+a*i end return x,nil,a end\nlocal function g(a) local x=0 for i=1,7 do x=x+a*i end return x,nil,a end\nprint(f(2)) print(g(3))";
        for lanes in 1..=4 {
            for integrity in [false, true] {
                assert_differential(
                    source,
                    BytecodeVmConfig {
                        dispatch_lanes: lanes,
                        instruction_integrity: integrity,
                        decoy_block_count: 8,
                        ..Default::default()
                    },
                    &[0, 11, u64::MAX],
                );
            }
        }
        let first = transform(source, BytecodeVm::new(42));
        assert_eq!(first, transform(source, BytecodeVm::new(42)));
    }

    #[test]
    fn opcode_layout_and_dispatch_shape_vary_by_seed() {
        let source = "local function f(a,b) return a*b+7 end\nprint(f(3,4))\n";
        let first = transform(source, BytecodeVm::new(11));
        let second = transform(source, BytecodeVm::new(12));
        assert_ne!(first, second, "seed must change opcode/control layout");
        assert!(uses_state_modulus(&first), "state chain must be encoded");
        assert!(
            first.contains("local") && first.contains("while true do"),
            "VM dispatcher expected: {first}"
        );
        assert_eq!(run_luau(&first), run_luau(source));
        assert_eq!(run_luau(&second), run_luau(source));
    }

    #[test]
    fn revoker_is_idempotent_and_stops_escaped_and_suspended_callbacks() {
        let source = r#"
local total=40
future=function(delta) total+=delta return total end
suspended=function()
  entered=true
  coroutine.yield("paused")
  continued=true
  total+=1000
  return total
end
"#;
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_test_revoke".to_owned(),
            revocation_sink_key: String::new(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(0x51d8d9, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal before=future(2)\nlocal co=coroutine.create(suspended)\nlocal ok,start=coroutine.resume(co)\nlocal environment=(getfenv and getfenv()) or _G\nlocal revoke=environment.__luaris_test_revoke\nlocal first=revoke()\nlocal second=revoke()\nlocal after=future(5)\nlocal rok,rvalue=coroutine.resume(co)\nprint(before,ok,start,first,second,tostring(after),rok,tostring(rvalue),coroutine.status(co),tostring(continued))\n"
        );
        assert_eq!(
            run_luau(&harness),
            "42\ttrue\tpaused\ttrue\tfalse\tnil\ttrue\tnil\tdead\tnil\n"
        );
    }

    #[test]
    fn automatic_failure_cancels_yielding_cleanup_and_denies_retained_handles() {
        let output = transform(
            "future=function(x) return x+7 end",
            BytecodeVm::with_config(
                7301,
                BytecodeVmConfig {
                    dispatch_lanes: 4,
                    instruction_integrity: true,
                    revocation_key: "__bounded_revoke".into(),
                    cleanup_key: Some("__bounded_cleanup".into()),
                    ..Default::default()
                },
            ),
        );
        let source = format!(
            r#"
local environment=getfenv(0)
local real=setmetatable local retained={{}}
setmetatable=function(value,meta)
 if meta.__mode=='k' then meta.__newindex=function(owner,record,present)
  if type(record)=='table' then retained[#retained+1]=record end
  rawset(owner,record,present)
 end end return real(value,meta)
end
local function boot(...) {output} end
boot() assert(future(5)==12)
local handle=future local entered,continued=false,false local worker
environment.__bounded_cleanup=function()
 entered=true worker=coroutine.running() coroutine.yield('must cancel') continued=true handle(5)
end
local changed=0
for _,record in ipairs(retained) do
 if rawget(record,3)==5 and type(rawget(record,4))=='number' then record[4]=record[4]+1 changed=changed+1 end
end
assert(changed>0)
local ok,message=pcall(handle,5)
assert(not ok and tostring(message):find('LUARIS_VM_CONSTANT',1,true))
assert(entered and not continued and coroutine.status(worker)=='dead','yielding cleanup survived')
assert(not coroutine.resume(worker) and select('#',handle(5))==0)
print('CLEANUP CANCELLED')
"#
        );
        assert_eq!(run_luau(&source), "CLEANUP CANCELLED\n");
    }

    #[test]
    fn integrity_failure_fetches_registered_cleanup_only_when_a_slot_is_configured() {
        // With a cleanup slot, the automatic integrity-failure routine reads the
        // customer's LUARIS_ON_UNLOAD/LUARIS_TRACK cleanup from the shared
        // environment and hands it to the revoker (which pcall-runs it before
        // purging). Without a slot, the failure path runs no customer code. The
        // revoker's cleanup execution itself is covered by the behavioral
        // revocation tests below.
        let source = "local x=1 return x";
        let with_cleanup = BytecodeVmConfig {
            revocation_key: "__rk".to_owned(),
            cleanup_key: Some("__luaris_cleanup_slot_probe".to_owned()),
            instruction_integrity: true,
            anti_emulation: true,
            ..BytecodeVmConfig::default()
        };
        let out = transform(source, BytecodeVm::with_config(12321, with_cleanup));
        assert!(
            out.contains("__luaris_cleanup_slot_probe"),
            "the integrity-failure path must read the configured cleanup slot"
        );
        let without = BytecodeVmConfig {
            revocation_key: "__rk".to_owned(),
            cleanup_key: None,
            instruction_integrity: true,
            anti_emulation: true,
            ..BytecodeVmConfig::default()
        };
        let out2 = transform(source, BytecodeVm::with_config(12321, without));
        assert!(
            !out2.contains("__luaris_cleanup_slot_probe"),
            "no cleanup slot configured must emit no customer-cleanup read"
        );
    }

    #[test]
    fn environment_semantic_probes_gate_the_context() {
        // Phase 5: the folded language-invariant probes must let a correct runtime
        // through and refuse a runtime that misimplements core semantics.
        let source = "local x=7 return x*3";
        let config = BytecodeVmConfig {
            anti_emulation: true,
            instruction_integrity: true,
            revocation_key: "__rk".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(4242, config));
        // Control: a correct runtime satisfies every invariant and runs normally.
        let control = format!("local function boot(...)\n{output}\nend\nprint(boot())\n");
        assert_eq!(run_luau(&control), "21\n");
        // Inconsistent runtime: a crude emulator stubbing select('#') breaks the
        // folded probe, so the context mismatches and the VM refuses to open
        // (LUARIS_VM_BOOT) rather than executing on a fake environment. A real
        // client never hits this because real select('#') is always correct.
        let emulated = format!(
            "local select=function() return 0 end\nlocal ok,err=pcall(function()\nlocal function boot(...)\n{output}\nend\nreturn boot()\nend)\nprint(ok,tostring(err):find('LUARIS_VM_BOOT',1,true)~=nil)\n"
        );
        assert_eq!(run_luau(&emulated), "false\ttrue\n");
        // The control case above returns 21 only if ALL nine probes (including the
        // six stdlib/coercion additions) evaluate to their spec values on a real
        // runtime, so it already proves the expanded battery does not reject a
        // legitimate client. The select stub proves the folding gates on mismatch.
    }

    #[test]
    fn revocation_denies_entries_while_native_cleanup_is_suspended() {
        let source = "local n=5\nfuture=function() n+=1 return n end\n";
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_cleanup_revoke".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(9182, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal environment=(getfenv and getfenv()) or _G\nlocal revoke=environment.__luaris_cleanup_revoke\nlocal teardown=coroutine.create(function() return revoke(function() coroutine.yield('cleanup-paused') end) end)\nlocal ok,start=coroutine.resume(teardown)\nlocal blocked=future()\nlocal rok,value=coroutine.resume(teardown)\nprint(ok,start,tostring(blocked),rok,value,coroutine.status(teardown),tostring((future())))\n"
        );
        assert_eq!(
            run_luau(&harness),
            "true\tcleanup-paused\tnil\ttrue\ttrue\tdead\tnil\n"
        );
    }

    #[test]
    fn revocation_allows_only_transformed_cleanup_owner_during_yield() {
        let source = r#"
local n=5
future=function() n+=1 return n end
fallback=function()
  local function nested() return 99 end
  return nested()
end
cleanup=function()
  local function mark_entered() cleanup_entered=true end
  mark_entered()
  coroutine.yield("cleanup-paused")
  cleanup_done=true
end
"#;
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_owned_cleanup_revoke".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(0x51d8d9, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal environment=(getfenv and getfenv()) or _G\nlocal revoke=environment.__luaris_owned_cleanup_revoke\nlocal teardown=coroutine.create(function() return revoke(cleanup) end)\nlocal ok,start=coroutine.resume(teardown)\nlocal blocked_bytecode=future()\nlocal blocked_fallback=fallback()\nlocal rok,value=coroutine.resume(teardown)\nlocal after_bytecode=future()\nlocal after_fallback=fallback()\nprint(ok,start,tostring(blocked_bytecode),tostring(blocked_fallback),rok,value,coroutine.status(teardown),tostring(cleanup_entered),tostring(cleanup_done),tostring(after_bytecode),tostring(after_fallback))\n"
        );
        assert_eq!(
            run_luau(&harness),
            "true\tcleanup-paused\tnil\tnil\ttrue\ttrue\tdead\ttrue\ttrue\tnil\tnil\n"
        );
    }

    #[test]
    fn revocation_clears_cleanup_owner_after_caught_cleanup_error() {
        let source = r#"
future=function() return 7 end
cleanup=function() error("expected cleanup failure") end
"#;
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_failed_cleanup_revoke".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(0xdeadbeef, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal environment=(getfenv and getfenv()) or _G\nlocal revoke=environment.__luaris_failed_cleanup_revoke\nlocal first=revoke(cleanup)\nlocal after=future()\nlocal second=revoke()\nprint(first,tostring(after),second)\n"
        );
        assert_eq!(run_luau(&harness), "true\tnil\tfalse\n");
    }

    #[test]
    fn revoker_uses_bootstrap_primitives_and_never_rewrites_host_environment() {
        let source = "future=function() return 9 end\n";
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_hostile_revoke".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(199, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal environment=(getfenv and getfenv()) or _G\nlocal revoke=environment.__luaris_hostile_revoke\nenvironment.__luaris_hostile_revoke=nil\nlocal original_pcall=pcall\npcall=nil\nlocal ok,value=original_pcall(revoke)\npcall=original_pcall\nprint(ok,value,tostring((future())))\n"
        );
        assert_eq!(run_luau(&harness), "true\ttrue\tnil\n");
    }

    #[test]
    fn revocation_sink_receives_revoker_and_direct_key_is_withdrawn() {
        let source = "future=function() return 23 end\n";
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_sink_revoke".to_owned(),
            revocation_sink_key: "__luaris_sink_handoff".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(0x51ab, config));
        let harness = format!(
            "local environment=(getfenv and getfenv()) or _G\nlocal handed\nenvironment.__luaris_sink_handoff=function(revoker) handed=revoker end\nlocal function boot(...)\n{output}\nend\nboot()\nprint(type(handed),tostring(environment.__luaris_sink_handoff),tostring(environment.__luaris_sink_revoke),future())\nlocal first=handed()\nlocal after=future()\nlocal second=handed()\nprint(first,tostring(after),second)\n"
        );
        assert_eq!(
            run_luau(&harness),
            "function\tnil\tnil\t23\ntrue\tnil\tfalse\n"
        );
    }

    #[test]
    fn revocation_gates_single_statement_fallback_callbacks() {
        // The nested declaration keeps this callback on the proof-preserving
        // statement fallback. Even a one-statement unsupported body must still
        // receive the shared entry gate.
        let source = r#"
future=function()
  local function nested() return 17 end
  return nested()
end
"#;
        let config = BytecodeVmConfig {
            revocation_key: "__luaris_fallback_revoke".to_owned(),
            ..BytecodeVmConfig::default()
        };
        let output = transform(source, BytecodeVm::with_config(8021, config));
        let harness = format!(
            "local function boot(...)\n{output}\nend\nboot()\nlocal before=future()\nlocal environment=(getfenv and getfenv()) or _G\nlocal first=environment.__luaris_fallback_revoke()\nlocal after=future()\nprint(before,first,tostring(after))\n"
        );
        assert_eq!(run_luau(&harness), "17\ttrue\tnil\n");
    }

    #[test]
    fn revocation_blocks_results_from_compiled_and_fallback_tail_calls() {
        for (label, source) in [
            ("compiled", "future=function() return revoke_now() end\n"),
            (
                "fallback",
                "future=function() local function nested() return 1 end return revoke_now() end\n",
            ),
        ] {
            let key = format!("__luaris_tail_revoke_{label}");
            let config = BytecodeVmConfig {
                revocation_key: key.clone(),
                ..BytecodeVmConfig::default()
            };
            let output = transform(source, BytecodeVm::with_config(0x7a11, config));
            let harness = format!(
                "local function boot(...)\n{output}\nend\nboot()\nlocal environment=(getfenv and getfenv()) or _G\nrevoke_now=function() return environment[{key:?}]() end\nlocal value=future()\nprint(tostring(value),tostring((future())))\n"
            );
            assert_eq!(run_luau(&harness), "nil\tnil\n", "{label} tail call leaked");
        }
    }

    #[test]
    fn bootstrap_vms_must_complete_in_order_before_payload_execution() {
        for lanes in [3, 4] {
            let config = BytecodeVmConfig {
                anti_emulation: true,
                instruction_integrity: true,
                dispatch_lanes: lanes,
                ..BytecodeVmConfig::default()
            };
            let output = transform(
                "print('BOOT_CHAIN_PAYLOAD')",
                BytecodeVm::with_config(81, config),
            );
            assert_eq!(run_luau(&output), "BOOT_CHAIN_PAYLOAD\n");
            let stages=startup_bindings(&output);
            assert!(
                (3..=6).contains(&stages.len()),
                "expected three to six compiled startup functions, got {} (lanes={lanes})",
                stages.len()
            );
            // Corrupt each stage's result after it runs, reassigning the real
            // binding rather than shadowing it. Every stage's tampering must be
            // caught, and the ordered boot guard must fire for the dependent
            // stages (the final runner instead fails when its value is called).
            let mut boot_hits = 0usize;
            for (start,name) in stages.iter().cloned() {
                let end = start + output[start..].find("end)(").unwrap();
                let end = end + output[end..].find('\n').unwrap() + 1;
                let mut corrupt = output.clone();
                corrupt.insert_str(end, &format!("{name}=0\n"));
                assert!(parse(&corrupt).is_ok(),"startup mutation must remain valid Lua");
                let harness = format!("local ok,msg=pcall(function(...)\n{corrupt}\nend)\nprint(ok,tostring(msg):find('LUARIS_VM_BOOT',1,true)~=nil)");
                let result = run_luau(&harness);
                let (ok, boot) = result.trim().split_once('\t').unwrap();
                assert_eq!(
                    ok, "false",
                    "stage {name} tampering must be caught (lanes={lanes}): {result}"
                );
                if boot == "true" {
                    boot_hits += 1;
                }
            }
            assert!(
                boot_hits + 1 >= stages.len(),
                "boot-order guard must fire for the dependent stages: {boot_hits}/{} (lanes={lanes})",
                stages.len()
            );
        }
    }

    #[test]
    fn instruction_failure_zeroizes_owned_tables_without_mutating_host_data() {
        let output = transform(
            "print('MUST_NOT_RUN')",
            BytecodeVm::with_config(
                82,
                BytecodeVmConfig {
                    anti_emulation: true,
                    instruction_integrity: true,
                    ..BytecodeVmConfig::default()
                },
            ),
        );
        let corrupt = corrupt_first_instruction_tag(&output);
        let harness = format!(
            r#"
local original=setmetatable
local tracked={{}}
local host={{keep=123}}
setmetatable=function(t,mt)
 if mt and mt.__mode=="k" then
  mt.__newindex=function(reg,key,value) tracked[#tracked+1]=key rawset(reg,key,value) end
 end
 return original(t,mt)
end
local ok,msg=pcall(function(...)
{corrupt}
end)
local dirty=0
for _,t in ipairs(tracked) do if next(t)~=nil then dirty=dirty+1 end end
print(ok,#tracked>=2,dirty,host.keep,tostring(msg):find("LUARIS_VM_INSTRUCTION",1,true)~=nil)
"#
        );
        assert_eq!(run_luau(&harness), "false\ttrue\t0\t123\ttrue\n");
    }

    #[test]
    fn numeric_loops_preserve_hidden_state_coercion_and_edge_values() {
        let source = r#"
local function probe(start,limit,step)
 local total,count=0,0
 for index=start,limit,step do
  count+=1 total+=index index=9000
  if count==3 then break end
  if count==1 then continue end
 end
 return total,count
end
print(probe('1','3','1'))
print(probe(3,1,-0.5))
print(probe(1,1,0))
print(probe(1,2,0))
print(probe(2,1,0/0))
print(probe(0/0,1,1))
print(probe(1,0/0,1))
local log=''
local function value(v) log=log..v return tonumber(v) end
local function nested()
 local total=0
 for i=value('1'),value('3'),value('1') do
  for j=3,1,-1 do if j==2 then continue end total+=i*j end
 end
 return total
end
print(nested(),log)
print(pcall(probe,{},1,1),pcall(probe,1,{},1),pcall(probe,1,2,{}))
"#;
        // Error text is host-specific, so compare the failure booleans only.
        let source = source.replace("print(pcall(probe,{},1,1),pcall(probe,1,{},1),pcall(probe,1,2,{}))", "local a=pcall(probe,{},1,1) local b=pcall(probe,1,{},1) local c=pcall(probe,1,2,{}) print(a,b,c)");
        for lanes in 1..=4 {
            assert_differential(
                &source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    anti_emulation: true,
                    instruction_integrity: true,
                    ..Default::default()
                },
                &[11, 71],
            );
        }
    }

    #[test]
    fn generalized_iteration_factories_preserve_native_iteration_setup() {
        let source = r#"
local calls=0
local function factory()
 calls+=1
 return setmetatable({2,3,5},{__iter=function(t) return next,t,nil end})
end
local function work()
 local sum=0
 for key,value in factory() do sum+=key*value end
 for key,value in ({7,11}) do sum+=key*value end
 return sum
end
print(work(),calls)
"#;
        for lanes in [1, 3, 4] {
            assert_differential(
                source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    anti_emulation: true,
                    instruction_integrity: true,
                    ..Default::default()
                },
                &[11, 71],
            );
        }
    }

    #[test]
    fn small_integer_codec_rekeys_boundaries_and_authenticates_subtype() {
        let values = [
            "0", "1", "16777212", "16777213", "16777215", "16777216", "10.0", "1e2", "0xFFFFFF",
        ];
        let records = vm_codec::seal_constants(
            &values.iter().map(|v| v.to_string()).collect::<Vec<_>>(),
            919,
            31,
        );
        let source = format!("{} local records={{{records}}} local expected={{{}}} local proxy=codec[2](records,919,31) for round=1,100 do for slot=1,#expected do local old=records[slot][2] assert(proxy[slot]==expected[slot]) assert(records[slot][2]~=old) end end records[1][5]=1-records[1][5] local ok,message=pcall(function() return proxy[1] end) print(ok,tostring(message):find('LUARIS_VM_CONSTANT',1,true)~=nil)",codec_runtime("codec","error",79),values.join(","));
        assert_eq!(run_luau(&source), "false\ttrue\n");
    }

    #[test]
    fn constant_codec_rekeys_exact_values_and_rejects_tampering() {
        let values = vec![
            "0",
            "1",
            "0.1",
            "9007199254740991",
            "5e-324",
            "2.2250738585072014e-308",
            "1.7976931348623157e308",
            "1e309",
            "0b101010",
            "0xFFFFFFFF",
            "'secret\\000\\255🙂'",
        ];
        let constants = values
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&constants, 125, 7919);
        let runtime = codec_runtime("codec", "error", 78);
        let source = format!(
            r#"
{runtime}
local records={{{records}}}
local expected={{{}}}
local owned={{}}
local k=codec[2](records,125,7919,owned)
for round=1,20 do
 for slot=1,#expected do
  local before=records[slot][2]
  local value=k[slot]
  assert(value==expected[slot])
  if type(value)=='number' then assert(1/value==1/expected[slot]) end
  assert(records[slot][2]~=before)
  assert(rawget(k,slot)==nil)
  assert(owned[records[slot]])
 end
end
assert(records[3][3]==2)
records[3][5]=records[3][5]+1
local numeric_ok=pcall(function() return k[3] end)
records[11][4]=records[11][4]+1
local string_ok=pcall(function() return k[11] end)
print(numeric_ok,string_ok)
local other=codec[2]({{{records}}},126,7919)
print(pcall(function() return other[1] end)==false)
"#,
            values.join(",")
        );
        assert_eq!(run_luau(&source), "false\tfalse\ntrue\n");
    }

    #[test]
    fn constant_codec_second_mac_limb_is_independently_enforced() {
        // One record of each shape: kind 5 (int), 2 (double), 4 (string),
        // 1 (large-int spelling), 3 (bool). The second MAC limb lives at a
        // kind-specific field (6, 7, 6, 5, 5). Tampering ONLY that field, leaving
        // the first-limb tag and the value intact, must still fail the read -
        // proof the second limb (mod MOD2) is enforced on its own, not decorative.
        let values = vec!["7", "0.1", "'hello'", "9007199254740993", "true"];
        let constants = values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&constants, 321, 654);
        let runtime = codec_runtime("codec", "error", 42);
        let source = format!(
            r#"
{runtime}
local expected_kind={{5,2,4,1,3}}
local limb2={{6,7,6,5,5}}
local ctrl=codec[2]({{{records}}},321,654)
for slot=1,5 do
 assert(({{{records}}})[slot][3]==expected_kind[slot],"kind "..slot)
 assert(pcall(function() return ctrl[slot] end),"ctrl "..slot)
end
local fails=0
for slot=1,5 do
 local r={{{records}}}
 r[slot][limb2[slot]]=r[slot][limb2[slot]]+1
 local proxy=codec[2](r,321,654)
 if not pcall(function() return proxy[slot] end) then fails=fails+1 end
end
print(fails)
"#
        );
        assert_eq!(run_luau(&source), "5\n");
    }

    #[test]
    fn constant_codec_rejects_authenticated_record_rollback() {
        let values = ["7", "0.1", "'hello'", "9007199254740993", "true"];
        let constants = values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&constants, 321, 654);
        let runtime = codec_runtime("codec", "error", 42);
        let source = format!(
            r#"
{runtime}
local function copy(value)
 if type(value)~='table' then return value end
 local result={{}} for k,v in pairs(value) do result[k]=copy(v) end return result
end
for slot=1,5 do
 local records={{{records}}}
 local before=copy(records[slot])
 local proxy=codec[2](records,321,654)
 local expected=proxy[slot]
 assert(proxy[slot]==expected,'legitimate repeated read')
 records[slot]=before
 local ok,message=pcall(function() return proxy[slot] end)
 assert(not ok and tostring(message):find('LUARIS_VM_CONSTANT',1,true),'accepted old authenticated record')
end
print('ROLLBACK DENIED')
"#
        );
        assert_eq!(run_luau(&source), "ROLLBACK DENIED\n");
    }

    #[test]
    fn constant_capability_ignores_proxy_injection_and_string_rollback() {
        let values = ["'a'", "'abcdefghi'", "'a protected longer string'"];
        let constants = values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&constants, 321, 654);
        let strings = std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(|| vm_codec::string_runtime("codec", "error", 42))
            .unwrap()
            .join()
            .unwrap();
        for (runtime, arguments) in [
            (codec_runtime("codec", "error", 42), "nil,true"),
            (format!("local codec\n{strings}"), "true"),
        ] {
            let source = format!(
                r#"
local real=setmetatable
local proxies=0
setmetatable=function(value,meta)
 if meta.__metatable==false then proxies=proxies+1 rawset(value,1,'injected plaintext') end
 return real(value,meta)
end
{runtime}
local function copy(value)
 if type(value)~='table' then return value end
 local out={{}} for k,v in pairs(value) do out[k]=copy(v) end return out
end
for slot=1,3 do
 local records={{{records}}}
 local before=copy(records[slot])
 local read=codec[2](records,321,654,{arguments})
 assert(type(read)=='function')
 assert(read(slot)==({{{}}})[slot])
 assert(read(slot)==({{{}}})[slot])
 records[slot]=before
 assert(not pcall(read,slot),'string rollback accepted')
end
assert(proxies==0,'production capability exposed a writable proxy')
print('CAPABILITY')
"#,
                values.join(","),
                values.join(",")
            );
            assert_eq!(run_luau(&source), "CAPABILITY\n");
        }
    }

    #[test]
    fn rolling_rekey_mutates_cold_constants_and_preserves_plaintext() {
        // Design B: reading ONLY slot 1 must still reseal the other slots over
        // time (bounded round-robin), so a captured pool goes stale even for
        // values customer code has not touched - while every slot still decodes
        // to its exact plaintext when finally read. Proves the rolling re-key
        // mutates cold state without corrupting it.
        let values = vec!["11", "22", "33", "44"];
        let constants = values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&constants, 321, 654);
        let runtime = codec_runtime("codec", "error", 91);
        let source = format!(
            r#"
{runtime}
local records={{{records}}}
local k=codec[2](records,321,654)
local n2,n3,n4=records[2][2],records[3][2],records[4][2]
for _=1,300 do assert(k[1]==11) end
assert(records[2][2]~=n2,"slot2 cold") assert(records[3][2]~=n3,"slot3 cold") assert(records[4][2]~=n4,"slot4 cold")
assert(k[2]==22 and k[3]==33 and k[4]==44,"plaintext")
print("ok")
"#
        );
        assert_eq!(run_luau(&source), "ok\n");
    }

    #[test]
    fn word_constants_preserve_every_byte_and_final_word_length() {
        let values = (0..=257)
            .map(|length| {
                let bytes = (0..length)
                    .map(|n| format!("\\{:03}", (n * 137 + length) % 256))
                    .collect::<String>();
                format!("\"{bytes}\"")
            })
            .collect::<Vec<_>>();
        let records = vm_codec::seal_constants(&values, 12345, 999);
        // Every byte length is checked on repeated reads. Edits after a prior
        // successful read must fail just as edits to an unread record do.
        let source=format!("{} local records={{{records}}} local values={{{}}} local proxy=codec[2](records,12345,999) for round=1,3 do for n=1,#values do local before=records[n][2] assert(proxy[n]==values[n],n) assert(records[n][2]~=before) end end records[14][5]=records[14][5]-1 local changed=pcall(function() return proxy[14] end) records[1][5]=records[1][5]-1 local empty=pcall(function() return proxy[1] end) print(changed,empty)",codec_runtime("codec","error",71),values.join(","));
        assert_eq!(run_luau(&source), "false\tfalse\n");
    }

    #[test]
    fn shared_prototypes_initialize_once_with_isolated_reentrant_frames() {
        let source = r#"
local function add(a,b,c,d,e,f) return a+b+c+d+e+f,nil end
local function work(n)
 local value=0
 for i=1,n do value=add(value,i,1,2,3,4) if i==2 then coroutine.yield(value) end end
 return value
end
local a,b=coroutine.create(work),coroutine.create(work)
print(coroutine.resume(a,4)) print(coroutine.resume(b,3))
print(coroutine.resume(a)) print(coroutine.resume(b))
local before=allocations
for i=1,100 do local x,y=add(1,2,3,4,5,6) assert(x==21 and y==nil) end
print(allocations==before)
"#;
        let instrument="local original=setmetatable allocations=0 setmetatable=function(value,meta) allocations=allocations+1 return original(value,meta) end ";
        let expected = run_luau(&format!("{instrument}{source}"));
        for lanes in [1, 3, 4] {
            let output = transform(
                source,
                BytecodeVm::with_config(
                    512,
                    BytecodeVmConfig {
                        dispatch_lanes: lanes,
                        anti_emulation: true,
                        instruction_integrity: true,
                        ..Default::default()
                    },
                ),
            );
            assert_eq!(run_luau(&format!("{instrument}{output}")), expected);
        }
    }

    #[test]
    fn instruction_wire_preserves_sparse_operands_and_depends_on_parent_key() {
        let rows = vec![[42, 16_776_900, -1, 99, 0, 1], [91, 2, 5000, 3, 4, 0]];
        let encoded = vm_codec::seal_rows(&rows, 919, 31);
        assert_ne!(encoded, rows);
        let table = |rows: &[[i64; 6]]| {
            rows.iter()
                .map(|row| {
                    format!(
                        "{{{}}}",
                        row.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        let source = format!("{}\nlocal rows={{{}}} local expected={{{}}} codec[1](rows,919,31,1) for n=1,#rows do for p=1,6 do assert(rows[n][p]==expected[n][p]) end end local wrong={{{}}} codec[1](wrong,920,31,1) print(wrong[1][1]~=expected[1][1])", codec_runtime("codec", "error", 17), table(&encoded), table(&rows), table(&encoded));
        assert_eq!(run_luau(&source), "true\n");
    }

    #[test]
    fn instruction_reads_rotate_retained_shares_and_reject_later_corruption() {
        let rows = [[42, 2, 3, 4, 5, 2], [91, 6, 7, 8, 9, 0]];
        for seed in [1, 73, 334462] {
            let key = 919;
            let wire = vm_codec::seal_instruction_rows(&rows, key, seed);
            let records = wire
                .iter()
                .enumerate()
                .map(|(index, row)| {
                    let tag = (index as i64 + 1) * 17
                        + 42
                        + rows[index]
                            .iter()
                            .zip([2, 3, 5, 7, 11, 13])
                            .map(|(v, w)| v * w)
                            .sum::<i64>();
                    format!(
                        "{{{},{tag},{}}}",
                        row.iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(","),
                        vm_codec::instruction_nonce(seed, index + 1)
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            let runtime = codec_runtime("codec", "error", seed);
            let source = format!(
                r#"
{runtime}
local rows={{{records}}}
local records={{{{}},{{}},{{}},{{}},{{}},{{}},{{}},{{}}}}
for slot,row in ipairs(rows) do for field=1,8 do records[field][slot]=row[field] end end
local bad={{}} for field=1,8 do bad[field]={{}} for slot,value in pairs(records[field]) do bad[field][slot]=value end end
bad[8][1]=bad[8][1]+1
local bad_ok=pcall(codec[7],bad,{key},{seed},1,nil,true,{{1,2,3,4,5,6}},{{[42]=177,[91]=201}},{{2,3,5,7,11,13}},{{1,false,0,0,17,19,23}})
assert(not bad_ok,'a corrupted initialization nonce was accepted')
-- A captured descriptor cannot disable the reader's emitted integrity policy.
local owned={{}}
local fetch=codec[7](records,{key},{seed},1,owned,true,{{1,2,3,4,5,6}},{{[42]=177,[91]=201}},{{2,3,5,7,11,13}},{{1,false,0,0,17,19,23}})
local owned_count=0 for _ in pairs(owned) do owned_count=owned_count+1 end
assert(owned[records] and owned_count==10,'one directory, eight columns and private generations per prototype')
assert(next(records[8])==nil,'wire nonce column was not retired')
records[8][1]=12345
assert(fetch(1)==177,'retired wire metadata influenced execution')
records[8][1]=nil
for _,column in ipairs(records) do for _,value in pairs(column) do assert(type(value)=='number','columns must not allocate instruction rows') end end
assert(fetch(0)==nil and fetch(3)==nil)
local snapshot
local saw_wrap=false
for iteration=1,600 do
 local before={{}} for field=1,8 do before[field]=records[field][1] end
 local a={{fetch(1)}}
 if records[1][1]<before[1] then saw_wrap=true end
 assert(#a==6 and a[1]==177 and a[2]==2 and a[6]==2)
 for field=1,6 do assert(records[field][1]~=before[field]) end
 assert(next(records[8])==nil,'fetch repopulated retired wire nonces')
 local b={{fetch(2)}}
 assert(#b==6 and b[1]==201 and b[6]==0)
 assert(a[1]==177 and a[2]==2,'another frame overwrote scratch')
 if iteration==2 then snapshot={{}} for field=1,8 do snapshot[field]=records[field][1] end end
end
assert(saw_wrap,'fixture must exercise the nonce wrap boundary')
local current={{}} for field=1,8 do current[field]=records[field][1] records[field][1]=snapshot[field] end
local replay_ok,replay_message=pcall(fetch,1)
assert(not replay_ok and tostring(replay_message):find('LUARIS_VM_INSTRUCTION',1,true),'authenticated instruction rollback accepted')
for field=1,8 do records[field][1]=current[field] end
assert(fetch(1)==177,'legitimate current record rejected')
records[1][1]=records[1][1]+1
local ok,message=pcall(fetch,1)
assert(not ok and tostring(message):find('LUARIS_VM_INSTRUCTION',1,true))
print('ROTATED')
"#
            );
            assert_eq!(run_luau(&source), "ROTATED\n");
        }
    }

    #[test]
    fn compact_instruction_transport_preserves_words_and_rejects_malformed_input() {
        let rows = [
            [0, 1, 63, 64, 4095, 65535, 16_777_212, 16_777_215],
            [9, 8, 7, 6, 5, 4, 3, 2],
        ];
        let packed = vm_codec::pack_instruction_words(&rows, 71);
        assert_ne!(packed, vm_codec::pack_instruction_words(&rows, 72));
        assert_eq!(packed.len(), rows.len() * 32);
        let expected = rows
            .iter()
            .map(|row| {
                format!(
                    "{{{}}}",
                    row.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let source = format!(
            r#"
{}
local expected={{{expected}}}
for round=1,3 do
 local rows=codec[8]("{packed}")
 assert(#rows==8 and #rows[1]==#expected)
 for n=1,#expected do for field=1,8 do assert(rows[field][n]==expected[n][field]) end end
end
assert(#codec[8]("")[1]==0)
for _,bad in ipairs({{"x",string.rep("!",32)}}) do
 local ok,message=pcall(codec[8],bad)
 assert(not ok and tostring(message):find("LUARIS_VM_WIRE",1,true))
end
print("PACKED")
"#,
            codec_runtime("codec", "error", 71)
        );
        assert_eq!(run_luau(&source), "PACKED\n");
    }

    #[test]
    fn host_call_revocation_never_repopulates_retained_registers() {
        for lanes in [1, 4] {
            for source in [
                "future=function() local x=revoke_now() return x end",
                "future=function() local x,y=revoke_now() return x,y end",
                "future=function() return select('#',revoke_now()) end",
            ] {
                let output = transform(
                    source,
                    BytecodeVm::with_config(
                        717,
                        BytecodeVmConfig {
                            dispatch_lanes: lanes,
                            instruction_integrity: true,
                            revocation_key: "__call_revoke".into(),
                            ..Default::default()
                        },
                    ),
                );
                let harness = format!(
                    r#"
local environment=getfenv(0)
local real=setmetatable
local retained={{}}
environment.setmetatable=function(value,meta)
 if meta.__mode=='k' then meta.__newindex=function(owner,record,present)
  retained[#retained+1]=record rawset(owner,record,present)
 end end
 return real(value,meta)
end
local function boot(...) {output} end
boot()
revoke_now=function() environment.__call_revoke() return 'must not survive',false,nil end
assert(select('#',future())==0)
environment.setmetatable=real
for _,record in ipairs(retained) do assert(next(record)==nil,'owned state repopulated after revocation') end
print('DENIED')
"#
                );
                assert_eq!(run_luau(&harness), "DENIED\n");
            }
        }
    }

    #[test]
    fn private_decoy_tapes_are_bounded_and_do_not_modify_host_tables() {
        let runtime = codec_runtime("codec", "error", 51);
        assert_eq!(run_luau(&format!("{runtime}\nlocal host={{value=123}} for index=1,200 do local value=codec[5](index,index*7,0,65535-index,1) assert(value>=0 and value<16777213) end print(host.value)")),"123\n");
        for lanes in [1, 3, 4] {
            assert_differential(
                "local function f(x) return x*3+7 end print(f(9))",
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    decoy_block_count: 64,
                    poison_decoys: false,
                    instruction_integrity: true,
                    anti_emulation: true,
                    ..Default::default()
                },
                &[19],
            );
        }
    }

    #[test]
    fn loader_precheck_result_binds_decoding_without_explicit_context_gate() {
        for anti_emulation in [false, true] {
            let output = transform(
                "local value=40 local function next_value() value=value+2 return value end print('KEYED_BYTECODE_CUSTOMER',next_value())",
                BytecodeVm::with_config(81, BytecodeVmConfig {
                    anti_emulation,
                    instruction_integrity: true,
                    loader_key: Some(std::sync::Arc::new(crate::loader_guard::LoaderKey {
                        protected_source: "return (function(...) return 6173 end)(...)".to_owned(),
                        expected: 6173,
                    })),
                    ..Default::default()
                }),
            );
            let expected_context = (81u64.rotate_left(17) % (STATE_MOD - 2048)) + 1024;
            let fallback_gate = format!("~={expected_context} then return end");
            let gates_removed = output
                .lines()
                .filter(|line| !line.contains("LUARIS_VM_BOOT") && !line.contains(&fallback_gate))
                .collect::<Vec<_>>()
                .join("\n");
            assert_eq!(run_luau(&gates_removed), "KEYED_BYTECODE_CUSTOMER\t42\n");
            assert_eq!(gates_removed.matches("return 6173").count(), 1);
            let changed = gates_removed.replace("return 6173", "return 6174");
            let caught = run_luau(&format!(
                "local ok,err=pcall(function(...)\n{changed}\nend)\nprint(ok,type(err))\n"
            ));
            assert_eq!(
                caught, "false\tstring\n",
                "payload ran with an incorrect precheck-derived decoding key"
            );
        }
    }

    #[test]
    fn bootstrap_dependencies_survive_removal_of_explicit_context_gates() {
        let output = transform(
            "print('DEPENDENCY_PAYLOAD')",
            BytecodeVm::with_config(
                81,
                BytecodeVmConfig {
                    anti_emulation: true,
                    instruction_integrity: true,
                    ..Default::default()
                },
            ),
        );
        let gates_removed = output
            .lines()
            .filter(|line| !line.contains("LUARIS_VM_BOOT"))
            .collect::<Vec<_>>()
            .join("\n");
        // With the explicit LUARIS_VM_BOOT gates removed, tampering must still be
        // caught by the decoding dependency: each stage's result feeds the next
        // stage's instruction decoding and constant keys. Corrupt each stage by
        // reassigning its real binding; every one must be caught, and the branded
        // integrity guard must fire for the dependent stages.
        let stages=startup_bindings(&gates_removed);
        assert!(
            (3..=6).contains(&stages.len()),
            "expected three to six startup stages, got {}",
            stages.len()
        );
        let mut vm_hits = 0usize;
        for (start,name) in stages.iter().cloned() {
            let end = start + gates_removed[start..].find("end)(").unwrap();
            let end = end + gates_removed[end..].find('\n').unwrap() + 1;
            let mut broken = gates_removed.clone();
            broken.insert_str(end, &format!("{name}=0\n"));
            assert!(parse(&broken).is_ok(),"startup mutation must remain valid Lua");
            let result = run_luau(&format!("local ok,message=pcall(function(...)\n{broken}\nend) print(ok,tostring(message):find('LUARIS_VM_',1,true)~=nil)"));
            let (ok, vm) = result.trim().split_once('\t').unwrap();
            assert_eq!(
                ok, "false",
                "stage {name} tampering must be caught without explicit gates: {result}"
            );
            if vm == "true" {
                vm_hits += 1;
            }
        }
        assert!(
            vm_hits + 1 >= stages.len(),
            "dependent deserialization must detect tampering without explicit gates: {vm_hits}/{}",
            stages.len()
        );
    }

    #[test]
    fn continuation_cases_check_successor_integrity_and_revoke_between_callbacks() {
        let source = "future=function() local _=\"__luaris_statement_vm\" host(1) host(2) host(3) host(4) host(5) host(6) host(7) host(8) host(9) return 91 end";
        for mode in [1, 2] {
            let output = transform(
                source,
                BytecodeVm::with_config(
                    772,
                    BytecodeVmConfig {
                        dispatch_lanes: 4,
                        instruction_integrity: true,
                        revocation_key: "__case_revoke".into(),
                        ..Default::default()
                    },
                ),
            );
            let harness = format!(
                r#"
local environment=getfenv(0)
local real=setmetatable
local records={{}}
environment.setmetatable=function(value,meta)
 if meta.__mode=="k" then
  meta.__newindex=function(owner,record,present)
   if type(record)=="table" and #record==8 and type(record[1])=="table" and #record[1]>=8 then
    local numeric=true
    for _,column in ipairs(record) do
     if type(column)~="table" or #column~=#record[1] then numeric=false break end
     for _,value in ipairs(column) do if type(value)~="number" then numeric=false break end end
    end
    if numeric then records[#records+1]=record[7] end
   end
   rawset(owner,record,present)
  end
 end
 return real(value,meta)
end
local armed=false
local calls=0
host=function(value)
 calls=calls+1
 if armed and calls==1 then
  if {mode}==1 then
   assert(#records>0) for _,tags in ipairs(records) do for slot=1,#tags do tags[slot]=tags[slot]+1 end end
  else environment.__case_revoke() end
 end
end
local function boot(...) {output} end
boot()
assert(future()==91 and calls==9)
environment.setmetatable=real
armed=true calls=0
local ok,value=pcall(future)
if {mode}==1 then assert(not ok and tostring(value):find('LUARIS_VM_INSTRUCTION',1,true))
else assert(ok and value==nil) end
assert(calls==1)
print('CHECKED')
"#
            );
            assert_eq!(run_luau(&harness), "CHECKED\n", "mode={mode}");
        }
    }

    #[test]
    fn fixed_tail_calls_preserve_nil_holes_and_revoke_all_arities() {
        for nargs in 0..=6 {
            let args = ["1", "nil", "false", "4", "nil", "6"][..nargs].join(",");
            let source = format!("local function inspect(...) return select('#',...),nil,false,... end\nlocal function call() return inspect({args}) end\nprint(call())");
            for lanes in [1, 2, 3, 4] {
                let config = BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    anti_emulation: true,
                    revocation_key: "__fixed_tail_revoke".into(),
                    ..Default::default()
                };
                assert_differential(&source, config.clone(), &[17]);
                let protected = transform(
                    &format!("future=function() return host({args}) end"),
                    BytecodeVm::with_config(17, config),
                );
                let harness = format!(
                    r#"
local function boot(...) {protected} end
local environment=getfenv(0)
host=function(...)
 assert(select('#',...)=={nargs})
 environment.__fixed_tail_revoke()
 return 'must-not-escape',nil,false
end
boot()
print(select('#',future()))
"#
                );
                assert_eq!(run_luau(&harness), "0\n", "args={nargs} lanes={lanes}");
            }
        }
    }

    #[test]
    fn explicit_iterator_triples_preserve_generalized_iteration() {
        let source = r#"
local values={4,7}
local events={}
local iterable=setmetatable({}, {__metatable=false,__iter=function(self)
 events[#events+1]='iter'
 return next,values,nil
end})
local function run(iterator,state,control)
 local total=0
 for key,value in iterator,state,control do
  total+=key*value
 end
 return total
end
print(run(values,nil,nil),run(iterable,nil,nil),run(next,values,nil))
local function factory()
 events[#events+1]='factory'
 return iterable,nil,nil
end
local function execute()
 local total=0
 for key,value in factory(),nil,nil do total+=value end
 return total
end
print(execute(),table.concat(events,','))
"#;
        for lanes in [1, 2, 3, 4] {
            assert_differential(
                source,
                BytecodeVmConfig {
                    dispatch_lanes: lanes,
                    instruction_integrity: true,
                    anti_emulation: true,
                    ..Default::default()
                },
                &[1, 7, 1337],
            );
        }
    }

    #[test]
    fn fusion_preserves_branch_entry_points_and_reduces_dispatches() {
        let mut compiler = opcode_test_compiler(77, &Default::default());
        let ast = parse("local n=3 local sum=0 for i=1,n do sum=sum+i*7 end print(sum)").unwrap();
        compiler.block(ast.nodes()).unwrap();
        compiler.emit(RETNONE, 0, 0, 0, 0);
        let before = compiler.code.len();
        compiler.fuse_instructions();
        assert!(compiler.code.len() < before);
        assert!(compiler
            .code
            .iter()
            .any(|row| row[0] == i64::from(compiler.opcodes.encode(CONST_BINARY_BASE + 2))));
        for row in &compiler.code {
            if let Some(field) = compiler.branch_field(row[0]) {
                assert!((1..=compiler.code.len() as i64).contains(&row[field]));
            }
        }
        let mut barrier = opcode_test_compiler(77, &Default::default());
        barrier.emit(JMP, 3, 0, 0, 0);
        barrier.emit(LOADK, 1, 1, 0, 0);
        barrier.emit(BIN, 0, 0, 1, 1);
        barrier.emit(RETNONE, 0, 0, 0, 0);
        barrier.fuse_instructions();
        assert_eq!(
            barrier.code.len(),
            4,
            "a jump into the consumer forbids fusion"
        );
        assert_eq!(barrier.code[0][1], 3);
    }

    #[test]
    fn constant_comparison_edge_packets_preserve_operations_targets_and_source_barriers() {
        for (operation, operator) in BINARY_OPERATORS[7..13].iter().enumerate() {
            let source = format!("local a=7 local n=0 for i=1,6 do if a{operator}3 then n=n+i else n=n-i end a=a-2 end print(n,a)");
            let mut compiler = opcode_test_compiler(77, &Default::default());
            compiler.block(parse(&source).unwrap().nodes()).unwrap();
            compiler.emit(RETNONE, 0, 0, 0, 0);
            let before = compiler.code.len();
            compiler.fuse_instructions();
            assert!(compiler.code.iter().any(|row| row[0] == i64::from(compiler.opcodes.encode(CONST_COMPARE_BRANCH_BASE + operation as u8))));
            assert!(compiler.code.len() + 2 <= before);
            for row in &compiler.code { if let Some(field) = compiler.branch_field(row[0]) { assert!((1..=compiler.code.len() as i64).contains(&row[field])); } }
            for lanes in [1, 3, 4] {
                assert_differential(&source, BytecodeVmConfig { dispatch_lanes: lanes, instruction_integrity: true, anti_emulation: true, ..Default::default() }, &[40, 41]);
            }
        }
        let mut barrier = opcode_test_compiler(77, &Default::default());
        barrier.emit(LOADK, 3, 1, 0, 0);
        barrier.emit(BINARY_OPCODE_BASE + 7, 2, 1, 0, 3);
        barrier.emit(TEST, 2, 4, 0, 0);
        barrier.emit(RETNONE, 0, 0, 0, 0);
        barrier.source_lines = vec![1, 2, 2, 3];
        barrier.fuse_instructions();
        assert!(!barrier.code.iter().any(|row| (0..6).any(|operation| row[0] == i64::from(barrier.opcodes.encode(CONST_COMPARE_BRANCH_BASE + operation)))));
    }

    #[test]
    fn anti_emulation_context_is_required() {
        assert_required_context(BytecodeVmConfig { anti_emulation: true, ..Default::default() });
    }

    #[test]
    fn mixed_admission_is_required_without_enabling_instruction_integrity() {
        assert_required_context(BytecodeVmConfig { implementation: VmImplementation::Mixed, ..Default::default() });
    }

    fn assert_required_context(config: BytecodeVmConfig) {
        let output = transform(
            "print('INTACT_CONTEXT')\n",
            BytecodeVm::with_config(77, config),
        );
        assert_eq!(run_luau(&output), "INTACT_CONTEXT\n");
        // Blanking all numeric wrapper arguments simulates lifting the generated
        // wrapper without its invocation context. It must not recover payload.
        let marker = output.rfind("end)(").expect("wrapper invocation");
        let start = marker + "end)(".len();
        let end = output[start..].find(')').expect("wrapper args") + start;
        let argument_count = output[start..end].split(',').count();
        let lifted = format!(
            "{}{}{}",
            &output[..start],
            vec!["nil"; argument_count].join(","),
            &output[end..]
        );
        let id = TEST_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-bytecode-lift-{}-{id}.luau",
            std::process::id()
        ));
        fs::write(&path, lifted).unwrap();
        let result = Command::new("luau.exe").arg(&path).output().unwrap();
        let _ = fs::remove_file(path);
        assert!(!String::from_utf8_lossy(&result.stdout).contains("INTACT_CONTEXT"));
    }
}
