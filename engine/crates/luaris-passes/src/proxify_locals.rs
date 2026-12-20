//! Scope-safe local proxying.
//!
//! Eligible locals become metatable-backed cells. Reads and writes use seeded
//! selectors while the value is held in a private closure, never in the cell table.
//! Scope resolution runs inside the pass, so shadowing and closure capture stay
//! correct even when the public rename option is disabled.

use std::collections::{BTreeSet, HashMap, HashSet};

use luaris_ast::Transform;
use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{
    Ast, Block, Expression, FunctionBody, FunctionCall, Parameter, Prefix, Stmt, Suffix, Var, VarExpression,
};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::{Visitor, VisitorMut};
use full_moon::ShortString;

use crate::namegen::NameGen;
use crate::rng::Rng;
use crate::scope::{all_identifier_texts, resolve, rewrite_offsets};
use crate::string_encrypt::lua_bytes;
use crate::util::{graft_trailing, graft_trivia, last_trailing, parse_expr, parse_stmt};

pub const SKIP_PROXIFY_BEGIN: &str = "-- LUARIS_SKIP_PROXIFY_BEGIN";
pub const SKIP_PROXIFY_END: &str = "-- LUARIS_SKIP_PROXIFY_END";

pub fn skip_proxify_markers() -> (String, String) {
    luaris_ast::provenance::proxy_annotations()
        .map(|(begin, end)| (format!("-- {begin}"), format!("-- {end}")))
        .unwrap_or_default()
}

// Luau rejects a function once 200 locals are simultaneously active. Keep a
// deliberate margin for parameters, loop variables, and transforms which run
// after this pass. Oversized function/chunk root scopes are packed into one
// invocation-local table before individual locals are proxied.
const ROOT_SCOPE_PACK_TRIGGER: usize = 176;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxifyLiteralType {
    Dictionary,
    Number,
    String,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxifyLocalsConfig {
    pub literal_type: ProxifyLiteralType,
}

impl Default for ProxifyLocalsConfig {
    fn default() -> Self {
        Self {
            literal_type: ProxifyLiteralType::String,
        }
    }
}

impl ProxifyLocalsConfig {
    pub fn validate(&self) -> Result<(), String> {
        Ok(())
    }
}

pub struct ProxifyLocals;

pub struct ConfiguredProxifyLocals {
    seed: u64,
    config: ProxifyLocalsConfig,
}

impl ProxifyLocals {
    pub fn with_config(
        seed: u64,
        config: ProxifyLocalsConfig,
    ) -> Result<ConfiguredProxifyLocals, String> {
        config.validate()?;
        Ok(ConfiguredProxifyLocals { seed, config })
    }
}

impl Transform for ProxifyLocals {
    fn name(&self) -> &'static str {
        "proxify_locals"
    }

    fn apply(&self, ast: Ast) -> Ast {
        ConfiguredProxifyLocals {
            seed: 0x50_52_4f_58_59,
            config: ProxifyLocalsConfig::default(),
        }
        .apply(ast)
    }
}

impl Transform for ConfiguredProxifyLocals {
    fn name(&self) -> &'static str {
        "proxify_locals"
    }

    fn apply(&self, ast: Ast) -> Ast {
        // Opt-in (`LUARIS_PROFILE`) timing per step; prints nothing otherwise.
        macro_rules! step {
            ($label:expr, $work:expr) => {{
                let started = std::time::Instant::now();
                let value = $work;
                if std::env::var_os("LUARIS_PROFILE").is_some() {
                    eprintln!("[profile] proxify {:<26} {:>9.1}ms{}", $label, started.elapsed().as_secs_f64() * 1000.0, luaris_ast::memory_profile());
                }
                value
            }};
        }
        // Earlier transforms graft independently parsed fragments. Refresh
        // positions before marker/candidate checks as well as scope analysis;
        // source locations and kernel authority travel in preserved trivia.
        let ast = step!("update positions", ast.update_positions());
        let initial_marked = marker_identifiers(&ast);
        let marked_offsets: HashSet<usize> =
            initial_marked.iter().map(|(offset, _)| *offset).collect();
        if !has_unmarked_proxy_candidate(&ast, &marked_offsets) && !root_scope_pack_required(&ast) {
            return ast;
        }
        // Local-function sugar must become a forward declaration plus assignment
        // before boxing; otherwise `local f = function() f() end` resolves the
        // recursive read to an outer binding.
        let initially_skipped: HashSet<String> =
            initial_marked.into_iter().map(|(_, name)| name).collect();
        let mut normalizer = NormalizeLocalFunctions {
            skipped: &initially_skipped,
            changed: false,
        };
        let normalized = step!("normalize local functions", normalizer.visit_ast(ast));
        // Sugar lowering grafts fresh statements too. Refresh their positions
        // without serializing/reparsing the multi-megabyte interpreter.
        let ast = if normalizer.changed {
            normalized.update_positions()
        } else {
            normalized
        };

        let mut marked = marker_identifiers(&ast);
        // Codec scratch state is already private to generated closures, and
        // records remain authenticated/resealed. Boxing every byte counter,
        // nonce and arithmetic temporary adds metamethods to the decoder's
        // innermost loop. Only build-issued helper provenance selects this;
        // run after normalization so same-named customer functions are not
        // accidentally excluded by the normalizer's textual name set.
        marked.extend(kernel_identifiers(&ast));
        let rename_map = step!("resolve scopes", resolve(&ast, self.seed ^ 0x53_43_4f_50_45));
        let mut skipped: HashSet<String> = marked
            .into_iter()
            .map(|(offset, original)| rename_map.get(&offset).cloned().unwrap_or(original))
            .collect();
        let ast = step!("rewrite offsets", rewrite_offsets(ast, &rename_map));
        let native_operands = step!("native operand bindings", native_operand_bindings(&ast));
        skipped.extend(native_operands.iter().cloned());
        let ast = step!("pack oversized root scopes", pack_oversized_root_scopes(
            ast,
            self.seed ^ 0x50_41_43_4b,
            &mut skipped,
            &native_operands,
        ));

        let mut collect = ProxyCollector {
            names: Vec::new(),
            seen: HashSet::new(),
            blacklist: HashSet::new(),
            skipped,
        };
        let ast = step!("collect", collect.visit_ast(ast));
        let names: Vec<String> = collect
            .names
            .into_iter()
            .filter(|name| !collect.blacklist.contains(name))
            .collect();
        if names.is_empty() {
            return ast;
        }

        let mut generator = NameGen::new(self.seed ^ 0x4d_45_54_41, all_identifier_texts(&ast));
        let setmetatable_name = generator.fresh();
        let pool_size = names.len().min(6);
        let factories: Vec<String> = (0..pool_size).map(|_| generator.fresh()).collect();
        let proxy_map: HashMap<String, ProxyInfo> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    name.clone(),
                    ProxyInfo {
                        factory: factories[index % pool_size].clone(),
                    },
                )
            })
            .collect();
        let ast = step!("rewrite", ProxyRewriter {
            proxies: proxy_map,
            literal_type: self.config.literal_type,
            rng: Rng::new(self.seed ^ 0x4c_49_54_45_52_41_4c),
        }
        .visit_ast(ast));
        // Each invocation owns its captured value. Empty proxy tables preserve
        // Lua assignment evaluation and aliasing without exposing customer
        // values to rawget/next or sharing a process-wide value bank. A cell
        // containing nil remains writable; false is never an absent sentinel.
        let definitions = factories.iter().enumerate().map(|(index, name)| {
            let (read, write) = if index % 2 == 0 {
                ("function() return value end", "function(_,_,next_value) value=next_value end")
            } else {
                ("function(_,_) return value end", "function(_,selector,next_value) value=next_value end")
            };
            format!("local function {name}(value) return {setmetatable_name}({{}},{{__index={read},__newindex={write},__metatable=false}}) end")
        }).collect::<Vec<_>>().join("\n");
        let prelude = format!("local {setmetatable_name}=setmetatable\n{definitions}\n");
        crate::util::prepend_chunk_prelude(ast, &prelude)
    }
}

fn comment_marker(token: &Token) -> Option<bool> {
    luaris_ast::provenance::proxy_annotation_kind(token)
}

fn marker_identifiers(ast: &Ast) -> Vec<(usize, String)> {
    // Source-order token walk tracking the SKIP_PROXIFY_BEGIN/END state. A
    // block-comment marker in leading trivia arrives before its main token and
    // one in trailing trivia after it — the same order this pass depended on
    // when it read TokenReferences. The flat walk is O(n); the old
    // `Node::tokens()` iterator was O(n^2) on the VM's wide constant tables.
    let mut active = false;
    let mut identifiers = Vec::new();
    crate::scope::for_each_token(ast, |token| {
        if let Some(value) = comment_marker(token) {
            active = value;
        } else if active && matches!(token.token_type(), TokenType::Identifier { .. }) {
            identifiers.push((token.start_position().bytes(), token.to_string()));
        }
    });
    identifiers
}

fn kernel_identifiers(ast: &Ast) -> Vec<(usize, String)> {
    #[derive(Default)]
    struct Scan {
        frames: Vec<bool>,
        identifiers: Vec<(usize, String)>,
    }
    impl Visitor for Scan {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.frames.push(
                self.frames.last().copied().unwrap_or(false)
                    || luaris_ast::provenance::is_generated_kernel(body),
            );
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            self.frames.pop();
        }
        fn visit_identifier(&mut self, token: &Token) {
            if self.frames.last().copied().unwrap_or(false) {
                self.identifiers
                    .push((token.start_position().bytes(), token.to_string()));
            }
        }
    }
    let mut scan = Scan::default();
    scan.visit_ast(ast);
    scan.identifiers
}

fn has_unmarked_proxy_candidate(ast: &Ast, marked_offsets: &HashSet<usize>) -> bool {
    struct Probe<'a> {
        marked_offsets: &'a HashSet<usize>,
        found: bool,
    }

    impl Visitor for Probe<'_> {
        fn visit_local_assignment(&mut self, assignment: &full_moon::ast::LocalAssignment) {
            self.found |= assignment.names().iter().any(|name| {
                !self
                    .marked_offsets
                    .contains(&name.token().start_position().bytes())
            });
        }

        fn visit_local_function(&mut self, function: &full_moon::ast::LocalFunction) {
            self.found |= !self
                .marked_offsets
                .contains(&function.name().token().start_position().bytes());
        }
    }

    let mut probe = Probe {
        marked_offsets,
        found: false,
    };
    Visitor::visit_ast(&mut probe, ast);
    probe.found
}

fn root_scope_pack_required(ast: &Ast) -> bool {
    struct Probe {
        next_block_is_scope_root: bool,
        next_parameter_slots: usize,
        required: bool,
    }

    impl Visitor for Probe {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.next_block_is_scope_root = true;
            self.next_parameter_slots = body.parameters().len();
        }

        fn visit_block(&mut self, block: &Block) {
            let is_scope_root = self.next_block_is_scope_root;
            let mut persistent_slots = self.next_parameter_slots;
            self.next_block_is_scope_root = false;
            self.next_parameter_slots = 0;
            if !is_scope_root || self.required {
                return;
            }
            for statement in block.stmts() {
                persistent_slots = persistent_slots.saturating_add(match statement {
                    Stmt::LocalAssignment(assignment) => assignment.names().len(),
                    Stmt::LocalFunction(_) => 1,
                    _ => 0,
                });
            }
            self.required |= persistent_slots > ROOT_SCOPE_PACK_TRIGGER;
        }
    }

    let mut probe = Probe {
        next_block_is_scope_root: true,
        next_parameter_slots: 0,
        required: false,
    };
    Visitor::visit_ast(&mut probe, ast);
    probe.required
}

struct NormalizeLocalFunctions<'a> {
    skipped: &'a HashSet<String>,
    changed: bool,
}

impl VisitorMut for NormalizeLocalFunctions<'_> {
    fn visit_block_end(&mut self, block: Block) -> Block {
        // Fast path: a block with no rewritable `local function` sugar is left
        // untouched (and un-cloned), so an AST with none keeps its byte offsets
        // and lets the caller skip a full print/parse round-trip.
        if !block.stmts().any(|statement| {
            matches!(statement, Stmt::LocalFunction(function)
                if !self.skipped.contains(&function.name().token().to_string()))
        }) {
            return block;
        }
        let mut rebuilt = Vec::new();
        for (statement, semicolon) in block.stmts_with_semicolon() {
            let Stmt::LocalFunction(function) = statement else {
                rebuilt.push((statement.clone(), semicolon.clone()));
                continue;
            };
            let name = function.name().token().to_string();
            if self.skipped.contains(&name) {
                rebuilt.push((statement.clone(), semicolon.clone()));
                continue;
            }
            self.changed = true;
            let leading = function
                .tokens()
                .next()
                .map(|token| {
                    token
                        .leading_trivia()
                        .map(ToString::to_string)
                        .collect::<String>()
                })
                .unwrap_or_default();
            let source = format!("{leading}local {name}\n{name}=function{}", function.body());
            let Ok(parsed) = luaris_ast::parse(&source) else {
                rebuilt.push((statement.clone(), semicolon.clone()));
                continue;
            };
            let replacements: Vec<_> = parsed.nodes().stmts().cloned().collect();
            if replacements.len() != 2 {
                rebuilt.push((statement.clone(), semicolon.clone()));
                continue;
            }
            rebuilt.push((replacements[0].clone(), None));
            rebuilt.push((replacements[1].clone(), semicolon.clone()));
        }
        block.with_stmts(rebuilt)
    }
}

#[derive(Clone, Debug)]
struct RootPackInfo {
    pack: String,
    key: u64,
}

struct RootPackPlanner {
    names: NameGen,
    rng: Rng,
    used_keys: HashSet<u64>,
    next_block_is_scope_root: bool,
    next_parameter_slots: usize,
    accesses: HashMap<String, RootPackInfo>,
    only: Option<HashSet<String>>,
}

impl RootPackPlanner {
    fn fresh_key(&mut self) -> u64 {
        loop {
            // Every emitted integer remains exactly representable by Lua's
            // double-number runtimes while retaining a large seeded keyspace.
            let key = self.rng.next() & ((1_u64 << 52) - 1);
            if self.used_keys.insert(key) {
                return key;
            }
        }
    }

    fn plan_scope(&mut self, block: &Block, parameter_slots: usize) {
        let mut persistent_slots = parameter_slots;
        let mut candidates = Vec::<Vec<String>>::new();

        for statement in block.stmts() {
            match statement {
                Stmt::LocalAssignment(assignment) => {
                    persistent_slots = persistent_slots.saturating_add(assignment.names().len());
                    let declared: Vec<String> = assignment
                        .names()
                        .iter()
                        .map(|name| name.token().to_string())
                        .collect();
                    if !declared.is_empty()
                        && self
                            .only
                            .as_ref()
                            .is_none_or(|only| declared.iter().all(|name| only.contains(name)))
                    {
                        // A whole declaration is packed or retained. Keeping
                        // the group intact lets a normal assignment preserve
                        // Lua's exact tail-multi-return distribution.
                        candidates.push(declared);
                    }
                }
                Stmt::LocalFunction(_) => {
                    // Marker-excluded local functions intentionally retain
                    // their declaration and therefore still consume a slot.
                    persistent_slots = persistent_slots.saturating_add(1);
                }
                _ => {}
            }
        }

        if persistent_slots <= ROOT_SCOPE_PACK_TRIGGER || candidates.is_empty() {
            return;
        }

        let pack = self.names.fresh();
        for declared in candidates {
            for name in declared {
                let key = self.fresh_key();
                self.accesses.insert(
                    name,
                    RootPackInfo {
                        pack: pack.clone(),
                        key,
                    },
                );
            }
        }
    }
}

impl Visitor for RootPackPlanner {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.next_block_is_scope_root = true;
        self.next_parameter_slots = body.parameters().len();
    }

    fn visit_block(&mut self, block: &Block) {
        let is_scope_root = self.next_block_is_scope_root;
        let parameter_slots = self.next_parameter_slots;
        self.next_block_is_scope_root = false;
        self.next_parameter_slots = 0;
        if is_scope_root {
            self.plan_scope(block, parameter_slots);
        }
    }
}

fn native_operand_bindings(ast: &Ast) -> HashSet<String> {
    fn bare_name(expression: &Expression) -> Option<String> {
        match expression {
            Expression::Var(Var::Name(name)) => Some(name.token().to_string()),
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. } => bare_name(expression),
            _ => None,
        }
    }
    #[derive(Default)]
    struct Scan(HashSet<String>);
    impl Visitor for Scan {
        fn visit_expression(&mut self, expression: &Expression) {
            if let Expression::BinaryOperator { lhs, binop, .. } = expression {
                let op = binop.tokens().next().unwrap().token().to_string();
                if !matches!(op.as_str(), "and" | "or" | "..") {
                    if let Some(name) = bare_name(lhs) {
                        self.0.insert(name);
                    }
                }
            }
        }
    }
    // Native operands may be read after RHS calls; indexing a cell or pack
    // reads them before the call. Resolved names keep exclusions scope-safe.
    // shortcut: retain every such binding, narrow only with mutation analysis.
    let mut scan = Scan::default();
    scan.visit_ast(ast);
    scan.0
}

fn pack_oversized_root_scopes(
    ast: Ast,
    seed: u64,
    skipped: &mut HashSet<String>,
    native_operands: &HashSet<String>,
) -> Ast {
    let mut planner = RootPackPlanner {
        names: NameGen::new(seed ^ 0x4e_41_4d_45, all_identifier_texts(&ast)),
        rng: Rng::new(seed ^ 0x4b_45_59_53),
        used_keys: HashSet::new(),
        next_block_is_scope_root: true,
        next_parameter_slots: 0,
        accesses: HashMap::new(),
        only: Some(
            all_identifier_texts(&ast)
                .difference(native_operands)
                .cloned()
                .collect(),
        ),
    };
    Visitor::visit_ast(&mut planner, &ast);
    if planner.accesses.is_empty() {
        return ast;
    }

    // Root packing is a resource-safety lowering, not a request to metatable-
    // proxy the resulting shared table. VM and guard marker scopes deliberately
    // forbid those metamethods, so carry their exclusion onto generated packs.
    skipped.extend(planner.accesses.values().map(|info| info.pack.clone()));

    let declaration_temp = planner.names.fresh();

    RootPackRewriter {
        accesses: planner.accesses,
        declaration_temp,
    }
    .visit_ast(ast)
}

/// Reduce compiler-generated native pressure without boxing STACKALLOC's
/// scalar slots. Only local function bindings are moved into invocation-local
/// tables; ordinary locals, loop bindings and parameters remain native.
pub(crate) fn pack_native_function_bindings(ast: Ast) -> Ast {
    if !root_scope_pack_required(&ast) {
        return ast;
    }
    let ast = ast.update_positions();
    let renames = resolve(&ast, 0x4e4154495645);
    let ast = rewrite_offsets(ast, &renames);
    #[derive(Default)]
    struct Functions {
        names: HashSet<String>,
        attributed: HashSet<String>,
    }
    impl Visitor for Functions {
        fn visit_local_function(&mut self, node: &full_moon::ast::LocalFunction) {
            let name = node.name().token().to_string();
            if node.attributes().next().is_some() {
                self.attributed.insert(name);
            } else {
                self.names.insert(name);
            }
        }
    }
    let mut functions = Functions::default();
    Visitor::visit_ast(&mut functions, &ast);
    if functions.names.is_empty() {
        return ast;
    }
    let mut normalize = NormalizeLocalFunctions {
        skipped: &functions.attributed,
        changed: false,
    };
    let ast = normalize.visit_ast(ast);
    let mut planner = RootPackPlanner {
        names: NameGen::new(0x4e415449564550, all_identifier_texts(&ast)),
        rng: Rng::new(0x4e41544956454b),
        used_keys: HashSet::new(),
        next_block_is_scope_root: true,
        next_parameter_slots: 0,
        accesses: HashMap::new(),
        only: Some(functions.names),
    };
    Visitor::visit_ast(&mut planner, &ast);
    if planner.accesses.is_empty() {
        return ast;
    }
    let declaration_temp = planner.names.fresh();
    RootPackRewriter {
        accesses: planner.accesses,
        declaration_temp,
    }
    .visit_ast(ast)
    .update_positions()
}

struct RootPackRewriter {
    accesses: HashMap<String, RootPackInfo>,
    declaration_temp: String,
}

impl RootPackRewriter {
    fn info(&self, token: &TokenReference) -> Option<&RootPackInfo> {
        self.accesses.get(&token.token().to_string())
    }

    fn access(info: &RootPackInfo) -> String {
        format!("{}[{}]", info.pack, info.key)
    }

    fn packs_declared_by(&self, block: &Block) -> BTreeSet<String> {
        let mut packs = BTreeSet::new();
        for statement in block.stmts() {
            let Stmt::LocalAssignment(assignment) = statement else {
                continue;
            };
            for name in assignment.names().iter() {
                if let Some(info) = self.info(name) {
                    packs.insert(info.pack.clone());
                }
            }
        }
        packs
    }

    fn lower_packed_function_declaration(&self, statement: Stmt) -> Stmt {
        let Stmt::FunctionDeclaration(function) = &statement else {
            return statement;
        };
        let Some(base) = function.name().names().iter().next() else {
            return statement;
        };
        let Some(info) = self.info(base) else {
            return statement;
        };

        let mut target = Self::access(info);
        for segment in function.name().names().iter().skip(1) {
            target.push('[');
            target.push_str(&quote_identifier(&segment.token().to_string()));
            target.push(']');
        }
        let body = if let Some(method) = function.name().method_name() {
            target.push('[');
            target.push_str(&quote_identifier(&method.token().to_string()));
            target.push(']');
            explicit_self(function.body())
        } else {
            function.body().clone()
        };
        let attributes = function
            .attributes()
            .map(ToString::to_string)
            .collect::<String>();
        let source = if attributes.is_empty() {
            format!("{target}=function{body}")
        } else {
            format!(
                "do {attributes}local function {}{} {target}={} end",
                self.declaration_temp, body, self.declaration_temp
            )
        };
        let Some(replacement) = parse_stmt(&source) else {
            return statement;
        };
        let leading = statement
            .tokens()
            .next()
            .map(|token| token.leading_trivia().cloned().collect())
            .unwrap_or_default();
        let trailing = last_trailing(&statement);
        graft_trivia(replacement, leading, trailing)
    }
}

impl VisitorMut for RootPackRewriter {
    fn visit_block(&mut self, block: Block) -> Block {
        let packs = self.packs_declared_by(&block);
        if packs.is_empty() {
            return block;
        }

        let mut statements = Vec::new();
        for pack in packs {
            if let Some(statement) = parse_stmt(&format!("local {pack}={{}}")) {
                statements.push((
                    statement,
                    Some(TokenReference::symbol(";").expect("semicolon is a symbol")),
                ));
            }
        }
        statements.extend(block.stmts_with_semicolon().cloned());
        block.with_stmts(statements)
    }

    fn visit_var_end(&mut self, variable: Var) -> Var {
        if let Var::Name(token) = &variable {
            if let Some(info) = self.info(token) {
                let leading = token.leading_trivia().cloned().collect();
                let trailing = token.trailing_trivia().cloned().collect();
                if let Some(Expression::Var(replacement)) = parse_expr(&Self::access(info)) {
                    return graft_trivia(replacement, leading, trailing);
                }
            }
        }
        variable
    }

    fn visit_var_expression_end(&mut self, expression: VarExpression) -> VarExpression {
        if let Prefix::Name(token) = expression.prefix() {
            if let Some(info) = self.info(token) {
                let leading = token.leading_trivia().cloned().collect();
                let trailing = last_trailing(&expression);
                let suffixes = expression
                    .suffixes()
                    .map(ToString::to_string)
                    .collect::<String>();
                if let Some(Expression::Var(Var::Expression(replacement))) =
                    parse_expr(&format!("{}{suffixes}", Self::access(info)))
                {
                    return graft_trivia(*replacement, leading, trailing);
                }
            }
        }
        expression
    }

    fn visit_function_call_end(&mut self, call: FunctionCall) -> FunctionCall {
        if let Prefix::Name(token) = call.prefix() {
            if let Some(info) = self.info(token) {
                let leading = token.leading_trivia().cloned().collect();
                let trailing = last_trailing(&call);
                let suffixes = call.suffixes().map(ToString::to_string).collect::<String>();
                if let Some(Expression::FunctionCall(replacement)) =
                    parse_expr(&format!("{}{suffixes}", Self::access(info)))
                {
                    return graft_trivia(replacement, leading, trailing);
                }
            }
        }
        call
    }

    fn visit_stmt_end(&mut self, statement: Stmt) -> Stmt {
        if matches!(statement, Stmt::FunctionDeclaration(_)) {
            return self.lower_packed_function_declaration(statement);
        }
        let Stmt::LocalAssignment(assignment) = &statement else {
            return statement;
        };
        let infos: Option<Vec<&RootPackInfo>> = assignment
            .names()
            .iter()
            .map(|name| self.info(name))
            .collect();
        let Some(infos) = infos else {
            // Scope planning only chooses complete declaration groups. If a
            // future AST shape violates that invariant, retaining the source
            // declaration is safer than partially changing its scope timing.
            return statement;
        };
        if infos.is_empty() {
            return statement;
        }

        let lhs = infos
            .into_iter()
            .map(Self::access)
            .collect::<Vec<_>>()
            .join(",");
        let rhs = if assignment.expressions().is_empty() {
            "nil".to_owned()
        } else {
            assignment
                .expressions()
                .iter()
                .map(|expression| expression.to_string().trim().to_owned())
                .collect::<Vec<_>>()
                .join(",")
        };
        let source = format!("{lhs}={rhs}");
        let leading = statement
            .tokens()
            .next()
            .map(|token| token.leading_trivia().cloned().collect())
            .unwrap_or_default();
        let trailing = last_trailing(&statement);
        graft_trivia(
            parse_stmt(&source).expect("packed root assignment must parse"),
            leading,
            trailing,
        )
    }
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

fn explicit_self(body: &FunctionBody) -> FunctionBody {
    let self_token = TokenReference::new(
        Vec::new(),
        Token::new(TokenType::Identifier {
            identifier: ShortString::from("self"),
        }),
        Vec::new(),
    );
    let mut pairs = Vec::new();
    if body.parameters().is_empty() {
        pairs.push(Pair::End(Parameter::Name(self_token)));
    } else {
        pairs.push(Pair::Punctuated(
            Parameter::Name(self_token),
            TokenReference::symbol(",").expect("comma is a symbol"),
        ));
        pairs.extend(body.parameters().pairs().cloned());
    }
    let parameters: Punctuated<Parameter> = pairs.into_iter().collect();
    let mut type_specifiers = body
        .type_specifiers()
        .map(|specifier| specifier.cloned())
        .collect::<Vec<_>>();
    type_specifiers.insert(0, None);
    body.clone()
        .with_parameters(parameters)
        .with_type_specifiers(type_specifiers)
}

fn expands_tail(expression: &Expression) -> bool {
    matches!(expression, Expression::FunctionCall(_))
        || matches!(expression, Expression::Symbol(token) if token.token().to_string() == "...")
}

struct ProxyCollector {
    names: Vec<String>,
    seen: HashSet<String>,
    blacklist: HashSet<String>,
    skipped: HashSet<String>,
}

impl ProxyCollector {
    fn add(&mut self, name: String) {
        if !self.skipped.contains(&name) && self.seen.insert(name.clone()) {
            self.names.push(name);
        }
    }
}

impl VisitorMut for ProxyCollector {
    fn visit_local_assignment(
        &mut self,
        assignment: full_moon::ast::LocalAssignment,
    ) -> full_moon::ast::LocalAssignment {
        let tail_expands = assignment.names().len() > assignment.expressions().len()
            && assignment
                .expressions()
                .iter()
                .last()
                .is_some_and(expands_tail);
        if !tail_expands {
            for name in assignment.names().iter() {
                self.add(name.token().to_string());
            }
        }
        assignment
    }

    fn visit_function_declaration(
        &mut self,
        declaration: full_moon::ast::FunctionDeclaration,
    ) -> full_moon::ast::FunctionDeclaration {
        if let Some(base) = declaration.name().names().iter().next() {
            self.blacklist.insert(base.token().to_string());
        }
        declaration
    }
}

#[derive(Clone)]
struct ProxyInfo {
    factory: String,
}

struct ProxyRewriter {
    proxies: HashMap<String, ProxyInfo>,
    literal_type: ProxifyLiteralType,
    rng: Rng,
}

impl ProxyRewriter {
    fn info(&self, token: &TokenReference) -> Option<&ProxyInfo> {
        self.proxies.get(&token.token().to_string())
    }

    fn dummy(&mut self) -> String {
        let kind = match self.literal_type {
            ProxifyLiteralType::Any => self.rng.next() % 3,
            ProxifyLiteralType::Dictionary => 0,
            ProxifyLiteralType::Number => 1,
            ProxifyLiteralType::String => 2,
        };
        match kind {
            0 => "{}".to_owned(),
            1 => ((self.rng.next() % 2_000_001) as i64 - 1_000_000).to_string(),
            _ => lua_bytes(format!("{:016x}", self.rng.next()).as_bytes()),
        }
    }

    fn wrap_initializer(&self, info: &ProxyInfo, expression: &str) -> String {
        // Parentheses force one result, matching a single table-field value.
        format!("{}(({expression}\n))", info.factory)
    }

    fn selector(&mut self) -> Suffix {
        let dummy=self.dummy();
        let Some(Expression::Var(Var::Expression(access)))=parse_expr(&format!("cell[{dummy}]")) else {
            unreachable!("owned proxy selector")
        };
        let selector=access.suffixes().next().expect("proxy index").clone();
        selector
    }
}

impl VisitorMut for ProxyRewriter {
    fn visit_var_end(&mut self, variable: Var) -> Var {
        if let Var::Name(token) = &variable {
            if self.info(token).is_some() {
                let name = token.token().to_string();
                let leading = token.leading_trivia().cloned().collect();
                let trailing = token.trailing_trivia().cloned().collect();
                let dummy = self.dummy();
                if let Some(Expression::Var(replacement)) = parse_expr(&format!("{name}[{dummy}]"))
                {
                    return graft_trivia(replacement, leading, trailing);
                }
            }
        }
        variable
    }

    fn visit_var_expression_end(&mut self, expression: VarExpression) -> VarExpression {
        if let Prefix::Name(token) = expression.prefix() {
            if self.info(token).is_some() {
                // Reuse already transformed arguments and indexes. Reparsing
                // their text at every enclosing call grows quadratically.
                let suffixes=std::iter::once(self.selector()).chain(expression.suffixes().cloned()).collect();
                return expression.with_suffixes(suffixes);
            }
        }
        expression
    }

    fn visit_function_call_end(&mut self, call: FunctionCall) -> FunctionCall {
        if let Prefix::Name(token) = call.prefix() {
            if self.info(token).is_some() {
                let suffixes=std::iter::once(self.selector()).chain(call.suffixes().cloned()).collect();
                return call.with_suffixes(suffixes);
            }
        }
        call
    }

    fn visit_stmt_end(&mut self, statement: Stmt) -> Stmt {
        let Stmt::LocalAssignment(assignment) = &statement else {
            return statement;
        };
        if !assignment
            .names()
            .iter()
            .any(|name| self.proxies.contains_key(&name.token().to_string()))
        {
            return statement;
        }
        let names: Vec<String> = assignment
            .names()
            .iter()
            .map(|name| name.token().to_string())
            .collect();
        let expressions: Vec<String> = assignment
            .expressions()
            .iter()
            .map(|expression| expression.to_string().trim().to_owned())
            .collect();
        let mut rewritten = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let expression = expressions.get(index).map(String::as_str).unwrap_or("nil");
            if let Some(info) = self.proxies.get(name) {
                rewritten.push(self.wrap_initializer(info, expression));
            } else {
                rewritten.push(expression.to_owned());
            }
        }
        rewritten.extend(expressions.into_iter().skip(names.len()));
        let source = format!("local {}={}", names.join(","), rewritten.join(","));
        let trailing = last_trailing(&statement);
        graft_trailing(
            parse_stmt(&source).expect("generated proxy initializer must parse"),
            trailing,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn run_luau(source: &str) -> String {
        let id = TEST_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("luaris-proxify-{}-{id}.luau", std::process::id()));
        fs::write(&path, source).expect("write proxify Luau fixture");
        let result = Command::new("luau.exe")
            .arg(&path)
            .output()
            .expect("run luau.exe");
        let _ = fs::remove_file(path);
        assert!(
            result.status.success(),
            "Luau failed:\n{}\n{source}",
            String::from_utf8_lossy(&result.stderr)
        );
        String::from_utf8(result.stdout)
            .expect("Luau output is UTF-8")
            .replace("\r\n", "\n")
    }

    #[test]
    fn reused_call_and_index_suffixes_preserve_comments_arity_and_evaluation_order() {
        let source=r#"
local trace=''
local function take(x) trace=trace..tostring(x)..';' return x end
local function identity(...) return ... end
local function values() return nil,false,7 end
local t={child={method=function(self,a,b) return a,b,self==t end}}
local get=identity
local a,b,c=get --[[keep prefix trivia]] (values())
local x,y=t --[[between prefix and index]]
['child']:method(take(3),take(4))
local nested=get(get({value=take(5)})) --[[after call]]
['value']
return a,b,c,x,y,nested,trace
"#;
        for kind in [ProxifyLiteralType::Any,ProxifyLiteralType::Dictionary,ProxifyLiteralType::Number,ProxifyLiteralType::String] {
            let output=print(&ProxifyLocals::with_config(73,ProxifyLocalsConfig {literal_type:kind}).unwrap().apply(parse(source).unwrap()));
            for lua51 in [false,true] {
                assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),crate::onyx_vm::language::tests::execute(source,lua51));
            }
        }
    }

    #[test]
    fn operand_reads_keep_native_timing() {
        let source = "local u=5 local function m() u=u+1 return u end print(u+m(),u) print((u)+m(),u) print((u :: number)+m(),u) print(u==m(),u) do local u='shadow' print(u) end local function captured() return u+m() end print(captured(),u)";
        for seed in [1, 31337] {
            let output = print(
                &ProxifyLocals::with_config(
                    seed,
                    ProxifyLocalsConfig {
                        literal_type: ProxifyLiteralType::Any,
                    },
                )
                .unwrap()
                .apply(parse(source).unwrap()),
            );
            assert!(
                output.contains("setmetatable"),
                "unaffected bindings still get proxies"
            );
            assert!(
                output.contains("(('shadow'"),
                "unrelated shadows still get proxies"
            );
            assert_eq!(run_luau(&output), run_luau(source), "{output}");
        }
    }

    #[test]
    fn oversized_roots_keep_native_operand_timing() {
        let mut source = String::from("local u=5 local function m() u=u+1 return u end\n");
        for i in 0..177 {
            source.push_str(&format!("local filler{i}={i}\n"));
        }
        source.push_str("print(u+m(),u,filler176)");
        let output = print(
            &ProxifyLocals::with_config(
                31337,
                ProxifyLocalsConfig {
                    literal_type: ProxifyLiteralType::Any,
                },
            )
            .unwrap()
            .apply(parse(&source).unwrap()),
        );
        assert_eq!(run_luau(&output), run_luau(&source), "{output}");
    }

    #[test]
    fn preserves_shadowing_closures_loops_methods_and_multilocals_structurally() {
        let source = r#"
local x,y=1,2
local captured=x
local function recur(n) if n<=0 then return captured end return recur(n-1) end
for i=1,2 do local x=i; y=y+x end
local object={v=3}; function object:get() return self.v end
print(x,y,recur(2),object:get())
"#;
        let output = print(
            &ProxifyLocals::with_config(
                9,
                ProxifyLocalsConfig {
                    literal_type: ProxifyLiteralType::Any,
                },
            )
            .unwrap()
            .apply(parse(source).unwrap()),
        );
        assert!(output.contains("setmetatable"));
        assert!(
            !output.contains("rawget"),
            "proxy values must not live in enumerable table fields"
        );
        assert!(luaris_ast::parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn only_owned_kernel_locals_avoid_proxy_allocation() {
        struct Kernel;
        impl Transform for Kernel {
            fn name(&self) -> &'static str {
                "test_kernel"
            }
            fn apply(&self, ast: Ast) -> Ast {
                let helper = luaris_ast::provenance::mark_generated_kernels(
                    parse(
                        "local function owned(x) local value=x+1 value=3*value return value end\n",
                    )
                    .unwrap(),
                );
                crate::util::prepend_chunk_prelude(ast, &print(&helper))
            }
        }
        struct Check;
        impl Transform for Check {
            fn name(&self) -> &'static str {
                "check_kernel_proxies"
            }
            fn apply(&self, ast: Ast) -> Ast {
                #[derive(Default)]
                struct Calls(usize);
                impl Visitor for Calls {
                    fn visit_function_call(&mut self, _: &FunctionCall) {
                        self.0 += 1;
                    }
                }
                #[derive(Default)]
                struct CheckBodies {
                    owned: usize,
                    customer: usize,
                }
                impl Visitor for CheckBodies {
                    fn visit_function_body(&mut self, body: &FunctionBody) {
                        let mut calls = Calls::default();
                        calls.visit_ast(&parse(&format!("return function{body}")).unwrap());
                        if luaris_ast::provenance::is_generated_kernel(body) {
                            assert_eq!(
                                calls.0, 0,
                                "kernel arithmetic must not allocate proxy cells: {body}"
                            );
                            self.owned += 1;
                        } else if body.to_string().contains("!luaris:kernel:0") {
                            assert!(
                                calls.0 > 0,
                                "same-named customer locals must remain proxified"
                            );
                            self.customer += 1;
                        }
                    }
                }
                let mut check = CheckBodies::default();
                check.visit_ast(&ast);
                assert_eq!((check.owned, check.customer), (1, 1));
                ast
            }
        }
        let source = "print(owned(7)) do local function owned(--[[!luaris:kernel:0]]x) local value=x+1 value=3*value return value end print(owned(7)) end";
        let output = luaris_ast::run(source, &[&Kernel, &ProxifyLocals, &Check]).unwrap();
        assert_eq!(run_luau(&output), "24\n24\n");
    }

    #[test]
    fn tail_multi_return_is_not_collapsed() {
        let source = "local function values() return 1,2 end\nlocal a,b=values()\nprint(a,b)";
        let output = print(&ProxifyLocals.apply(parse(source).unwrap()));
        assert!(luaris_ast::parse(&output).is_ok(), "{output}");
        // Runtime equivalence for the two returned values is covered by the
        // Luau differential integration test.
    }

    #[test]
    fn proxy_primitives_stay_bound_after_host_global_replacement() {
        // Helpers must not start dispatching through replacement globals after
        // their boxes escape the owning invocation. Customer global accesses
        // still retain their ordinary live-environment semantics.
        std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(|| {
            for virtualized in [false, true] {
                let source = "local value=17\nreturn function() return value end,function(next) value=next end";
                let ast = ProxifyLocals.apply(parse(source).unwrap());
                let ast = if virtualized {
                    crate::bytecode_vm::BytecodeVm::with_config(901, crate::bytecode_vm::BytecodeVmConfig {
                        instruction_integrity: true,
                        dispatch_lanes: 4,
                        ..Default::default()
                    }).apply(ast)
                } else { ast };
                let output = print(&ast);
                let harness = format!(r#"
local function boot(...) {output} end
local read,write=boot()
local environment=getfenv(0)
local get,set=rawget,rawset
local calls=0
environment.rawget=function(...) calls=calls+1 error('hijacked rawget') end
environment.rawset=function(...) calls=calls+1 error('hijacked rawset') end
local ok,value=pcall(function()
 assert(read()==17)
 write(false) assert(read()==false)
 write(nil) assert(read()==nil)
 write(23) return read()
end)
environment.rawget=get environment.rawset=set
print(ok,value,calls)
"#);
                assert_eq!(run_luau(&harness), "true\t23\t0\n", "virtualized={virtualized}");
            }
        }).unwrap().join().unwrap();
    }

    #[test]
    fn guard_markers_exclude_generated_scope() {
        let _scope = luaris_ast::provenance::build_scope("");
        let (skip_begin, skip_end) = skip_proxify_markers();
        let source = format!(
            "{skip_begin}\ndo local protected=7 print(protected) end\n{skip_end}\nlocal user=8 print(user)"
        );
        let output = print(&ProxifyLocals.apply(parse(&source).unwrap()));
        let guarded = output
            .split(&skip_begin)
            .nth(1)
            .unwrap()
            .split(&skip_end)
            .next()
            .unwrap();
        assert!(
            !guarded.contains("setmetatable"),
            "guard scope was rewritten: {output}"
        );
        assert!(output.contains("setmetatable"));
    }

    #[test]
    fn fully_guarded_scope_without_slot_pressure_is_an_exact_noop() {
        let _scope = luaris_ast::provenance::build_scope("");
        let (skip_begin, skip_end) = skip_proxify_markers();
        let source = format!(
            "{skip_begin}\nlocal guarded=7\nlocal function read() return guarded end\nprint(read())\n{skip_end}\n"
        );
        let output = print(&ProxifyLocals.apply(parse(&source).unwrap()));
        assert_eq!(output, source);
    }

    #[test]
    fn grafted_marker_offsets_cannot_hide_an_unmarked_proxy_candidate() {
        let _scope = luaris_ast::provenance::build_scope("");
        let (skip_begin, skip_end) = skip_proxify_markers();
        let guarded=format!("{skip_begin}\nlocal guarded=7\nprint(guarded)\n{skip_end}\ndo end\n");
        let mut ast=parse(&guarded).unwrap();
        let Stmt::LocalAssignment(assignment)=ast.nodes().stmts().next().unwrap() else {unreachable!()};
        let offset=assignment.names().iter().next().unwrap().token().start_position().bytes();
        let fragment=parse(&format!("{}local user=8 print(user)\n"," ".repeat(offset-6))).unwrap();
        let mut statements=ast.nodes().stmts_with_semicolon().cloned().collect::<Vec<_>>();
        statements.extend(fragment.nodes().stmts_with_semicolon().cloned());
        *ast.nodes_mut()=ast.nodes().clone().with_stmts(statements);
        let source=print(&ast);
        let output=print(&ProxifyLocals.apply(ast));
        assert!(output.contains("setmetatable"),"offset collision hid user candidate: {output}");
        let protected=output.split(&skip_begin).nth(1).unwrap().split(&skip_end).next().unwrap();
        assert!(!protected.contains("setmetatable"),"marked scope gained a proxy: {output}");
        assert_eq!(run_luau(&output),run_luau(&source));
    }

    #[test]
    fn grafted_expression_closures_match_canonical_scope_resolution() {
        let mut ast=parse("local seed=0\n").unwrap();
        let mut statements=ast.nodes().stmts_with_semicolon().cloned().collect::<Vec<_>>();
        for source in [
            "do local value=3 local read=function(x) return value+x end print(read(2)) end\n",
            "do local value=11 local read=function(x) return value+x end print(read(2)) end\n",
        ] {statements.extend(parse(source).unwrap().nodes().stmts_with_semicolon().cloned());}
        *ast.nodes_mut()=ast.nodes().clone().with_stmts(statements);
        let source=print(&ast);
        let canonical=parse(&source).unwrap();
        for seed in [17,731] {
            let pass=ProxifyLocals::with_config(seed,ProxifyLocalsConfig{literal_type:ProxifyLiteralType::Any}).unwrap();
            let output=print(&pass.apply(ast.clone()));
            assert_eq!(output,print(&pass.apply(canonical.clone())),"seed={seed}");
            assert_eq!(run_luau(&output),run_luau(&source));
        }
    }

    #[test]
    fn literal_modes_are_distinct_and_deterministic() {
        let source = "local value=1 value=2 return value";
        let render = |literal_type| {
            print(
                &ProxifyLocals::with_config(5, ProxifyLocalsConfig { literal_type })
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        };
        let number = render(ProxifyLiteralType::Number);
        assert_eq!(number, render(ProxifyLiteralType::Number));
        assert_ne!(number, render(ProxifyLiteralType::Dictionary));
        assert_ne!(number, render(ProxifyLiteralType::String));
    }

    #[test]
    fn oversized_function_roots_pack_locals_without_collapsing_tail_returns() {
        let churn = (0..205)
            .map(|index| format!("local value{index}={index}"))
            .collect::<Vec<_>>()
            .join("\n");
        let source = format!(
            "return (function()\n{churn}\n\
             local first,second=values()\n\
             local object={{value=7}}\n\
             function object:get() return self.value end\n\
             return function() return value0+value204+first+second+object:get() end\n\
             end)()"
        );
        let output = print(
            &ProxifyLocals::with_config(
                41,
                ProxifyLocalsConfig {
                    literal_type: ProxifyLiteralType::Any,
                },
            )
            .unwrap()
            .apply(parse(&source).unwrap()),
        );

        assert!(luaris_ast::parse(&output).is_ok(), "{output}");
        assert!(output.contains("=values()"), "tail call was lost: {output}");
        assert!(output.contains(":get()"), "method base was lost: {output}");
        assert!(
            output.matches("local ").count() < 40,
            "oversized root was not packed: {output}"
        );
    }

    #[test]
    fn oversized_root_method_declarations_are_lowered_and_luau_equivalent() {
        let churn = (0..180)
            .map(|index| format!("local value{index}={index}"))
            .collect::<Vec<_>>()
            .join("\n");
        let source = format!(
            "{churn}\n\
             local object={{base=7}}\n\
             function object:add(value: number) return self.base+value end\n\
             local callback=function() return object:add(value0+value179) end\n\
             print(callback())\n"
        );
        let output = print(
            &ProxifyLocals::with_config(
                71,
                ProxifyLocalsConfig {
                    literal_type: ProxifyLiteralType::Any,
                },
            )
            .unwrap()
            .apply(parse(&source).unwrap()),
        );

        assert!(!output.contains("function object:add"), "{output}");
        assert!(output.contains("[\"add\"]=function(self,"), "{output}");
        assert!(output.contains(": number)"), "{output}");
        assert_eq!(run_luau(&output), run_luau(&source));
    }
}
