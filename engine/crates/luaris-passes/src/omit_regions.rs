//! True per-region omit with closure conversion.
//!
//! Omit-wrapped anonymous functions are lifted into a native registry. Captured
//! locals are uniformly boxed, including parameters and numeric/generic loop
//! controls, so reads and writes remain shared with the protected code.
//!
//! A single AST pass cannot keep a subtree out of the passes that follow it.
//! `OmitRegions::pair` therefore returns a begin/finalize pair sharing private
//! build state. Put the begin pass before Rename (while macro spellings are
//! intact) and `RestoreOmitRegions` last. Begin emits a behaviourally-correct
//! fallback registry, while finalize prepends pristine stored functions. The
//! fallback uses `REG = REG or {...}`, so it cannot overwrite the pristine
//! registry and is dead at runtime after finalize.
//!
//! Safety policy: nested omits, unknown binding kinds, uncovered identifier
//! contexts, or bindings used in function-declaration names are left wrapped.
//! That is less omission, never a semantic guess.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use luaris_ast::{parse, print, Transform};
use full_moon::ast::{
    Ast, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LastStmt,
    Parameter, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;
use full_moon::tokenizer::{TokenReference, TokenType};
use full_moon::visitors::Visitor;

/// One surviving omit call the plan could not lift into a native region.
struct SurvivingOmit {
    name: String,
    call: (usize, usize),
    /// Byte span of the single call argument, when the call is `NAME(expr)`.
    arg: Option<(usize, usize)>,
}

/// A `NO_VM`/`NO_OBF`/omit call that `build_plan` refused to lift (nested,
/// unsupported captures, or an unsupported shape) survives in the rewritten AST.
/// Panicking there crashed the whole build. Instead, unwrap the marker so the
/// region stays in the main tree — where it is virtualized like everything else,
/// i.e. *more* protected, not less — and record a warning so the caller is never
/// silently misled that a function was left native when it was not.
fn resolve_surviving_omits(warnings: &Arc<Mutex<Vec<String>>>, ast: Ast) -> Ast {
    #[derive(Default)]
    struct Collect {
        hits: Vec<SurvivingOmit>,
    }
    impl Visitor for Collect {
        fn visit_function_call(&mut self, call: &FunctionCall) {
            let Prefix::Name(name) = call.prefix() else {
                return;
            };
            let name = name.token().to_string();
            // Only the hard native-exclusion markers panicked before. The other
            // omit names (LUARIS_OMIT, MV_OMIT*, LPH_NO_VIRTUALIZE) are designed
            // to pass through untouched when unliftable, so leave them alone.
            if !matches!(name.as_str(), "NO_VM" | "NO_OBF") {
                return;
            }
            let Some(call_span) = span(call) else {
                return;
            };
            let suffixes: Vec<&Suffix> = call.suffixes().collect();
            let arg = match suffixes.as_slice() {
                [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))]
                    if arguments.len() == 1 =>
                {
                    arguments.iter().next().and_then(span)
                }
                _ => None,
            };
            self.hits.push(SurvivingOmit {
                name,
                call: call_span,
                arg,
            });
        }
    }

    let mut collect = Collect::default();
    collect.visit_ast(&ast);
    if collect.hits.is_empty() {
        return ast;
    }

    let source = print(&ast);
    let mut edits = Vec::new();
    if let Ok(mut sink) = warnings.lock() {
        for hit in &collect.hits {
            sink.push(format!(
                "A `{}` exclusion could not be applied as native code and was protected with the VM instead. Native execution needs a single, non-nested anonymous function with supported captures.",
                hit.name
            ));
            // Unwrap `NAME(expr)` to `(expr)`: the inner value flows through the
            // rest of the pipeline (and is virtualized) with no dependency on the
            // runtime identity shim. Non-single-arg shapes are left for the shim.
            if let Some((start, end)) = hit.arg {
                if let Some(arg_src) = source.get(start..end) {
                    edits.push(Edit {
                        start: hit.call.0,
                        end: hit.call.1,
                        replacement: format!("({arg_src})"),
                    });
                }
            }
        }
    }
    if edits.is_empty() {
        return ast;
    }
    // If the unwrap cannot be reparsed, keep the original AST: the runtime shim
    // still yields correct (virtualized) behaviour, and the warning already fired.
    apply_edits(&source, edits)
        .and_then(|rewritten| parse(&rewritten).ok())
        .unwrap_or(ast)
}

const OMIT_NAMES: &[&str] = &[
    "MV_OMIT",
    "MV_OMIT_FUNCTION",
    "MV_OMIT_VM",
    "MV_OMIT_CFF",
    "LPH_NO_VIRTUALIZE",
    "LUARIS_OMIT",
    "NO_OBF",
    "NO_VM",
];

#[derive(Clone, Default)]
struct SharedState(Arc<Mutex<Option<LiftedState>>>);

#[derive(Clone, Debug)]
struct LiftedState {
    registry: String,
    entries: Vec<String>,
    native_protected: Vec<bool>,
    gc_finalizers: usize,
}

pub struct OmitRegions {
    registry: String,
    shared: SharedState,
    warnings: Arc<Mutex<Vec<String>>>,
}

pub struct RestoreOmitRegions {
    shared: SharedState,
    seed: u64,
}

impl OmitRegions {
    /// Construct the two transforms that bracket the rest of the pipeline.
    pub fn pair(seed: u64) -> (Self, RestoreOmitRegions) {
        let shared = SharedState::default();
        let registry = registry_name_for_seed(seed);
        (
            Self {
                registry,
                shared: shared.clone(),
                warnings: Arc::new(Mutex::new(Vec::new())),
            },
            RestoreOmitRegions { shared, seed },
        )
    }

    /// Exact global registry identifier the paired passes will use. This is
    /// available before execution so AntiExecutor can revoke it on teardown.
    pub fn registry_name(&self) -> &str {
        &self.registry
    }

    /// Shared sink of build warnings this pass emits (e.g. an omit region that
    /// could not be left native and was virtualized instead). The caller reads
    /// it after the pipeline runs to surface warnings on the build response.
    pub fn warnings(&self) -> Arc<Mutex<Vec<String>>> {
        Arc::clone(&self.warnings)
    }
}

impl Transform for OmitRegions {
    fn name(&self) -> &'static str {
        "omit_regions"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let result = (|| {
            if let Ok(mut slot) = self.shared.0.lock() {
                *slot = None;
            } else {
                return ast;
            }

            let source = print(&ast);
            if !OMIT_NAMES.iter().any(|name| source.contains(name)) {
                return ast;
            }
            let mut analyzer = Analyzer::new();
            analyzer.analyze(&ast);
            let Some(plan) = build_plan(&ast, &source, analyzer, &self.registry) else {
                return ast;
            };
            let Ok(rewritten) = parse(&plan.source) else {
                return ast;
            };
            let state = LiftedState {
                registry: plan.registry,
                entries: plan.entries,
                native_protected: plan.native_protected,
                gc_finalizers: plan.gc_finalizers,
            };
            if let Ok(mut slot) = self.shared.0.lock() {
                *slot = Some(state);
                rewritten
            } else {
                ast
            }
        })();
        resolve_surviving_omits(&self.warnings, result)
    }
}

impl Transform for RestoreOmitRegions {
    fn name(&self) -> &'static str {
        "restore_omit_regions"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let state = match self.shared.0.lock() {
            Ok(mut slot) => slot.take(),
            Err(_) => None,
        };
        let Some(state) = state else {
            return ast;
        };
        let body = print(&ast);
        let entries: Vec<String> = state
            .entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                if !state.native_protected[index] {
                    return entry.clone();
                }
                // NO_VM retains native execution but not plaintext strings,
                // large numeric literals, or local names. Protect the lifted factory after
                // every VM/CFF pass. Never reinsert it before a later VM stage.
                let seed = self.seed ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let native =
                    parse(&format!("return {entry}\n")).expect("lifted native factory parses");
                let native = crate::string_encrypt::SharedStringPool::new(seed).apply(native);
                let native = parse(&print(&native))
                    .expect("encrypted native factory parses with fresh offsets");
                let native = crate::numbers::NumbersToExpressions { seed }.apply(native);
                let native = parse(&print(&native))
                    .expect("protected native numbers parse with fresh offsets");
                let native = crate::rename::Rename { seed }.apply(native);
                let native = crate::minify::Minify.apply(native);
                format!("(function()\n{}\nend)()", print(&native))
            })
            .collect();
        let entries = registry_entries(&entries);
        let restored = format!("{}={{{entries}}}\n{body}", state.registry);
        let ast = parse(&restored)
            .expect("restored omit regions must parse; refusing to change macro semantics");
        if state.gc_finalizers > 0 {
            luaris_ast::provenance::record_restored_gc_finalizers(state.gc_finalizers);
        }
        ast
    }
}

fn registry_entries(entries: &[String]) -> String {
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| format!("[{}]={entry}", index + 1))
        .collect::<Vec<_>>()
        .join(",\n")
}

type ScopeId = usize;
type BindingId = usize;

#[derive(Clone, Copy, Debug)]
enum BindingKind {
    AfterStatement(usize),
    BodyHead(usize),
    Unsupported,
}

#[derive(Clone, Debug)]
struct Binding {
    name: String,
    scope: ScopeId,
    kind: BindingKind,
    refs: Vec<usize>,
    unsafe_rewrite: bool,
}

#[derive(Clone, Copy, Debug)]
struct Reference {
    start: usize,
    end: usize,
    binding: BindingId,
}

#[derive(Clone, Debug)]
struct Candidate {
    call_start: usize,
    call_end: usize,
    function_start: usize,
    function_end: usize,
    function_scope: ScopeId,
    native_protected: bool,
    gc_finalizer: bool,
}

struct Analyzer {
    scopes: Vec<HashMap<String, BindingId>>,
    scope_ids: Vec<ScopeId>,
    scope_parents: Vec<Option<ScopeId>>,
    bindings: Vec<Binding>,
    references: Vec<Reference>,
    candidates: Vec<Candidate>,
    function_scopes: HashMap<usize, ScopeId>,
    visited_identifiers: HashSet<usize>,
}

impl Analyzer {
    fn new() -> Self {
        Self {
            scopes: Vec::new(),
            scope_ids: Vec::new(),
            scope_parents: Vec::new(),
            bindings: Vec::new(),
            references: Vec::new(),
            candidates: Vec::new(),
            function_scopes: HashMap::new(),
            visited_identifiers: HashSet::new(),
        }
    }

    fn analyze(&mut self, ast: &Ast) {
        self.push_scope();
        self.block_contents(ast.nodes());
        self.pop_scope();

        // If a value name occurs in a syntax form this resolver did not visit
        // (for example a future full_moon node), boxing that binding is unsafe.
        let mut uncovered = HashSet::new();
        for token in ast.nodes().tokens() {
            if !matches!(token.token_type(), TokenType::Identifier { .. }) {
                continue;
            }
            let offset = offset(token);
            if !self.visited_identifiers.contains(&offset) {
                uncovered.insert(token.token().to_string());
            }
        }
        for binding in &mut self.bindings {
            if uncovered.contains(&binding.name) {
                binding.unsafe_rewrite = true;
            }
        }
    }

    fn push_scope(&mut self) -> ScopeId {
        let parent = self.scope_ids.last().copied();
        let id = self.scope_parents.len();
        self.scope_parents.push(parent);
        self.scope_ids.push(id);
        self.scopes.push(HashMap::new());
        id
    }

    fn pop_scope(&mut self) {
        self.scope_ids.pop();
        self.scopes.pop();
    }

    fn current_scope(&self) -> ScopeId {
        *self.scope_ids.last().expect("analyzer always has a scope")
    }

    fn seen(&mut self, token: &TokenReference) {
        self.visited_identifiers.insert(offset(token));
    }

    fn declare_token(&mut self, token: &TokenReference, kind: BindingKind) -> BindingId {
        self.seen(token);
        self.declare_name(token.token().to_string(), kind)
    }

    fn declare_name(&mut self, name: String, kind: BindingKind) -> BindingId {
        let id = self.bindings.len();
        self.bindings.push(Binding {
            name: name.clone(),
            scope: self.current_scope(),
            kind,
            refs: Vec::new(),
            unsafe_rewrite: false,
        });
        self.scopes.last_mut().expect("scope").insert(name, id);
        id
    }

    fn reference(&mut self, token: &TokenReference, unsafe_rewrite: bool) {
        self.seen(token);
        let name = token.token().to_string();
        let binding = self
            .scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(&name).copied());
        let Some(binding) = binding else {
            return; // global
        };
        let start = offset(token);
        let end = token
            .end_position()
            .map(|p| p.bytes())
            .unwrap_or(start + name.len());
        let reference_index = self.references.len();
        self.references.push(Reference {
            start,
            end,
            binding,
        });
        self.bindings[binding].refs.push(reference_index);
        self.bindings[binding].unsafe_rewrite |= unsafe_rewrite;
    }

    fn block_scoped(&mut self, block: &Block) {
        self.push_scope();
        self.block_contents(block);
        self.pop_scope();
    }

    fn block_contents(&mut self, block: &Block) {
        for (stmt, semicolon) in block.stmts_with_semicolon() {
            let after = semicolon
                .as_ref()
                .and_then(Node::end_position)
                .or_else(|| stmt.end_position())
                .map(|p| p.bytes())
                .unwrap_or(0);
            self.stmt(stmt, after);
        }
        if let Some(LastStmt::Return(ret)) = block.last_stmt() {
            for expression in ret.returns().iter() {
                self.expr(expression);
            }
        }
    }

    fn body_head(body: &FunctionBody) -> usize {
        body.block()
            .start_position()
            .or_else(|| body.end_token().start_position())
            .map(|p| p.bytes())
            .unwrap_or(0)
    }

    fn block_head(block: &Block, end_token: &TokenReference) -> usize {
        block
            .start_position()
            .or_else(|| end_token.start_position())
            .map(|p| p.bytes())
            .unwrap_or(0)
    }

    fn function_body(&mut self, body: &FunctionBody, implicit_self: bool) -> ScopeId {
        let head = Self::body_head(body);
        let id = self.push_scope();
        if implicit_self {
            self.declare_name("self".to_owned(), BindingKind::BodyHead(head));
        }
        for parameter in body.parameters().iter() {
            if let Parameter::Name(token) = parameter {
                self.declare_token(token, BindingKind::BodyHead(head));
            }
        }
        self.block_contents(body.block());
        self.pop_scope();
        id
    }

    fn stmt(&mut self, stmt: &Stmt, after: usize) {
        match stmt {
            Stmt::LocalAssignment(local) => {
                for expression in local.expressions().iter() {
                    self.expr(expression);
                }
                for name in local.names().iter() {
                    self.declare_token(name, BindingKind::AfterStatement(after));
                }
            }
            Stmt::ConstAssignment(local) => {
                for expression in local.expressions().iter() {
                    self.expr(expression);
                }
                for name in local.names().iter() {
                    self.declare_token(name, BindingKind::AfterStatement(after));
                }
            }
            Stmt::LocalFunction(function) => {
                self.declare_token(function.name(), BindingKind::Unsupported);
                self.function_body(function.body(), false);
            }
            Stmt::ConstFunction(function) => {
                self.declare_token(function.name(), BindingKind::Unsupported);
                self.function_body(function.body(), false);
            }
            Stmt::FunctionDeclaration(function) => {
                // Replacing a token inside `function x.y()` with `box[1]`
                // produces invalid declaration syntax, so mark the base unsafe.
                let mut names = function.name().names().iter();
                if let Some(base) = names.next() {
                    self.reference(base, true);
                }
                for field in names {
                    self.seen(field);
                }
                if let Some(method) = function.name().method_name() {
                    self.seen(method);
                }
                self.function_body(function.body(), function.name().method_name().is_some());
            }
            Stmt::Assignment(assignment) => {
                for variable in assignment.variables().iter() {
                    self.var(variable);
                }
                for expression in assignment.expressions().iter() {
                    self.expr(expression);
                }
            }
            Stmt::CompoundAssignment(assignment) => {
                self.var(assignment.lhs());
                self.expr(assignment.rhs());
            }
            Stmt::FunctionCall(call) => self.function_call(call),
            Stmt::Do(block) => self.block_scoped(block.block()),
            Stmt::While(loop_stmt) => {
                self.expr(loop_stmt.condition());
                self.block_scoped(loop_stmt.block());
            }
            Stmt::Repeat(loop_stmt) => {
                self.push_scope();
                self.block_contents(loop_stmt.block());
                self.expr(loop_stmt.until());
                self.pop_scope();
            }
            Stmt::NumericFor(loop_stmt) => {
                self.expr(loop_stmt.start());
                self.expr(loop_stmt.end());
                if let Some(step) = loop_stmt.step() {
                    self.expr(step);
                }
                let head = Self::block_head(loop_stmt.block(), loop_stmt.end_token());
                self.push_scope();
                self.declare_token(loop_stmt.index_variable(), BindingKind::BodyHead(head));
                self.block_contents(loop_stmt.block());
                self.pop_scope();
            }
            Stmt::GenericFor(loop_stmt) => {
                for expression in loop_stmt.expressions().iter() {
                    self.expr(expression);
                }
                let head = Self::block_head(loop_stmt.block(), loop_stmt.end_token());
                self.push_scope();
                for name in loop_stmt.names().iter() {
                    self.declare_token(name, BindingKind::BodyHead(head));
                }
                self.block_contents(loop_stmt.block());
                self.pop_scope();
            }
            Stmt::If(branch) => {
                self.expr(branch.condition());
                self.block_scoped(branch.block());
                if let Some(else_if) = branch.else_if() {
                    for branch in else_if {
                        self.expr(branch.condition());
                        self.block_scoped(branch.block());
                    }
                }
                if let Some(block) = branch.else_block() {
                    self.block_scoped(block);
                }
            }
            _ => {}
        }
    }

    fn var(&mut self, variable: &Var) {
        match variable {
            Var::Name(name) => self.reference(name, false),
            Var::Expression(expression) => {
                self.prefix(expression.prefix());
                for suffix in expression.suffixes() {
                    self.suffix(suffix);
                }
            }
            _ => {}
        }
    }

    fn prefix(&mut self, prefix: &Prefix) {
        match prefix {
            Prefix::Name(name) => self.reference(name, false),
            Prefix::Expression(expression) => self.expr(expression),
            _ => {}
        }
    }

    fn suffix(&mut self, suffix: &Suffix) {
        match suffix {
            Suffix::Call(Call::AnonymousCall(arguments)) => self.function_args(arguments),
            Suffix::Call(Call::MethodCall(method)) => {
                self.seen(method.name());
                self.function_args(method.args());
            }
            Suffix::Index(Index::Brackets { expression, .. }) => self.expr(expression),
            Suffix::Index(Index::Dot { name, .. }) => self.seen(name),
            _ => {}
        }
    }

    fn function_args(&mut self, arguments: &FunctionArgs) {
        match arguments {
            FunctionArgs::Parentheses { arguments, .. } => {
                for expression in arguments.iter() {
                    self.expr(expression);
                }
            }
            FunctionArgs::TableConstructor(table) => self.table(table),
            FunctionArgs::String(_) => {}
            _ => {}
        }
    }

    fn function_call(&mut self, call: &FunctionCall) {
        let candidate_function_start = exact_omit(call)
            .and_then(|function| function.start_position())
            .map(|position| position.bytes());

        self.prefix(call.prefix());
        for suffix in call.suffixes() {
            self.suffix(suffix);
        }

        let Some(_) = candidate_function_start else {
            return;
        };
        let Some((call_start, call_end)) = span(call) else {
            return;
        };
        let Some(function) = exact_omit(call) else {
            return;
        };
        let Some((function_start, function_end)) = span(function) else {
            return;
        };
        let Some(function_scope) = self.function_scopes.get(&function_start).copied() else {
            return;
        };
        let native_protected = matches!(call.prefix(), Prefix::Name(name) if name.token().to_string() == "NO_VM");
        let gc_finalizer = native_protected && call.tokens().take(2).any(|token| {
            token.leading_trivia().chain(token.trailing_trivia()).any(luaris_ast::provenance::is_gc_finalizer_annotation)
        });
        self.candidates.push(Candidate {
            call_start,
            call_end,
            function_start,
            function_end,
            function_scope,
            native_protected,
            gc_finalizer,
        });
    }

    fn table(&mut self, table: &full_moon::ast::TableConstructor) {
        for field in table.fields().iter() {
            match field {
                Field::ExpressionKey { key, value, .. } => {
                    self.expr(key);
                    self.expr(value);
                }
                Field::NameKey { key, value, .. } => {
                    self.seen(key);
                    self.expr(value);
                }
                Field::NoKey(expression) => self.expr(expression),
                _ => {}
            }
        }
    }

    fn expr(&mut self, expression: &Expression) {
        match expression {
            Expression::Var(variable) => self.var(variable),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expression::Parentheses { expression, .. } => self.expr(expression),
            Expression::UnaryOperator { expression, .. } => self.expr(expression),
            Expression::Function(function) => {
                let scope = self.function_body(function.body(), false);
                if let Some(start) = function.start_position().map(|position| position.bytes()) {
                    self.function_scopes.insert(start, scope);
                }
            }
            Expression::FunctionCall(call) => self.function_call(call),
            Expression::IfExpression(branch) => {
                self.expr(branch.condition());
                self.expr(branch.if_expression());
                if let Some(else_if) = branch.else_if_expressions() {
                    for branch in else_if {
                        self.expr(branch.condition());
                        self.expr(branch.expression());
                    }
                }
                self.expr(branch.else_expression());
            }
            Expression::InterpolatedString(string) => {
                for expression in string.expressions() {
                    self.expr(expression);
                }
            }
            Expression::TableConstructor(table) => self.table(table),
            Expression::TypeAssertion { expression, .. } => self.expr(expression),
            _ => {}
        }
    }

    fn scope_within(&self, mut scope: ScopeId, target: ScopeId) -> bool {
        loop {
            if scope == target {
                return true;
            }
            let Some(parent) = self.scope_parents[scope] else {
                return false;
            };
            scope = parent;
        }
    }
}

fn offset(token: &TokenReference) -> usize {
    token.token().start_position().bytes()
}

fn span<N: Node>(node: &N) -> Option<(usize, usize)> {
    Some((node.start_position()?.bytes(), node.end_position()?.bytes()))
}

fn exact_omit(call: &FunctionCall) -> Option<&full_moon::ast::AnonymousFunction> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    if !OMIT_NAMES.contains(&name.token().to_string().as_str()) {
        return None;
    }
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        return None;
    };
    if arguments.len() != 1 {
        return None;
    }
    match arguments.iter().next()? {
        Expression::Function(function) => Some(function),
        _ => None,
    }
}

#[derive(Clone)]
struct Edit {
    start: usize,
    end: usize,
    replacement: String,
}

struct BuiltPlan {
    source: String,
    registry: String,
    entries: Vec<String>,
    native_protected: Vec<bool>,
    gc_finalizers: usize,
}

fn fresh_name(base: &str, reserved: &mut HashSet<String>) -> String {
    if reserved.insert(base.to_owned()) {
        return base.to_owned();
    }
    let mut suffix = 1usize;
    loop {
        let name = format!("{base}_{suffix}");
        if reserved.insert(name.clone()) {
            return name;
        }
        suffix += 1;
    }
}

fn registry_name_for_seed(seed: u64) -> String {
    let tag = (seed ^ seed.rotate_left(17) ^ 0xC1FE_0A17) & 0x00ff_ffff;
    format!("__c{tag:06x}")
}

fn apply_edits(source: &str, mut edits: Vec<Edit>) -> Option<String> {
    edits.sort_by(|a, b| b.start.cmp(&a.start).then_with(|| b.end.cmp(&a.end)));
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0;
    // Reversing the edit order preserves same-position insertion ordering.
    for edit in edits.into_iter().rev() {
        output.push_str(source.get(cursor..edit.start)?);
        source.get(edit.start..edit.end)?;
        output.push_str(&edit.replacement);
        cursor = edit.end;
    }
    output.push_str(&source[cursor..]);
    Some(output)
}

fn rewrite_function(
    source: &str,
    candidate: &Candidate,
    captures: &[BindingId],
    params: &[String],
    references: &[&Reference],
) -> Option<String> {
    let slice = source.get(candidate.function_start..candidate.function_end)?;
    let parameters: HashMap<_, _> = captures.iter().copied().zip(params).collect();
    let edits = references.iter().filter(|reference| reference.end <= candidate.function_end).filter_map(|reference| {
        let parameter = parameters.get(&reference.binding)?;
        Some(Edit {
            start: reference.start - candidate.function_start,
            end: reference.end - candidate.function_start,
            replacement: format!("{parameter}[1]"),
        })
    }).collect();
    apply_edits(slice, edits)
}

fn build_plan(
    ast: &Ast,
    source: &str,
    mut analyzer: Analyzer,
    registry: &str,
) -> Option<BuiltPlan> {
    if analyzer.candidates.is_empty() {
        return None;
    }
    analyzer
        .candidates
        .sort_by_key(|candidate| candidate.call_start);

    let mut reserved: HashSet<String> = ast
        .nodes()
        .tokens()
        .filter(|token| matches!(token.token_type(), TokenType::Identifier { .. }))
        .map(|token| token.token().to_string())
        .collect();
    // The registry name must be knowable before the pass runs so AntiExecutor
    // can receive it. A source collision therefore disables omission for this
    // build instead of silently choosing a name the teardown cannot revoke.
    if !reserved.insert(registry.to_owned()) {
        return None;
    }

    let mut entries = Vec::new();
    let mut native_protected = Vec::new();
    let mut gc_finalizers = 0;
    let mut replacements = Vec::new();
    let mut box_names: HashMap<BindingId, String> = HashMap::new();
    let mut accepted_ranges = Vec::new();

    let mut references: Vec<_> = analyzer.references.iter().collect();
    references.sort_by_key(|reference| reference.start);
    for candidate in &analyzer.candidates {
        // Function-call spans are nested or disjoint, so the first candidate
        // starting inside this body suffices to detect nesting.
        let next = analyzer.candidates.partition_point(|other| other.call_start < candidate.function_start);
        let nested = analyzer.candidates.get(next).is_some_and(|other| other.call_end <= candidate.function_end);
        if nested {
            continue;
        }

        let mut captures = Vec::new();
        let mut seen = HashSet::new();
        let start = references.partition_point(|reference| reference.start < candidate.function_start);
        let end = references.partition_point(|reference| reference.start < candidate.function_end);
        let capture_references = &references[start..end];
        for reference in capture_references.iter().filter(|reference| reference.end <= candidate.function_end) {
            let binding = &analyzer.bindings[reference.binding];
            if !analyzer.scope_within(binding.scope, candidate.function_scope)
                && seen.insert(reference.binding)
            {
                captures.push(reference.binding);
            }
        }
        if captures.iter().any(|binding| {
            let binding = &analyzer.bindings[*binding];
            binding.unsafe_rewrite || matches!(binding.kind, BindingKind::Unsupported)
        }) {
            continue;
        }

        let entry_index = entries.len() + 1;
        let params: Vec<String> = (0..captures.len())
            .map(|index| {
                fresh_name(
                    &format!("{registry}p{entry_index}_{}", index + 1),
                    &mut reserved,
                )
            })
            .collect();
        let native = rewrite_function(source, candidate, &captures, &params, capture_references)?;
        let entry = if captures.is_empty() {
            native
        } else {
            format!("function({})\nreturn {native}\nend", params.join(","))
        };
        entries.push(entry);
        native_protected.push(candidate.native_protected);
        gc_finalizers += usize::from(candidate.gc_finalizer);

        let mut args = Vec::new();
        for &binding in &captures {
            let box_name = if let Some(name) = box_names.get(&binding) {
                name.clone()
            } else {
                let name = fresh_name(
                    &format!("{registry}x{}", box_names.len() + 1),
                    &mut reserved,
                );
                box_names.insert(binding, name.clone());
                name
            };
            args.push(box_name);
        }
        let replacement = if args.is_empty() {
            format!("{registry}[{entry_index}]")
        } else {
            format!("{registry}[{entry_index}]({})", args.join(","))
        };
        replacements.push(Edit {
            start: candidate.call_start,
            end: candidate.call_end,
            replacement,
        });
        accepted_ranges.push((candidate.call_start, candidate.call_end));
    }

    if entries.is_empty() {
        return None;
    }

    // Route every original use of a captured binding through its shared cell.
    for (&binding_id, box_name) in &box_names {
        for &reference_index in &analyzer.bindings[binding_id].refs {
            let reference = analyzer.references[reference_index];
            if accepted_ranges
                .iter()
                .any(|(start, end)| reference.start >= *start && reference.end <= *end)
            {
                continue;
            }
            replacements.push(Edit {
                start: reference.start,
                end: reference.end,
                replacement: format!("{box_name}[1]"),
            });
        }
    }

    // Cells are inserted after local declarations, or at a function/loop body
    // head for parameters and loop controls (fresh on every call/iteration).
    let mut insertions: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut boxes: Vec<(BindingId, String)> = box_names.into_iter().collect();
    boxes.sort_by_key(|(binding, _)| *binding);
    for (binding_id, box_name) in boxes {
        let binding = &analyzer.bindings[binding_id];
        let position = match binding.kind {
            BindingKind::AfterStatement(position) | BindingKind::BodyHead(position) => position,
            BindingKind::Unsupported => return None,
        };
        insertions
            .entry(position)
            .or_default()
            .push(format!("\nlocal {box_name}={{{}}}\n", binding.name));
    }
    for (position, chunks) in insertions {
        replacements.push(Edit {
            start: position,
            end: position,
            replacement: chunks.concat(),
        });
    }

    // NO_VM must never leave a second plaintext/virtualized copy in the main
    // tree. Its paired restore supplies the native implementation; an unpaired
    // pipeline fails closed instead of accidentally running a duplicate VM.
    let fallback: Vec<String> = entries
        .iter()
        .zip(&native_protected)
        .map(|(entry, protected)| {
            if *protected {
                "function() error(\"LUARIS_NO_VM_RESTORE\",0) end".to_owned()
            } else {
                entry.clone()
            }
        })
        .collect();
    let fallback_entries = registry_entries(&fallback);
    replacements.push(Edit {
        start: 0,
        end: 0,
        replacement: format!("{registry}={registry} or {{{fallback_entries}}}\n"),
    });
    let rewritten = apply_edits(source, replacements)?;
    Some(BuiltPlan {
        source: rewritten,
        registry: registry.to_owned(),
        entries,
        native_protected,
        gc_finalizers,
    })
}
