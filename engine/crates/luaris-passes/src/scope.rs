//! Position-keyed scope resolver: read-only walk that maps each local
//! binding/reference token (by its start byte offset) to a fresh name.
//!
//! Why position-keyed: it decouples "decide" from "rewrite", sidestepping every
//! visitor-ordering hazard (a `for i = 1, i` header resolves the 2nd `i` to the
//! OUTER binding; a function nested in a loop header doesn't capture the loop
//! var; `repeat ... until` sees body locals).
//!
//! Correctness invariant: renaming a binding REQUIRES renaming every reference.
//! A missed reference is a broken build, not a safe simplification. So we track
//! every identifier token the walk touches (`visited`); afterward any renamed
//! name that has an identifier occurrence we NEVER touched is dropped from the
//! map. That degrades to *less* obfuscation, never to broken output.

use std::collections::{HashMap, HashSet};

use full_moon::ast::{
    Ast, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LastStmt,
    Parameter, Prefix, Stmt, Suffix, Var,
};
use full_moon::tokenizer::{Symbol, TokenReference, TokenType};

use crate::namegen::{NameGen, NameGenerator};

/// Full scope analysis: local renames plus global read/write classification.
pub struct ScopeInfo {
    pub renames: HashMap<usize, String>,
    /// offset -> name for identifier reads that resolve to a global.
    pub global_reads: HashMap<usize, String>,
    /// offset -> name for bare identifier writes that resolve to a global.
    pub global_writes: HashMap<usize, String>,
    /// names that are ever assigned as globals (so proxying them is unsafe).
    pub globals_written: HashSet<String>,
}

pub fn resolve(ast: &Ast, seed: u64) -> HashMap<usize, String> {
    resolve_with_generator(ast, seed, NameGenerator::MangledShuffled)
}

pub fn resolve_with_generator(
    ast: &Ast,
    seed: u64,
    generator: NameGenerator,
) -> HashMap<usize, String> {
    analyze_with_generator(ast, seed, generator).renames
}

pub fn analyze(ast: &Ast, seed: u64) -> ScopeInfo {
    analyze_with_generator(ast, seed, NameGenerator::MangledShuffled)
}

pub fn analyze_with_generator(ast: &Ast, seed: u64, generator: NameGenerator) -> ScopeInfo {
    let mut r = Resolver::new(ast, seed, generator);
    r.block(ast.nodes(), &[]);
    r.enforce_complete_coverage(ast);
    if matches!(
        generator,
        NameGenerator::Mangled | NameGenerator::MangledShuffled
    ) {
        r.compact_names(ast, seed, generator);
    }
    ScopeInfo {
        renames: r.renames,
        global_reads: r.global_reads,
        global_writes: r.global_writes,
        globals_written: r.globals_written,
    }
}

/// Depth-indexed local names for the final printed tree: a binding declared
/// while N others are visible takes the Nth name of one seeded pool, so sibling
/// scopes repeat the same short spellings instead of holding unique ones.
///
/// Unlike `resolve`, a partial answer would be wrong here (a kept original name
/// could collide with a pool name), so any identifier the walk did not classify
/// yields `None` and the caller leaves the tree alone.
pub fn resolve_compact(ast: &Ast, seed: u64) -> Option<HashMap<usize, String>> {
    // Pool names may not capture a global or an implicit binding; learn them first.
    let mut probe = Resolver::new(ast, 0, NameGenerator::Number);
    probe.block(ast.nodes(), &[]);
    let mut reserved: HashSet<String> = probe.global_reads.into_values().chain(probe.global_writes.into_values()).collect();
    reserved.extend(["self", "arg", "_ENV"].map(str::to_owned));
    let mut complete = true;
    for_each_token(ast, |token| {
        complete &= !matches!(token.token_type(), TokenType::Identifier { .. })
            || probe.visited.contains(&token.start_position().bytes());
    });
    if !complete {
        return None;
    }
    let mut resolver = Resolver::new(ast, 0, NameGenerator::Number);
    resolver.compact = Some(CompactNames {
        gen: NameGen::with_style(seed, reserved, NameGenerator::MangledShuffled),
        pool: Vec::new(),
        live: 0,
        marks: Vec::new(),
    });
    resolver.block(ast.nodes(), &[]);
    Some(resolver.renames)
}

struct CompactNames {
    gen: NameGen,
    pool: Vec<String>,
    /// Bindings declared in the scopes that are currently open.
    live: usize,
    marks: Vec<usize>,
}

pub(crate) fn used_legacy_args(ast: &Ast) -> HashMap<usize, bool> {
    let mut resolver = Resolver::new(ast, 0, NameGenerator::Number);
    resolver.legacy_args = Some(LegacyArgs::default());
    resolver.block(ast.nodes(), &[]);
    let scan = resolver.legacy_args.unwrap();
    scan.referenced.into_iter().map(|owner| (owner, scan.with_dots.contains(&owner))).collect()
}

pub(crate) struct EnvironmentBindings {
    pub root: Option<String>,
    pub aliases: HashMap<usize, String>,
    pub globals: HashMap<usize, (String, String)>,
}

pub(crate) fn environment_bindings(ast: &Ast, include_root: bool) -> EnvironmentBindings {
    let mut resolver = Resolver::new(ast, 0, NameGenerator::Number);
    let root = resolver.gen.fresh();
    resolver.environment = Some(EnvironmentScope { root: root.clone(), root_used: false, globals: HashMap::new() });
    resolver.scopes.push(HashMap::from([("_ENV".into(), root.clone())]));
    resolver.block(ast.nodes(), &[]);
    let scope = resolver.environment.unwrap();
    let mut aliases = HashMap::new();
    for_each_token(ast, |token| {
        if matches!(token.token_type(), TokenType::Identifier { identifier } if identifier.as_str() == "_ENV") {
            let offset = token.start_position().bytes();
            if let Some(name) = resolver.renames.get(&offset) {
                if include_root || name != &root {
                    aliases.insert(offset, name.clone());
                }
            }
        }
    });
    let globals = scope.globals.into_iter()
        .filter(|(_, (alias, _))| (include_root && scope.root_used) || alias != &root)
        .collect();
    EnvironmentBindings { root: (include_root && scope.root_used).then_some(root), aliases, globals }
}

struct EnvironmentScope {
    root: String,
    root_used: bool,
    globals: HashMap<usize, (String, String)>,
}

pub(crate) fn function_offset(body: &FunctionBody) -> usize {
    body.parameters_parentheses().tokens().0.token().start_position().bytes()
}

#[derive(Default)]
struct LegacyArgs {
    functions: Vec<Option<usize>>,
    owners: HashMap<String, usize>,
    referenced: HashSet<usize>,
    with_dots: HashSet<usize>,
}

/// Resolve a detached native function including its formal bindings before
/// classifying a known literal-helper spelling as a free capability escape.
pub(crate) fn native_literal_usage(body:&FunctionBody,method:bool)->luaris_ast::provenance::LiteralUsage {
    // Analysis only: implicit method self must resolve locally. An outer local
    // preserves that classification without editing generics, types or trivia.
    let source=format!("{}return function{body}",if method {"local self\n"}else{""});
    native_literal_usage_ast(luaris_ast::parse(&source).expect("owned native function"))
}
pub(crate) fn native_block_literal_usage(block:&Block,parameters:&[String],vararg:bool)->luaris_ast::provenance::LiteralUsage {
    let mut names=parameters.to_vec();if vararg {names.push("...".into());}
    let source=format!("return function({})\n{block}\nend",names.join(","));
    native_literal_usage_ast(luaris_ast::parse(&source).expect("owned native block"))
}
fn native_literal_usage_ast(ast:Ast)->luaris_ast::provenance::LiteralUsage {
    // Analyze and scan this same refreshed tree; grafted source offsets can alias.
    let ast=ast.update_positions();
    let locals=analyze(&ast,0).renames.into_keys().collect::<HashSet<_>>();
    let mut usage=luaris_ast::provenance::LiteralUsage::default();
    usage.keep_native_excluding_locals(ast.nodes(),&locals);usage
}

/// Rewrite identifier tokens by start-byte offset -> new text, trivia preserved.
/// Shared by rename and global-proxy (both are pure single-token swaps).
pub fn rewrite_offsets(ast: Ast, map: &HashMap<usize, String>) -> Ast {
    use full_moon::tokenizer::{Token, TokenType};
    use full_moon::visitors::VisitorMut;
    use full_moon::ShortString;
    struct R<'a> {
        map: &'a HashMap<usize, String>,
    }
    impl<'a> VisitorMut for R<'a> {
        fn visit_token_reference(&mut self, node: TokenReference) -> TokenReference {
            let off = node.token().start_position().bytes();
            match self.map.get(&off) {
                Some(fresh) => {
                    let ident = Token::new(TokenType::Identifier {
                        identifier: ShortString::from(fresh.as_str()),
                    });
                    let leading: Vec<Token> = node.leading_trivia().cloned().collect();
                    let trailing: Vec<Token> = node.trailing_trivia().cloned().collect();
                    TokenReference::new(leading, ident, trailing)
                }
                None => node,
            }
        }
    }
    R { map }.visit_ast(ast)
}

/// Visit every token (main tokens and trivia) in source order, exactly once, in
/// O(n). full_moon's `Node::tokens` iterator pops from the front of a growing
/// frontier vector (`Vec::remove(0)`), so iterating all tokens of a node is
/// O(n^2) — catastrophic on the wide flat tables the bytecode VM emits
/// (thousands of constant/instruction fields), which is what made large-script
/// Max builds blow up into minutes and many gigabytes. The generated `Visitor`
/// dispatches each token to its kind-specific hook after recursing field by
/// field, so leading trivia, the main token, and trailing trivia arrive in
/// source order and the walk stays linear.
pub fn for_each_token(ast: &Ast, mut visit: impl FnMut(&full_moon::tokenizer::Token)) {
    use full_moon::tokenizer::Token;
    use full_moon::visitors::Visitor;
    struct Walk<F>(F);
    impl<F: FnMut(&Token)> Visitor for Walk<F> {
        fn visit_identifier(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_number(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_string_literal(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_symbol(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_single_line_comment(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_multi_line_comment(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_whitespace(&mut self, token: &Token) {
            (self.0)(token);
        }
        fn visit_interpolated_string_segment(&mut self, token: &Token) {
            (self.0)(token);
        }
    }
    Walk(&mut visit).visit_ast(ast);
}

/// Every identifier text present in the source — used both to reserve names and
/// to pick fresh top-level names that can't collide with anything.
pub fn all_identifier_texts(ast: &Ast) -> HashSet<String> {
    let mut set = HashSet::new();
    for_each_token(ast, |token| {
        if matches!(token.token_type(), TokenType::Identifier { .. }) {
            set.insert(token.to_string());
        }
    });
    set
}

struct Resolver {
    scopes: Vec<HashMap<String, String>>,
    gen: NameGen,
    renames: HashMap<usize, String>,
    visited: HashSet<usize>,
    global_reads: HashMap<usize, String>,
    global_writes: HashMap<usize, String>,
    globals_written: HashSet<String>,
    legacy_args: Option<LegacyArgs>,
    environment: Option<EnvironmentScope>,
    compact: Option<CompactNames>,
}

impl Resolver {
    fn new(ast: &Ast, seed: u64, generator: NameGenerator) -> Self {
        Self {
            scopes: Vec::new(),
            gen: NameGen::with_style(seed, all_identifier_texts(ast), generator),
            renames: HashMap::new(),
            visited: HashSet::new(),
            global_reads: HashMap::new(),
            global_writes: HashMap::new(),
            globals_written: HashSet::new(),
            legacy_args: None,
            environment: None,
            compact: None,
        }
    }

    fn enter_scope(&mut self, scope: HashMap<String, String>) {
        if let Some(compact) = &mut self.compact {
            compact.marks.push(compact.live);
        }
        self.scopes.push(scope);
    }

    fn leave_scope(&mut self) {
        if let Some(compact) = &mut self.compact {
            compact.live = compact.marks.pop().unwrap_or(0);
        }
        self.scopes.pop();
    }

    fn resolve_local(&mut self, name: &str, offset: usize) -> bool {
        let Some(binding) = self.scopes.iter().rev().find_map(|scope| scope.get(name)) else {
            return false;
        };
        if name == "arg" {
            if let Some(scan) = &mut self.legacy_args {
                if let Some(owner) = scan.owners.get(binding) {
                    scan.referenced.insert(*owner);
                }
            }
        }
        if name == "_ENV" {
            if let Some(environment) = &mut self.environment {
                environment.root_used |= binding == &environment.root;
            }
        }
        self.renames.insert(offset, binding.clone());
        true
    }

    fn record_environment(&mut self, offset: usize, name: &str) {
        if let Some(environment) = &mut self.environment {
            if let Some(binding) = self.scopes.iter().rev().find_map(|scope| scope.get("_ENV")) {
                environment.globals.insert(offset, (binding.clone(), name.to_owned()));
            }
        }
    }

    /// Only identifiers left unchanged can collide with the completed rewrite.
    /// Allocate the shortest names to the most-used bindings; keep globally
    /// unique locals because later proxy/VM passes rely on that invariant.
    fn compact_names(&mut self, ast: &Ast, seed: u64, style: NameGenerator) {
        let mut reserved = HashSet::new();
        // A generated local with this spelling would redirect implicit global
        // accesses on Lua 5.2+, even when the input has no explicit environment.
        reserved.insert("_ENV".to_owned());
        let mut fixed = HashSet::new();
        for_each_token(ast, |token| {
            if !matches!(token.token_type(), TokenType::Identifier { .. }) {
                return;
            }
            // Implicit method `self` has references but no declaration token
            // to rewrite. The resolver marks these with an identity mapping.
            if self.renames.get(&token.start_position().bytes()) == Some(&token.to_string()) {
                fixed.insert(token.to_string());
                reserved.insert(token.to_string());
            }
            if !self.renames.contains_key(&token.start_position().bytes()) {
                reserved.insert(token.to_string());
            }
        });
        let mut frequency: HashMap<String, (usize, usize)> = HashMap::new();
        for (&offset, name) in &self.renames {
            if fixed.contains(name) {
                continue;
            }
            let entry = frequency.entry(name.clone()).or_insert((0, offset));
            entry.0 += 1;
            entry.1 = entry.1.min(offset);
        }
        let mut bindings: Vec<_> = frequency.into_iter().collect();
        bindings.sort_unstable_by_key(|(_, (count, offset))| (std::cmp::Reverse(*count), *offset));
        let mut gen = NameGen::with_style(seed, reserved, style);
        let names: HashMap<_, _> = bindings
            .into_iter()
            .map(|(name, _)| (name, gen.fresh()))
            .collect();
        for name in self.renames.values_mut() {
            if let Some(compact) = names.get(name) {
                *name = compact.clone();
            }
        }
    }

    fn offset(tr: &TokenReference) -> usize {
        tr.token().start_position().bytes()
    }
    fn text(tr: &TokenReference) -> String {
        tr.token().to_string()
    }

    /// Mark a non-renamable identifier (field, method name, table key) as seen.
    fn seen(&mut self, tr: &TokenReference) {
        self.visited.insert(Self::offset(tr));
    }

    /// Introduce a new local binding in the current scope.
    fn declare(&mut self, tr: &TokenReference) {
        let orig = Self::text(tr);
        let fresh = match &mut self.compact {
            Some(compact) => {
                while compact.pool.len() <= compact.live {
                    let name = compact.gen.fresh();
                    compact.pool.push(name);
                }
                compact.live += 1;
                compact.pool[compact.live - 1].clone()
            }
            None => self.gen.fresh(),
        };
        self.scopes.last_mut().unwrap().insert(orig, fresh.clone());
        let off = Self::offset(tr);
        self.visited.insert(off);
        self.renames.insert(off, fresh);
    }

    /// A variable read: rename if it resolves to a local, else record global read.
    fn reference(&mut self, tr: &TokenReference) {
        let off = Self::offset(tr);
        self.visited.insert(off);
        let name = Self::text(tr);
        if !self.resolve_local(&name, off) {
            self.record_environment(off, &name);
            self.global_reads.insert(off, name);
        }
    }

    /// A variable write target: rename if local, else record the global as written
    /// (so global-proxy leaves it alone — it may change at runtime).
    fn reference_write(&mut self, tr: &TokenReference) {
        let off = Self::offset(tr);
        self.visited.insert(off);
        let name = Self::text(tr);
        if !self.resolve_local(&name, off) {
            self.record_environment(off, &name);
            self.global_writes.insert(off, name.clone());
            self.globals_written.insert(name);
        }
    }

    /// Assignment/compound target. Only a bare `Name` is a variable write; the
    /// base of `a.b` / `a[i]` is a read (only the field/index is written).
    fn var_write(&mut self, v: &Var) {
        match v {
            Var::Name(tr) => self.reference_write(tr),
            Var::Expression(ve) => {
                self.prefix(ve.prefix());
                for s in ve.suffixes() {
                    self.suffix(s);
                }
            }
            _ => {}
        }
    }

    fn block(&mut self, block: &Block, extra: &[&TokenReference]) {
        self.enter_scope(HashMap::new());
        for tr in extra {
            self.declare(tr);
        }
        self.block_contents(block);
        self.leave_scope();
    }

    fn block_contents(&mut self, block: &Block) {
        for stmt in block.stmts() {
            self.stmt(stmt);
        }
        if let Some(LastStmt::Return(ret)) = block.last_stmt() {
            for expression in ret.returns().iter() {
                self.expr(expression);
            }
        }
    }

    fn function_body(&mut self, body: &FunctionBody) {
        self.function_body_impl(body, false);
    }

    /// Colon-method body: bind the implicit `self` so it resolves as a local
    /// (never global, never renamed — there's no token to rewrite).
    fn function_body_method(&mut self, body: &FunctionBody) {
        self.function_body_impl(body, true);
    }

    fn function_body_impl(&mut self, body: &FunctionBody, is_method: bool) {
        if self.environment.is_some() && luaris_ast::provenance::is_generated_kernel(body) {
            return;
        }
        if is_method {
            let mut s = HashMap::new();
            s.insert("self".to_string(), "self".to_string());
            self.enter_scope(s);
        }
        self.enter_scope(HashMap::new());
        let mut variadic = false;
        for parameter in body.parameters().iter() {
            match parameter {
                Parameter::Name(name) => self.declare(name),
                Parameter::Ellipsis(_) => variadic = true,
                _ => {}
            }
        }
        if variadic && body.parameters().len() == 1 && luaris_ast::provenance::is_reference_bridge(body, "arg") {
            self.scopes.last_mut().unwrap().insert("arg".into(), "arg".into());
        }
        if self.environment.is_none() && luaris_ast::provenance::is_generated_kernel(body) {
            self.scopes.last_mut().unwrap().insert("_ENV".into(), "_ENV".into());
        }
        if let Some(scan) = &mut self.legacy_args {
            let owner = variadic.then(|| function_offset(body));
            if let Some(owner) = owner {
                let binding = self.gen.fresh();
                scan.owners.insert(binding.clone(), owner);
                self.scopes.last_mut().unwrap().insert("arg".into(), binding);
            }
            scan.functions.push(owner);
        }
        self.block_contents(body.block());
        if let Some(scan) = &mut self.legacy_args {
            scan.functions.pop();
        }
        self.leave_scope();
        if is_method {
            self.leave_scope();
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Goto(node) => { self.seen(node.goto_token()); self.seen(node.label_name()); }
            Stmt::Label(node) => self.seen(node.name()),
            Stmt::ConstAssignment(assignment) => {
                for expression in assignment.expressions().iter() {
                    self.expr(expression);
                }
                for name in assignment.names().iter() {
                    self.declare(name);
                }
            }
            Stmt::ConstFunction(function) => {
                self.declare(function.name());
                self.function_body(function.body());
            }
            Stmt::LocalAssignment(la) => {
                for e in la.expressions().iter() {
                    self.expr(e); // RHS resolves in the outer scope
                }
                for name in la.names().iter() {
                    self.declare(name); // then the names become visible
                }
            }
            Stmt::LocalFunction(lf) => {
                self.declare(lf.name()); // visible in its own body (recursion)
                self.function_body(lf.body());
            }
            Stmt::FunctionDeclaration(fd) => {
                // `function a.b.c:d()` — only `a` is a variable; the rest are fields.
                let single = fd.name().names().len() == 1 && fd.name().method_name().is_none();
                let mut names = fd.name().names().iter();
                if let Some(first) = names.next() {
                    if single {
                        self.reference_write(first); // `function foo()` defines/writes foo
                    } else {
                        self.reference(first); // `function a.b()` reads a
                    }
                }
                for seg in names {
                    self.seen(seg);
                }
                if let Some(m) = fd.name().method_name() {
                    self.seen(m);
                    self.function_body_method(fd.body());
                } else {
                    self.function_body(fd.body());
                }
            }
            Stmt::Assignment(a) => {
                for v in a.variables().iter() {
                    self.var_write(v);
                }
                for e in a.expressions().iter() {
                    self.expr(e);
                }
            }
            Stmt::CompoundAssignment(c) => {
                self.var_write(c.lhs());
                self.expr(c.rhs());
            }
            Stmt::FunctionCall(fc) => self.function_call(fc),
            Stmt::Do(d) => self.block(d.block(), &[]),
            Stmt::While(w) => {
                self.expr(w.condition());
                self.block(w.block(), &[]);
            }
            Stmt::Repeat(r) => {
                // `until` sees locals declared in the body → share one scope.
                self.enter_scope(HashMap::new());
                for stmt in r.block().stmts() {
                    self.stmt(stmt);
                }
                if let Some(LastStmt::Return(ret)) = r.block().last_stmt() {
                    for e in ret.returns().iter() {
                        self.expr(e);
                    }
                }
                self.expr(r.until());
                self.leave_scope();
            }
            Stmt::NumericFor(nf) => {
                self.expr(nf.start());
                self.expr(nf.end());
                if let Some(step) = nf.step() {
                    self.expr(step);
                }
                self.block(nf.block(), &[nf.index_variable()]);
            }
            Stmt::GenericFor(gf) => {
                for e in gf.expressions().iter() {
                    self.expr(e);
                }
                let names: Vec<&TokenReference> = gf.names().iter().collect();
                self.block(gf.block(), &names);
            }
            Stmt::If(i) => {
                self.expr(i.condition());
                self.block(i.block(), &[]);
                if let Some(elifs) = i.else_if() {
                    for eif in elifs {
                        self.expr(eif.condition());
                        self.block(eif.block(), &[]);
                    }
                }
                if let Some(eb) = i.else_block() {
                    self.block(eb, &[]);
                }
            }
            // Type declarations / goto / label: no value locals to bind or read.
            _ => {}
        }
    }

    fn var(&mut self, v: &Var) {
        match v {
            Var::Name(tr) => self.reference(tr),
            Var::Expression(ve) => {
                self.prefix(ve.prefix());
                for s in ve.suffixes() {
                    self.suffix(s);
                }
            }
            _ => {}
        }
    }

    fn prefix(&mut self, p: &Prefix) {
        match p {
            Prefix::Name(tr) => self.reference(tr),
            Prefix::Expression(e) => self.expr(e),
            _ => {}
        }
    }

    fn suffix(&mut self, s: &Suffix) {
        match s {
            Suffix::Call(Call::AnonymousCall(args)) => self.function_args(args),
            Suffix::Call(Call::MethodCall(m)) => {
                self.seen(m.name()); // method name is a field, not a variable
                self.function_args(m.args());
            }
            Suffix::Index(Index::Brackets { expression, .. }) => self.expr(expression),
            Suffix::Index(Index::Dot { name, .. }) => self.seen(name),
            _ => {} // TypeInstantiation, other calls
        }
    }

    fn function_call(&mut self, fc: &FunctionCall) {
        self.prefix(fc.prefix());
        for s in fc.suffixes() {
            self.suffix(s);
        }
    }

    fn function_args(&mut self, a: &FunctionArgs) {
        match a {
            FunctionArgs::Parentheses { arguments, .. } => {
                for e in arguments.iter() {
                    self.expr(e);
                }
            }
            FunctionArgs::TableConstructor(tc) => self.table(tc),
            _ => {} // bare string call
        }
    }

    fn table(&mut self, tc: &full_moon::ast::TableConstructor) {
        for f in tc.fields().iter() {
            match f {
                Field::ExpressionKey { key, value, .. } => {
                    self.expr(key);
                    self.expr(value);
                }
                Field::NameKey { key, value, .. } => {
                    self.seen(key); // constructor key is a field name
                    self.expr(value);
                }
                Field::NoKey(e) => self.expr(e),
                _ => {}
            }
        }
    }

    fn expr(&mut self, e: &Expression) {
        match e {
            Expression::Var(v) => self.var(v),
            Expression::BinaryOperator { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            Expression::Parentheses { expression, .. } => self.expr(expression),
            Expression::UnaryOperator { expression, .. } => self.expr(expression),
            Expression::Function(bf) => self.function_body(bf.body()),
            Expression::FunctionCall(fc) => self.function_call(fc),
            Expression::IfExpression(ie) => {
                self.expr(ie.condition());
                self.expr(ie.if_expression());
                if let Some(elifs) = ie.else_if_expressions() {
                    for eif in elifs {
                        self.expr(eif.condition());
                        self.expr(eif.expression());
                    }
                }
                self.expr(ie.else_expression());
            }
            Expression::InterpolatedString(is) => {
                for e in is.expressions() {
                    self.expr(e);
                }
            }
            Expression::TableConstructor(tc) => self.table(tc),
            Expression::TypeAssertion { expression, .. } => self.expr(expression),
            Expression::Symbol(token) if token.is_symbol(Symbol::Ellipsis) => {
                if let Some(scan) = &mut self.legacy_args {
                    if let Some(Some(owner)) = scan.functions.last() {
                        scan.with_dots.insert(*owner);
                    }
                }
            }
            _ => {} // Number, String, and non_exhaustive future variants
        }
    }

    /// Drop any renamed name whose original text also appears in an identifier
    /// token the walk never touched (possible uncovered reference / type-context
    /// use). Guarantees correctness even if the walk has a gap.
    fn enforce_complete_coverage(&mut self, ast: &Ast) {
        // original text -> its assigned fresh names' offsets
        let mut by_text: HashMap<String, Vec<usize>> = HashMap::new();
        // reverse: offset -> original text (recompute from source positions)
        let mut orig_text: HashMap<usize, String> = HashMap::new();
        let mut unsafe_texts: HashSet<String> = HashSet::new();
        for_each_token(ast, |token| {
            if !matches!(token.token_type(), TokenType::Identifier { .. }) {
                return;
            }
            let off = token.start_position().bytes();
            let text = token.to_string();
            if !self.visited.contains(&off) {
                unsafe_texts.insert(text.clone());
            }
            orig_text.insert(off, text);
        });

        for off in self.renames.keys() {
            if let Some(t) = orig_text.get(off) {
                by_text.entry(t.clone()).or_default().push(*off);
            }
        }

        for t in unsafe_texts {
            if let Some(offsets) = by_text.get(&t) {
                for off in offsets {
                    self.renames.remove(off);
                }
            }
        }
    }
}
#[cfg(test)]
mod literal_usage_scope_tests {
    use super::*;
    use luaris_ast::provenance;
    fn expression(source:&str)->Expression {
        let ast=luaris_ast::parse(&format!("return {source}")).unwrap();
        let Some(LastStmt::Return(ret))=ast.nodes().last_stmt()else{panic!()};
        ret.returns().iter().next().unwrap().clone()
    }
    #[test]
    fn native_literal_helpers_exclude_only_exact_local_bindings_and_preserve_free_escapes() {
        for (helper,body,method,retire) in [
            ("F","function(F) F[1]=7 return F(1) end",false,true),
            ("F","function() local F={} F[1]=7 do local function F()return 1 end F()end return F[1] end",false,true),
            ("F","function() local object={F=7} return object.F end",false,true),
            ("F","function() local alias=F return alias(7,2) end",false,false),
            ("F","function() return F(7,2) end",false,false),
            ("F","function() local kept=ORIGIN do local F={} F[1]=7 end return kept end",false,true),
            ("self","function() return self[1] end",true,true),
            ("self","function --[[signature gap]]\n () return self[1] end",true,true),
            ("self","function<T>() return self[1] end",true,true),
            ("F","function<T>(F:T):number return F[1] end",true,true),
        ] {
            let _scope=provenance::build_scope("");
            let Expression::String(token)=expression("'PRIVATE'")else{panic!()};
            let a=provenance::mark_literal_reconstruction(expression(&format!("({helper}(7,3))")),&token,&[helper]);
            let b=provenance::mark_literal_reconstruction(expression(&format!("({helper}(7,2))")),&token,&[helper]);
            let factory=luaris_ast::print(&provenance::mark_literal_factory(luaris_ast::parse("local function factory() return {7,8,9},11,13 end\n").unwrap(),&[provenance::literal_annotation(&b).unwrap()]));
            let body=body.replace("ORIGIN",&a.to_string());
            let native=expression(&body);let Expression::Function(function)=native else{panic!()};
            let input=luaris_ast::parse(&format!("{factory} local folded={b} local native={body} return folded")).unwrap();
            provenance::begin_literal_lowering(input.nodes());
            let mut used=provenance::LiteralUsage::default();used.consume(&b);used.commit();
            native_literal_usage(function.body(),method).commit();
            let output=luaris_ast::print(&provenance::retire_unused_literal_factories(luaris_ast::parse(&format!("{factory} return 0")).unwrap()));
            assert_eq!(!output.contains("return {7,8,9},11,13"),retire,"{body}");
        }
    }
}
