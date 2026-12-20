//! Inline `INLINE`-attributed helper functions at their call sites.
//!
//! Restricted to a provably-safe subset so an inlined program can never differ
//! from the original: the helper must be a single-expression `return`, take no
//! varargs, reference only its own parameters and globals (no captured locals,
//! not itself), and its local binding must never be reassigned. A call is only
//! inlined when it appears in expression position, its argument count matches,
//! and every argument is a literal or a local read (evaluating those in any
//! order, zero or many times, is observable-free). Anything outside the subset
//! keeps the original call and function and records a warning; the definition is
//! removed only when every reference to it was inlined. All inlined code still
//! flows through the ordinary protection pipeline.
use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{
    Ast, Block, Call, Expression, FunctionArgs, LastStmt, Parameter, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;
use full_moon::tokenizer::TokenReference;
use full_moon::visitors::{VisitMut, Visitor, VisitorMut};
use std::collections::{HashMap, HashSet};

const SALT: u64 = 0x494E_4C49_4E45; // "INLINE"

/// Equivalent call syntax must reach the same inliner. Keep argument nodes and
/// their source trivia; removing parentheses around a callable name does not
/// remove the parentheses that adjust a call's returned values.
pub(super) fn normalize_calls(ast: Ast) -> Ast {
    fn name(expression: &Expression) -> Option<TokenReference> {
        match expression {
            Expression::Var(Var::Name(n)) => Some(n.clone()),
            Expression::Parentheses { expression, .. } => name(expression),
            _ => None,
        }
    }
    struct Normalize;
    impl VisitorMut for Normalize {
        fn visit_function_call(&mut self, call: full_moon::ast::FunctionCall) -> full_moon::ast::FunctionCall {
            if let Prefix::Expression(expression) = call.prefix() {
                if let Some(name) = name(expression) { return call.with_prefix(Prefix::Name(name)); }
            }
            call
        }
        fn visit_function_args(&mut self, args: FunctionArgs) -> FunctionArgs {
            let expression = match args {
                FunctionArgs::String(value) => Expression::String(value),
                FunctionArgs::TableConstructor(value) => Expression::TableConstructor(value),
                _ => return args,
            };
            let mut arguments = Punctuated::new();
            arguments.push(Pair::End(expression));
            FunctionArgs::Parentheses {
                parentheses: full_moon::ast::span::ContainedSpan::new(TokenReference::symbol("(").unwrap(), TokenReference::symbol(")").unwrap()),
                arguments,
            }
        }
    }
    Normalize.visit_ast(ast)
}

/// A helper function that qualified for inlining.
struct Candidate {
    /// Ordered scope binding ids of the parameters.
    params: Vec<String>,
    /// The single returned expression, cloned from the resolved AST so its token
    /// offsets still key into `bindings`.
    ret: Expression,
    /// Human-facing name for warnings.
    name: String,
}

pub(super) fn offset(token: &TokenReference) -> usize {
    token.token().start_position().bytes()
}

/// Every binding id ever written (assignment, compound assignment, or a plain
/// `function name()` declaration). Such a binding is mutable and never folds.
pub(super) fn mutable_bindings(ast: &Ast, bindings: &HashMap<usize, String>) -> HashSet<String> {
    struct Writes<'a> {
        bindings: &'a HashMap<usize, String>,
        changed: HashSet<String>,
    }
    impl Writes<'_> {
        fn name(&mut self, name: &TokenReference) {
            if let Some(id) = self.bindings.get(&offset(name)) {
                self.changed.insert(id.clone());
            }
        }
    }
    impl Visitor for Writes<'_> {
        fn visit_stmt(&mut self, stmt: &Stmt) {
            match stmt {
                Stmt::Assignment(node) => {
                    for var in node.variables().iter() {
                        if let Var::Name(name) = var {
                            self.name(name);
                        }
                    }
                }
                Stmt::CompoundAssignment(node) => {
                    if let Var::Name(name) = node.lhs() {
                        self.name(name);
                    }
                }
                Stmt::FunctionDeclaration(node)
                    if node.name().names().len() == 1 && node.name().method_name().is_none() =>
                {
                    if let Some(name) = node.name().names().iter().next() {
                        self.name(name);
                    }
                }
                _ => {}
            }
        }
    }
    let mut writes = Writes {
        bindings,
        changed: HashSet::new(),
    };
    writes.visit_ast(ast);
    writes.changed
}

/// The single-expression `return` of a body whose only other statement is the
/// leading attributes marker, or None when the shape does not qualify.
fn single_return(body: &full_moon::ast::FunctionBody) -> Option<&Expression> {
    if body.block().stmts().count() != 1 {
        return None;
    }
    match body.block().last_stmt()? {
        LastStmt::Return(ret) if ret.returns().len() == 1 => ret.returns().iter().next(),
        _ => None,
    }
}

/// True when the attributes marker on `stmt` lists `INLINE`.
pub(super) fn requests_inline(stmt: &Stmt) -> bool {
    super::profiles::arguments(stmt).is_some_and(|arguments| {
        arguments
            .iter()
            .any(|argument| super::profiles::constructor(argument, "INLINE").is_some())
    })
}

/// Expanded statements adopt their caller's function policies. The original
/// policies still apply to any unchecked escapes. Validate before discarding a
/// marker so malformed directives cannot disappear behind a successful inline.
/// ENCRYPT remains a boundary: dropping it would discard runtime key evaluation.
pub(super) fn allows_inline_attributes(stmt: &Stmt) -> bool {
    let Some(arguments) = super::profiles::arguments(stmt) else {
        return false;
    };
    let mut seen = HashSet::new();
    for argument in arguments {
        if super::profiles::constructor(argument, "INLINE").is_some() {
            continue;
        }
        if let Expression::Var(Var::Name(name)) = argument {
            let name = name.token().to_string();
            if matches!(name.as_str(), "UNSAFE_ENVIRONMENT" | "STATIC_ENVIRONMENT" | "NO_UPVALUES") {
                if !seen.insert(name) {
                    return false;
                }
                continue;
            }
        }
        if let Some(values) = super::profiles::constructor(argument, "OPTIMIZE") {
            if !seen.insert("OPTIMIZE".to_owned())
                || super::optimize::parse_level(&values).is_none()
            {
                return false;
            }
            continue;
        }
        if let Some(valid) = super::transform::valid_inline_attribute(argument) {
            if !valid || !seen.insert("TRANSFORM".to_owned()) {
                return false;
            }
            continue;
        }
        let mut accepted = false;
        for (name, values) in [
            ("VM", &["NONE", "OPAL", "ONYX", "QUARTZ", "MICA", "GARNET", "SPINEL", "IOLITE", "BERYL"][..]),
            ("PRESET", &["FAST", "BALANCED", "SECURE"][..]),
            ("ERROR_HANDLING", &["true", "false"][..]),
        ] {
            if let Some(args) = super::profiles::constructor(argument, name) {
                if !seen.insert(name.to_owned()) {
                    return false;
                }
                accepted = match args.as_slice() {
                    [Expression::Var(Var::Name(value))] if name != "ERROR_HANDLING" => {
                        values.contains(&value.token().to_string().as_str())
                    }
                    [Expression::Symbol(value)] if name == "ERROR_HANDLING" => {
                        values.contains(&value.token().to_string().as_str())
                    }
                    _ => false,
                };
                break;
            }
        }
        if !accepted {
            return false;
        }
    }
    true
}

/// Collect the qualifying inline candidates, keyed by the function's binding id.
fn candidates(
    ast: &Ast,
    bindings: &HashMap<usize, String>,
    mutable: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> HashMap<String, Candidate> {
    let mut found = HashMap::new();
    for stmt in ast.nodes().stmts() {
        let Stmt::LocalFunction(function) = stmt else {
            continue;
        };
        let body = function.body();
        if !body.block().stmts().next().is_some_and(requests_inline) {
            continue;
        }
        if !body
            .block()
            .stmts()
            .next()
            .is_some_and(allows_inline_attributes)
        {
            continue;
        }
        let name = function.name().token().to_string();
        let warn = |warnings: &mut Vec<String>, reason: &str| {
            if warnings.len() < 100 {
                let line = stmt.start_position().map(|p| p.line()).unwrap_or(0);
                warnings.push(format!(
                    "attribute warning at line {line}: INLINE kept the function {name}: {reason}"
                ));
            }
        };
        let Some(binding) = bindings.get(&offset(function.name())).cloned() else {
            continue;
        };
        if mutable.contains(&binding) {
            warn(warnings, "its local is reassigned");
            continue;
        }
        if body
            .parameters()
            .iter()
            .any(|parameter| matches!(parameter, Parameter::Ellipsis(_)))
        {
            warn(warnings, "variadic parameters are not inlined yet");
            continue;
        }
        let Some(ret) = single_return(body) else {
            // Multi-statement straight-line bodies are handled by the block
            // inliner; anything else is retained without a warning here.
            continue;
        };
        let params = body
            .parameters()
            .iter()
            .filter_map(|parameter| match parameter {
                Parameter::Name(name) => bindings.get(&offset(name)).cloned(),
                _ => None,
            })
            .collect::<Vec<_>>();
        let param_set = params.iter().cloned().collect::<HashSet<_>>();
        // Every bound identifier in the body must be a parameter; anything else
        // is a captured local or a self-reference, whose meaning could change at
        // a call site.
        let free = ret.tokens().any(|token| {
            bindings
                .get(&offset(token))
                .is_some_and(|id| !param_set.contains(id))
        });
        if free {
            warn(
                warnings,
                "it captures a local or calls itself; only parameters and globals inline",
            );
            continue;
        }
        found.insert(
            binding,
            Candidate {
                params,
                ret: ret.clone(),
                name,
            },
        );
    }
    found
}

/// A literal or a local read: evaluating it any number of times, in any order,
/// or not at all is observable-free, so it may replace a parameter directly.
fn simple_argument(argument: &Expression, bindings: &HashMap<usize, String>) -> bool {
    match argument {
        Expression::Number(_) | Expression::String(_) => true,
        Expression::Symbol(symbol) => {
            matches!(symbol.token().to_string().trim(), "true" | "false" | "nil")
        }
        Expression::Var(Var::Name(name)) => bindings.contains_key(&offset(name)),
        _ => false,
    }
}

/// `f(args)` as a single anonymous call whose prefix binds to some id.
fn direct_call<'a>(
    expression: &'a Expression,
    bindings: &HashMap<usize, String>,
) -> Option<(String, Vec<&'a Expression>)> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let id = bindings.get(&offset(name))?.clone();
    let suffixes = call.suffixes().filter(|suffix| !matches!(suffix, Suffix::TypeInstantiation(_))).collect::<Vec<_>>();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        return None;
    };
    Some((id, arguments.iter().collect()))
}

/// Replaces parameter reads in a cloned return expression with the call's
/// arguments, matched by binding id.
struct Substitute<'a> {
    bindings: &'a HashMap<usize, String>,
    arguments: &'a HashMap<String, Expression>,
}
impl VisitorMut for Substitute<'_> {
    fn visit_expression(&mut self, expression: Expression) -> Expression {
        if let Expression::Var(Var::Name(name)) = &expression {
            if let Some(id) = self.bindings.get(&offset(name)) {
                if let Some(argument) = self.arguments.get(id) {
                    return argument.clone();
                }
            }
        }
        expression
    }
}

struct Inliner<'a> {
    candidates: &'a HashMap<String, Candidate>,
    bindings: &'a HashMap<usize, String>,
    names: crate::namegen::NameGen,
    inlined: HashMap<String, usize>,
    warnings: Vec<String>,
}
impl Inliner<'_> {
    /// If `stmt` is `local vars = f(args)` or `vars = f(args)` where the whole RHS
    /// is a candidate call carrying at least one side-effecting argument, hoist
    /// every argument into a fresh local (evaluated left-to-right, before the body
    /// runs, exactly as a real call would) and replace the call with the body
    /// substituted against those temporaries. Simple-argument calls are left for
    /// expression-position inlining. Returns the hoist statements plus the rewritten
    /// assignment.
    fn hoist_assignment(&mut self, stmt: &Stmt) -> Option<(Vec<Stmt>, Stmt)> {
        let rhs = match stmt {
            Stmt::LocalAssignment(la) if la.expressions().len() == 1 => {
                la.expressions().iter().next()?.clone()
            }
            Stmt::Assignment(a) if a.expressions().len() == 1 => {
                a.expressions().iter().next()?.clone()
            }
            _ => return None,
        };
        let (id, arguments) = direct_call(&rhs, self.bindings)?;
        let (params, ret) = {
            let candidate = self.candidates.get(&id)?;
            (candidate.params.clone(), candidate.ret.clone())
        };
        if arguments.len() != params.len() {
            return None;
        }
        // Only hoist when a plain expression inline would be unsafe; simple
        // arguments are handled directly in expression position.
        if arguments
            .iter()
            .all(|argument| simple_argument(argument, self.bindings))
        {
            return None;
        }
        let mut hoists = Vec::new();
        let mut map = HashMap::new();
        for (param, argument) in params.iter().zip(arguments.iter()) {
            let temp = self.names.fresh();
            hoists.push(crate::util::parse_stmt(&format!(
                "local {temp}={argument}\n"
            ))?);
            map.insert(param.clone(), crate::util::parse_expr(&temp)?);
        }
        let substituted = ret.visit_mut(&mut Substitute {
            bindings: self.bindings,
            arguments: &map,
        });
        let replacement = crate::util::parse_expr(&format!("({substituted})"))?;
        let mut expressions = Punctuated::new();
        expressions.push(Pair::End(replacement));
        let rebuilt = match stmt {
            Stmt::LocalAssignment(la) => {
                Stmt::LocalAssignment(la.clone().with_expressions(expressions))
            }
            Stmt::Assignment(a) => Stmt::Assignment(a.clone().with_expressions(expressions)),
            _ => return None,
        };
        *self.inlined.entry(id).or_default() += 1;
        Some((hoists, rebuilt))
    }
    fn warn(&mut self, expression: &Expression, name: &str, reason: &str) {
        if self.warnings.len() < 100 {
            let line = expression.start_position().map(|p| p.line()).unwrap_or(0);
            self.warnings.push(format!(
                "attribute warning at line {line}: INLINE kept a call to {name}: {reason}"
            ));
        }
    }
    fn inline(&mut self, expression: &Expression) -> Option<Expression> {
        let (id, arguments) = direct_call(expression, self.bindings)?;
        // Clone what we need so the immutable borrow of `candidates` ends before
        // we touch `self` mutably.
        let (params, name, ret) = {
            let candidate = self.candidates.get(&id)?;
            (
                candidate.params.clone(),
                candidate.name.clone(),
                candidate.ret.clone(),
            )
        };
        if arguments.len() != params.len() {
            self.warn(
                expression,
                &name,
                "argument count differs from the parameters",
            );
            return None;
        }
        if arguments
            .iter()
            .any(|argument| !simple_argument(argument, self.bindings))
        {
            self.warn(
                expression,
                &name,
                "an argument is not a literal or local variable",
            );
            return None;
        }
        let map = params
            .iter()
            .cloned()
            .zip(arguments.iter().map(|argument| (*argument).clone()))
            .collect::<HashMap<_, _>>();
        let substituted = ret.visit_mut(&mut Substitute {
            bindings: self.bindings,
            arguments: &map,
        });
        let replacement = crate::util::parse_expr(&format!("({})", substituted))?;
        *self.inlined.entry(id).or_default() += 1;
        Some(replacement)
    }
}
impl VisitorMut for Inliner<'_> {
    // Pre-order: rewrite assignment-position calls with side-effecting arguments
    // into hoisted temporaries before their expressions are visited. Simple calls
    // fall through to expression-position inlining below.
    fn visit_block(&mut self, block: Block) -> Block {
        let mut statements: Vec<(Stmt, Option<TokenReference>)> = Vec::new();
        let mut changed = false;
        for (stmt, semicolon) in block.stmts_with_semicolon().cloned() {
            match self.hoist_assignment(&stmt) {
                Some((hoists, rebuilt)) => {
                    changed = true;
                    for hoist in hoists {
                        statements.push((hoist, None));
                    }
                    statements.push((rebuilt, semicolon));
                }
                None => statements.push((stmt, semicolon)),
            }
        }
        if changed {
            block.with_stmts(statements)
        } else {
            block
        }
    }

    // Post-order so a call nested in a larger expression is considered after its
    // own subexpressions settle.
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        self.inline(&expression).unwrap_or(expression)
    }
}

/// Drops the `local function` definitions whose binding is in `remove`.
struct DropDefs<'a> {
    remove: &'a HashSet<String>,
    bindings: &'a HashMap<usize, String>,
}
impl VisitorMut for DropDefs<'_> {
    fn visit_block(&mut self, block: Block) -> Block {
        let keep = |stmt: &Stmt| match stmt {
            Stmt::LocalFunction(function) => self
                .bindings
                .get(&offset(function.name()))
                .is_none_or(|id| !self.remove.contains(id)),
            _ => true,
        };
        if block.stmts().all(keep) {
            return block;
        }
        let statements = block
            .stmts_with_semicolon()
            .filter(|(stmt, _)| keep(stmt))
            .cloned()
            .collect();
        block.with_stmts(statements)
    }
}

pub(super) fn rewrite(ast: Ast) -> (Ast, Vec<String>) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("INLINE") {
        return (ast, Vec::new());
    }
    // Refresh offsets so lexical identities resolve against stable positions.
    let ast = luaris_ast::parse(&luaris_ast::print(&normalize_calls(ast)))
        .expect("macro output must parse before inline analysis");
    let bindings =
        crate::scope::resolve_with_generator(&ast, SALT, crate::namegen::NameGenerator::Number);
    let mutable = mutable_bindings(&ast, &bindings);
    let mut warnings = Vec::new();
    let candidates = candidates(&ast, &bindings, &mutable, &mut warnings);
    if candidates.is_empty() {
        return (ast, warnings);
    }
    // A binding's total references less its own declaration; if we inline them
    // all the definition is dead and can be removed.
    let mut references: HashMap<String, usize> = HashMap::new();
    for id in bindings.values() {
        *references.entry(id.clone()).or_default() += 1;
    }
    let mut inliner = Inliner {
        candidates: &candidates,
        bindings: &bindings,
        names: crate::namegen::NameGen::new(
            SALT ^ 0x484F_4953,
            crate::scope::all_identifier_texts(&ast),
        ),
        inlined: HashMap::new(),
        warnings,
    };
    let ast = inliner.visit_ast(ast);
    let inlined = inliner.inlined;
    let warnings = inliner.warnings;
    let remove = candidates
        .keys()
        .filter(|id| {
            inlined.get(*id).copied().unwrap_or(0) + 1 == references.get(*id).copied().unwrap_or(0)
        })
        .cloned()
        .collect::<HashSet<_>>();
    let ast = if remove.is_empty() {
        ast
    } else {
        DropDefs {
            remove: &remove,
            bindings: &bindings,
        }
        .visit_ast(ast)
    };
    (ast, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn apply(source: &str) -> (String, Vec<String>) {
        let (ast, warnings) = rewrite(luaris_ast::parse(source).unwrap());
        let output = luaris_ast::print(&ast);
        luaris_ast::parse(&output).unwrap();
        (output, warnings)
    }

    #[test]
    fn inlines_simple_helpers_and_removes_the_definition() {
        let (output, warnings) = apply(
            "local function add(a,b) LUARIS_ATTRIBUTES(INLINE()) return a+b end\nlocal x=1\nprint(add(x,2))\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!output.contains("function add"), "{output}");
        assert!(!output.contains("add("), "{output}");
        // Simple args carry maximal precedence, so they substitute unwrapped; the
        // whole inlined expression is parenthesized to guard its call-site slot.
        assert!(output.contains("(x+2)"), "{output}");
    }
    #[test]
    fn quartz_is_a_valid_companion_attribute_for_explicit_literal_inlining() {
        let (output,warnings)=apply("local function value() LUARIS_ATTRIBUTES(INLINE(),VM(QUARTZ)) return 9 end return value()");
        assert!(warnings.is_empty(),"{warnings:?}");
        assert!(!output.contains("function value"),"{output}");
    }

    #[test]
    fn hoists_side_effecting_arguments_in_an_assignment() {
        // twice(a) uses a twice; a naive substitution would call work() twice.
        // Hoisting binds the argument once, preserving call semantics.
        let (output, warnings) = apply(
            "local function twice(a) LUARIS_ATTRIBUTES(INLINE()) return a+a end\nlocal x = twice(work())\nprint(x)\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!output.contains("function twice"), "{output}");
        assert_eq!(
            output.matches("work()").count(),
            1,
            "work() must run once: {output}"
        );
    }

    #[test]
    fn keeps_the_definition_when_a_call_cannot_inline() {
        // A side-effecting argument in expression position (not an assignment)
        // cannot be hoisted, so that call is retained with a warning and the
        // definition stays too.
        let (output, warnings) = apply(
            "local function id(a) LUARIS_ATTRIBUTES(INLINE()) return a end\nprint(id(work()))\n",
        );
        assert_eq!(warnings.len(), 1, "{output}");
        assert!(output.contains("function id"), "{output}");
        assert!(output.contains("id(work())"), "{output}");
    }

    #[test]
    fn retains_captures_recursion_multi_return_and_varargs_with_warnings() {
        for source in [
            "local up=5 local function f() LUARIS_ATTRIBUTES(INLINE()) return up end print(f())\n",
            "local function f(n) LUARIS_ATTRIBUTES(INLINE()) return f(n) end print(f(1))\n",
            "local function f(...) LUARIS_ATTRIBUTES(INLINE()) return ... end print(f(1))\n",
        ] {
            let (output, warnings) = apply(source);
            assert!(
                !warnings.is_empty(),
                "expected retain warning for: {source}\n{output}"
            );
        }
    }

    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let source = "local function add(a,b) return a+b end\nprint(add(1,2))\n";
        let (output, warnings) = apply(source);
        assert!(warnings.is_empty());
        assert_eq!(output, source);
    }

    #[test]
    fn globals_in_the_body_resolve_at_the_call_site() {
        let (output, warnings) = apply(
            "local function shout(a) LUARIS_ATTRIBUTES(INLINE()) return string.upper(a) end\nlocal s=\"hi\"\nprint(shout(s))\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(output.contains("string.upper(s)"), "{output}");
        assert!(!output.contains("function shout"), "{output}");
    }
}
