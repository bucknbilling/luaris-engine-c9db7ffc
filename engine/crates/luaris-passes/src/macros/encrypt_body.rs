//! Per-function body encryption for `LUARIS_ATTRIBUTES(ENCRYPT(key, expr))`
//! (Luraph's `LPH_ENCFUNC` model): the function's *logic* is absent from the
//! artifact and only reconstructable when `expr == key` at runtime.
//!
//! This module is the *extractor*. It finds each eligible function marked with
//! `ENCRYPT(key, expr)` and rewrites its definition site to a placeholder
//! identifier, returning the standalone program that produces the function for
//! the engine to protect (virtualize) and seal. The engine replaces the
//! placeholder with `<target> = (load or loadstring)(LUARIS_ENCSTR-sealed
//! program)()`, so the sealed, *virtualized* body is the only trace; a wrong
//! runtime `expr` decodes to garbage, `load` returns nil, and the site fails
//! closed. `load`/`loadstring` must exist at runtime (same dependency as VM
//! Compression / LPH_ENCFUNC).
//!
//! Shapes handled: `local function f`, `local f = function`, `function f`,
//! `function t.a.b`, and `function t:m` (methods gain an explicit `self`).
//! Recursion of a simple-named function is supported by emitting the program as
//! a self-contained `local function f ... end return f`, so the self-reference
//! resolves inside the loaded chunk.
//!
//! Eligibility (capture-free, so a freshly `load`ed chunk behaves identically):
//! the body may not reference an enclosing *local* (an upvalue) — a renamed
//! binding may not straddle the retained program's byte span (the marker span and
//! a recursive self-name are excluded). Globals (including global function names
//! and global tables) are fine. Functions that capture a local fall through to
//! the constant-sealing `encrypt` pass with a warning.
use full_moon::ast::{Ast, Block, Expression, FunctionBody, Stmt};
use full_moon::node::Node;
use full_moon::visitors::VisitorMut;
use std::collections::HashMap;

const SEED: u64 = 0x454E_4342_4F44_59; // "ENCBODY"

/// One extracted function: its placeholder identifier, the standalone program to
/// protect + seal, the runtime `(key, expr)` binding, and `call_args` — the
/// upvalue values passed into the sealed factory at the call site (empty when the
/// function captures nothing).
pub struct EncFn {
    pub placeholder: String,
    pub program: String,
    pub key: String,
    pub expr: String,
    pub call_args: String,
}

pub struct Extracted {
    pub source: String,
    pub functions: Vec<EncFn>,
    pub warnings: Vec<String>,
}

/// The `(keyText, exprText)` of an `ENCRYPT` marker whose key is a valid form.
fn marker_spec(body: &FunctionBody) -> Option<(String, String)> {
    let first = body.block().stmts().next()?;
    let arguments = super::profiles::arguments(first)?;
    for argument in arguments {
        if let Some(values) = super::profiles::constructor(argument, "ENCRYPT") {
            return match values.as_slice() {
                [key, expr] if super::parse_key_spec(key).is_some() => Some((
                    key.to_string().trim().to_owned(),
                    expr.to_string().trim().to_owned(),
                )),
                _ => None,
            };
        }
    }
    None
}

/// Remove only ENCRYPT: co-listed VM/optimization/error policies must reach the
/// independently compiled program instead of silently reverting to defaults.
/// rendered as `(params) <rest> end` (with an explicit `self` first parameter for
/// a method).
fn stripped_body(body: &FunctionBody, is_method: bool) -> String {
    let mut rest: Vec<_> = body.block().stmts_with_semicolon().skip(1).cloned().collect();
    let attributes = body.block().stmts().next().and_then(super::profiles::arguments)
        .unwrap_or_default().into_iter()
        .filter(|argument| super::profiles::constructor(argument, "ENCRYPT").is_none())
        .map(ToString::to_string).collect::<Vec<_>>();
    if !attributes.is_empty() {
        rest.insert(0, (crate::util::parse_stmt(&format!("LUARIS_ATTRIBUTES({})\n", attributes.join(",")))
            .expect("retained encryption attributes must parse"), None));
    }
    let stripped = body.clone().with_block(body.block().clone().with_stmts(rest));
    let stripped = if is_method {
        crate::method_proxy::explicit_self(&stripped)
    } else {
        stripped
    };
    stripped.to_string()
}

struct Extractor {
    renames: HashMap<usize, String>,
    name_offsets: HashMap<String, Vec<usize>>,
    /// Original identifier text at each token offset (for rebuilding capture names).
    orig: HashMap<usize, String>,
    /// Renamed names that are ever the target of an assignment (mutated).
    assigned: std::collections::HashSet<String>,
    functions: Vec<EncFn>,
    warnings: Vec<String>,
}

impl Extractor {
    /// The upvalues a function captures, as ordered original names, or `None` when
    /// the function is ineligible for body encryption. A name is a captured
    /// upvalue when it is used in the retained body but bound outside it; such a
    /// capture is only safe to pass by value when it is never reassigned anywhere
    /// (contents-mutation of a table is fine — the reference is shared) and is
    /// declared before the function (its value is fixed by the call site). Any
    /// capture that fails those tests makes the whole function ineligible. The
    /// marker span and an optional recursive self-name are excluded.
    fn captures(
        &self,
        start: usize,
        end: usize,
        m_start: usize,
        m_end: usize,
        exclude: Option<&str>,
    ) -> Option<Vec<String>> {
        let mut renamed = Vec::new();
        for (name, offsets) in &self.name_offsets {
            if Some(name.as_str()) == exclude {
                continue;
            }
            let in_retained = offsets
                .iter()
                .any(|&o| o >= start && o < end && !(o >= m_start && o < m_end));
            if !in_retained {
                continue;
            }
            let min_outside = offsets.iter().filter(|&&o| o < start || o >= end).min().copied();
            let Some(min_outside) = min_outside else {
                continue; // fully inside the function: a local/param, not a capture
            };
            // A captured upvalue: only pass-by-value-safe when read-only and
            // declared before the function.
            if self.assigned.contains(name) || min_outside >= start {
                return None;
            }
            renamed.push(name.clone());
        }
        let mut caps: Vec<String> = renamed
            .iter()
            .map(|name| {
                let offset = self.name_offsets[name].iter().min().copied().unwrap();
                self.orig.get(&offset).cloned().unwrap_or_else(|| name.clone())
            })
            .collect();
        caps.sort();
        caps.dedup();
        Some(caps)
    }
}

impl Extractor {
    /// Build the placeholder replacement for one eligible function, or `None` to
    /// leave it (recording a warning) for the constant-sealing pass.
    ///
    /// `target` is the assignment LHS (`local f`, `f`, `t.a.b`, `t.m`);
    /// `recursion_name` (with `self_offset`) makes the program a self-contained
    /// `local function <name> ... end return <name>` so recursion resolves inside
    /// the loaded chunk.
    /// Seal one eligible function into an `EncFn` and return its placeholder
    /// identifier (which the caller places in statement or expression position),
    /// or `None` when the function is ineligible (a warning is recorded).
    fn seal(
        &mut self,
        body: &FunctionBody,
        recursion_name: Option<&str>,
        self_offset: Option<usize>,
        is_method: bool,
        label: &str,
    ) -> Option<String> {
        let (key, expr) = marker_spec(body)?;
        if body.block().stmts().next().and_then(|marker| super::attributes::checked(marker, "INLINE")) == Some(true) {
            super::reject_macro("INLINE() cannot cross an ENCRYPT function boundary: runtime key evaluation and the encrypted callable must be retained. Use INLINE(false) to permit the encrypted callable.");
        }
        let (start, end) = body.range().map(|(s, e)| (s.bytes(), e.bytes()))?;
        let (m_start, m_end) = body
            .block()
            .stmts()
            .next()
            .and_then(|s| s.range())
            .map(|(s, e)| (s.bytes(), e.bytes()))?;
        let exclude = self_offset.and_then(|offset| self.renames.get(&offset)).cloned();
        let Some(caps) = self.captures(start, end, m_start, m_end, exclude.as_deref()) else {
            if self.warnings.len() < 100 {
                self.warnings.push(format!(
                    "attribute warning: ENCRYPT on {label} captures a mutable or forward-declared upvalue; the body is not encrypted, only its constants are sealed"
                ));
            }
            return None;
        };
        let stripped = stripped_body(body, is_method);
        // The core program returns the function; recursion uses a self-contained
        // `local function name ... return name` so the self-reference resolves in
        // the loaded chunk.
        let inner = match recursion_name {
            Some(name) => format!("local function {name}{stripped} return {name}"),
            None => format!("return function{stripped}"),
        };
        let (program, call_args) = if caps.is_empty() {
            (inner, String::new())
        } else {
            // Read-only upvalues are passed by value into a factory: the loaded
            // chunk returns `function(<caps>) <inner> end`, and the call site
            // applies it to the current upvalue values.
            let params = caps.join(", ");
            (format!("return function({params}) {inner} end"), format!("({params})"))
        };
        let placeholder = format!("__LUARIS_ENCBODY_{}__", self.functions.len());
        self.functions.push(EncFn {
            placeholder: placeholder.clone(),
            program,
            key,
            expr,
            call_args,
        });
        Some(placeholder)
    }

    /// Match a named statement shape (`local function`, `function f/t.a.b/t:m`) and
    /// return its placeholder statement. `local x = function` and every other
    /// anonymous function are handled in expression position (`visit_expression`).
    fn extract_stmt(&mut self, stmt: &Stmt) -> Option<Stmt> {
        let (placeholder, target) = match stmt {
            // local function f(...) ... end
            Stmt::LocalFunction(lf) => {
                if lf.body().block().stmts().next().is_none() {
                    return None;
                }
                let name = lf.name().token().to_string();
                let offset = lf.name().token().start_position().bytes();
                let ph = self.seal(lf.body(), Some(&name), Some(offset), false, &format!("'{name}'"))?;
                (ph, format!("local {name}"))
            }
            // function f(...) end / function t.a.b(...) end / function t:m(...) end
            Stmt::FunctionDeclaration(fd) => {
                if fd.attributes().next().is_some() {
                    return None; // Luau function attributes cannot move to an assignment.
                }
                let segments: Vec<(String, usize)> = fd
                    .name()
                    .names()
                    .iter()
                    .map(|name| (name.token().to_string(), name.token().start_position().bytes()))
                    .collect();
                let method = fd.name().method_name().map(|m| m.token().to_string());
                if segments.is_empty() {
                    return None;
                }
                if segments.len() == 1 && method.is_none() {
                    let (name, offset) = &segments[0];
                    let ph = self.seal(fd.body(), Some(name), Some(*offset), false, &format!("'{name}'"))?;
                    (ph, name.clone())
                } else {
                    let mut target = segments
                        .iter()
                        .map(|(seg, _)| seg.clone())
                        .collect::<Vec<_>>()
                        .join(".");
                    if let Some(method) = &method {
                        target.push('.');
                        target.push_str(method);
                    }
                    let ph = self.seal(fd.body(), None, None, method.is_some(), &format!("'{target}'"))?;
                    (ph, target)
                }
            }
            _ => return None,
        };
        crate::util::parse_stmt(&format!("{target} = {placeholder}\n"))
    }
}

impl VisitorMut for Extractor {
    // Pre-order: replacing an anonymous function with a placeholder before descent
    // moves its body (and any nested ENCRYPT functions) into the sealed program
    // string, so nested functions are not separately extracted (they degrade to
    // constant-sealing inside the protected sub-program).
    fn visit_expression(&mut self, expression: Expression) -> Expression {
        if let Expression::Function(bf) = &expression {
            if bf.body().block().stmts().next().is_some() {
                if let Some(placeholder) = self.seal(bf.body(), None, None, false, "an anonymous function") {
                    if let Some(replacement) = crate::util::parse_expr(&placeholder) {
                        return replacement;
                    }
                }
            }
        }
        expression
    }

    fn visit_block(&mut self, block: Block) -> Block {
        let mut changed = false;
        let stmts = block
            .stmts_with_semicolon()
            .cloned()
            .map(|(stmt, semi)| {
                if let Some(replacement) = self.extract_stmt(&stmt) {
                    changed = true;
                    return (replacement, semi);
                }
                (stmt, semi)
            })
            .collect();
        if changed {
            block.with_stmts(stmts)
        } else {
            block
        }
    }
}

/// The set of renamed local names that are ever the target of an assignment
/// (plain `x = ...` or compound `x += ...`). Table-field assignments (`t.x = ...`)
/// are contents-mutation, not a rebind of the local, so they are ignored.
fn assigned_names(
    ast: &Ast,
    renames: &HashMap<usize, String>,
) -> std::collections::HashSet<String> {
    use full_moon::ast::Var;
    use full_moon::visitors::Visitor;
    struct Collect<'a> {
        renames: &'a HashMap<usize, String>,
        assigned: std::collections::HashSet<String>,
    }
    impl Collect<'_> {
        fn note(&mut self, var: &Var) {
            if let Var::Name(token) = var {
                if let Some(name) = self.renames.get(&token.token().start_position().bytes()) {
                    self.assigned.insert(name.clone());
                }
            }
        }
    }
    impl Visitor for Collect<'_> {
        fn visit_stmt(&mut self, stmt: &full_moon::ast::Stmt) {
            match stmt {
                full_moon::ast::Stmt::Assignment(node) => {
                    for var in node.variables() {
                        self.note(var);
                    }
                }
                full_moon::ast::Stmt::CompoundAssignment(node) => self.note(node.lhs()),
                _ => {}
            }
        }
    }
    let mut collect = Collect {
        renames,
        assigned: std::collections::HashSet::new(),
    };
    collect.visit_ast(ast);
    collect.assigned
}

/// Box mutable locals that ENCRYPT'd functions capture, so a by-value factory can
/// still share their mutations. A mutable capture `u` (a single-name `local u`
/// declaration) is rewritten across the whole program into a one-cell table:
/// `local u = {init}`, every read `u` -> `u[1]`, every write `u = v` -> `u[1] = v`.
/// The box variable itself is then never reassigned (read-only), so the factory
/// passes it by value (a shared reference) and both sides see `u[1]` updates.
/// Returns the boxed source, or `None` when there is nothing safe to box.
///
/// Conservative: only single-name `local` declarations are boxable, and only when
/// the scope resolver gives the name complete offset coverage (so every
/// occurrence is rewritten). Anything else keeps the constant-sealing fallback.
/// How a boxable binding is turned into a one-cell table.
enum BoxShape {
    /// A `local u [= init]` declaration: wrap its initializer (or add `= {}`).
    WrapInit(Option<(usize, usize)>),
    /// A parameter / for-loop variable: insert `local u = {u}` at this body offset.
    Shadow(usize),
}

fn box_mutable_captures(source: &str) -> Option<String> {
    use full_moon::visitors::Visitor;
    let ast = luaris_ast::parse(source).ok()?;
    let renames = crate::scope::resolve(&ast, SEED);
    let mut name_offsets: HashMap<String, Vec<usize>> = HashMap::new();
    for (offset, name) in &renames {
        name_offsets.entry(name.clone()).or_default().push(*offset);
    }
    let assigned = assigned_names(&ast, &renames);

    // ENCRYPT'd function body spans (start, end, marker start, marker end).
    struct Spans<'a> {
        renames: &'a HashMap<usize, String>,
        spans: Vec<(usize, usize, usize, usize)>,
    }
    impl Visitor for Spans<'_> {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            if marker_spec(body).is_none() {
                return;
            }
            let Some((s, e)) = body.range().map(|(s, e)| (s.bytes(), e.bytes())) else {
                return;
            };
            let Some((ms, me)) = body
                .block()
                .stmts()
                .next()
                .and_then(|st| st.range())
                .map(|(s, e)| (s.bytes(), e.bytes()))
            else {
                return;
            };
            let _ = self.renames;
            self.spans.push((s, e, ms, me));
        }
    }
    let mut spans = Spans { renames: &renames, spans: Vec::new() };
    spans.visit_ast(&ast);
    if spans.spans.is_empty() {
        return None;
    }

    // `local` declarations. A single-name `local u [= init]` boxes by wrapping its
    // initializer (`decls`, renamed name -> (name offset, optional init span)). A
    // multi-name `local a, b = ...` boxes each name by shadow insertion right after
    // the declaration statement (`multi`, renamed name -> (name offset, insert
    // offset)), since positional init-wrapping is unreliable with multi-returns.
    struct Decls<'a> {
        renames: &'a HashMap<usize, String>,
        decls: HashMap<String, (usize, Option<(usize, usize)>)>,
        multi: HashMap<String, (usize, usize)>,
    }
    impl Visitor for Decls<'_> {
        fn visit_local_assignment(&mut self, node: &full_moon::ast::LocalAssignment) {
            if node.names().len() == 1 {
                let name_token = node.names().iter().next().unwrap();
                let offset = name_token.token().start_position().bytes();
                let Some(renamed) = self.renames.get(&offset) else {
                    return;
                };
                if node.expressions().len() > 1 {
                    return; // `local u = a, b` is unusual; skip.
                }
                let init = node
                    .expressions()
                    .iter()
                    .next()
                    .and_then(|e| e.range())
                    .map(|(s, e)| (s.bytes(), e.bytes()));
                self.decls.insert(renamed.clone(), (offset, init));
                return;
            }
            // Multi-name: insert a shadowing box after the whole statement.
            let Some(insert) = node.range().map(|(_, e)| e.bytes()) else {
                return;
            };
            for name_token in node.names() {
                let offset = name_token.token().start_position().bytes();
                if let Some(renamed) = self.renames.get(&offset) {
                    self.multi.entry(renamed.clone()).or_insert((offset, insert));
                }
            }
        }
    }
    let mut decls_visitor = Decls { renames: &renames, decls: HashMap::new(), multi: HashMap::new() };
    decls_visitor.visit_ast(&ast);
    let decls = decls_visitor.decls;
    let multi_shadows = decls_visitor.multi;

    // Function parameters and for-loop variables: renamed name -> (binding offset,
    // byte offset of the first statement of the enclosing body). These have no
    // `local` declaration to wrap, so they are boxed by inserting a shadowing
    // `local name = {name}` at the body start and rewriting the body's uses.
    struct Shadows<'a> {
        renames: &'a HashMap<usize, String>,
        shadows: HashMap<String, (usize, usize)>,
    }
    impl Shadows<'_> {
        fn record(&mut self, token: &full_moon::tokenizer::TokenReference, block: &Block) {
            let Some(first) = block.stmts().next() else {
                return; // empty body: nothing captures the binding
            };
            let Some((insert, _)) = first.range().map(|(s, e)| (s.bytes(), e.bytes())) else {
                return;
            };
            let offset = token.token().start_position().bytes();
            if let Some(renamed) = self.renames.get(&offset) {
                self.shadows.entry(renamed.clone()).or_insert((offset, insert));
            }
        }
    }
    impl Visitor for Shadows<'_> {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            for parameter in body.parameters() {
                if let full_moon::ast::Parameter::Name(token) = parameter {
                    self.record(token, body.block());
                }
            }
        }
        fn visit_numeric_for(&mut self, node: &full_moon::ast::NumericFor) {
            self.record(node.index_variable(), node.block());
        }
        fn visit_generic_for(&mut self, node: &full_moon::ast::GenericFor) {
            for name in node.names() {
                self.record(name, node.block());
            }
        }
    }
    let mut shadows_visitor = Shadows { renames: &renames, shadows: HashMap::new() };
    shadows_visitor.visit_ast(&ast);
    let mut shadows = shadows_visitor.shadows;
    // Multi-name local declarations box via shadow insertion too.
    for (name, entry) in multi_shadows {
        shadows.entry(name).or_insert(entry);
    }

    // A boxable name: mutable, has a boxable binding (single-name local, parameter
    // or for-loop variable), and captured by some ENCRYPT'd function (used in the
    // retained body, bound outside it).
    let mut boxable: Vec<String> = Vec::new();
    for (name, offsets) in &name_offsets {
        if !assigned.contains(name) || !(decls.contains_key(name) || shadows.contains_key(name)) {
            continue;
        }
        let captured = spans.spans.iter().any(|&(s, e, ms, me)| {
            let inside = offsets.iter().any(|&o| o >= s && o < e && !(o >= ms && o < me));
            let outside = offsets.iter().any(|&o| o < s || o >= e);
            inside && outside
        });
        if captured {
            boxable.push(name.clone());
        }
    }
    if boxable.is_empty() {
        return None;
    }

    // Build byte-offset edits (applied high-to-low so earlier offsets stay valid).
    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    for name in &boxable {
        // Prefer the local-declaration form; otherwise box a parameter/for-var by
        // shadow insertion. `bind_offset` is the binding token to leave in place.
        let (bind_offset, shape) = match decls.get(name) {
            Some(&(decl_offset, init)) => (decl_offset, BoxShape::WrapInit(init)),
            None => {
                let &(offset, insert) = &shadows[name];
                (offset, BoxShape::Shadow(insert))
            }
        };
        // The variable's source text = the identifier bytes at the binding.
        let rest = source.get(bind_offset..)?;
        let name_len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if name_len == 0 {
            return None;
        }
        let orig = &rest[..name_len];
        for &offset in &name_offsets[name] {
            if offset == bind_offset {
                continue; // keep the binding name; box it via the shape below
            }
            edits.push((offset, offset + name_len, format!("{orig}[1]")));
        }
        match shape {
            BoxShape::WrapInit(Some((is, ie))) => {
                edits.push((is, is, "{".to_owned()));
                edits.push((ie, ie, "}".to_owned()));
            }
            BoxShape::WrapInit(None) => {
                // `local u` -> `local u = {}`
                edits.push((bind_offset + name_len, bind_offset + name_len, " = {}".to_owned()));
            }
            BoxShape::Shadow(insert) => {
                // Insert ` local u = {u} ` so the box holds the parameter / loop /
                // multi-declared value and shadows the raw binding. Leading and
                // trailing spaces keep it from abutting neighbouring tokens.
                edits.push((insert, insert, format!(" local {orig} = {{{orig}}} ")));
            }
        }
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut out = source.to_owned();
    for (start, end, text) in edits {
        if start > out.len() || end > out.len() || start > end {
            return None; // offsets no longer line up; bail to the safe fallback
        }
        out.replace_range(start..end, &text);
    }
    // The boxed source must still parse.
    luaris_ast::parse(&out).ok()?;
    Some(out)
}

/// Extract eligible ENCRYPT'd functions, replacing each with a placeholder and
/// returning the programs for the engine to protect + seal.
pub(super) fn extract(ast: Ast) -> Extracted {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("ENCRYPT") {
        return Extracted {
            source: luaris_ast::print(&ast),
            functions: Vec::new(),
            warnings: Vec::new(),
        };
    }
    // Box mutable locals captured by ENCRYPT'd functions so the by-value factory
    // can still share their mutations; re-parse the boxed program before extracting.
    let ast = match box_mutable_captures(&luaris_ast::print(&ast)) {
        Some(boxed) => luaris_ast::parse(&boxed).expect("generated ENCRYPT capture boxes must parse"),
        None => ast,
    };
    let renames = crate::scope::resolve(&ast, SEED);
    let mut name_offsets: HashMap<String, Vec<usize>> = HashMap::new();
    for (offset, name) in &renames {
        name_offsets.entry(name.clone()).or_default().push(*offset);
    }
    // Original identifier text at each token offset.
    let mut orig: HashMap<usize, String> = HashMap::new();
    for token in ast.nodes().tokens() {
        if let full_moon::tokenizer::TokenType::Identifier { identifier } = token.token_type() {
            orig.insert(token.token().start_position().bytes(), identifier.to_string());
        }
    }
    // Renamed locals that are ever reassigned (so passing them by value is unsafe).
    let assigned = assigned_names(&ast, &renames);
    let mut extractor = Extractor {
        renames,
        name_offsets,
        orig,
        assigned,
        functions: Vec::new(),
        warnings: Vec::new(),
    };
    let ast = extractor.visit_ast(ast);
    Extracted {
        source: luaris_ast::print(&ast),
        functions: extractor.functions,
        warnings: extractor.warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(source: &str) -> Extracted {
        extract(luaris_ast::parse(source).unwrap())
    }

    #[test]
    fn extracts_a_capture_free_local_function() {
        let out = run(
            "local function f(a, b) LUARIS_ATTRIBUTES(ENCRYPT(1337, key)) return a + b end\nreturn f\n",
        );
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.functions.len(), 1);
        let f = &out.functions[0];
        assert!(f.program.starts_with("local function f(a, b)"), "{}", f.program);
        assert!(f.program.trim_end().ends_with("return f"), "{}", f.program);
        assert!(out.source.contains(&format!("local f = {}", f.placeholder)), "{}", out.source);
        assert!(!out.source.contains("local function f"), "{}", out.source);
        luaris_ast::parse(&out.source).unwrap();
    }
    #[test]
    fn encrypted_program_retains_co_listed_function_policies() {
        let out = run("local function f(x) LUARIS_ATTRIBUTES(ENCRYPT(7,getkey()),VM(ONYX),PRESET(SECURE),ERROR_HANDLING(false),OPTIMIZE(3)) return x+1 end return f");
        assert_eq!(out.functions.len(), 1);
        let encrypted = &out.functions[0];
        assert_eq!(encrypted.expr, "getkey()");
        for policy in ["VM(ONYX)", "PRESET(SECURE)", "ERROR_HANDLING(false)", "OPTIMIZE(3)"] {
            assert!(encrypted.program.contains(policy), "{}", encrypted.program);
        }
        assert!(!encrypted.program.contains("ENCRYPT("));
        let expanded = crate::macros::apply_macros_with_warnings(&encrypted.program, &Default::default()).unwrap();
        assert!(expanded.warnings.is_empty(), "{:?}", expanded.warnings);
    }
    #[test]
    fn encrypted_callable_cannot_silently_discard_checked_inlining() {
        assert!(std::panic::catch_unwind(|| run("local function f() LUARIS_ATTRIBUTES(ENCRYPT(7,getkey()),INLINE()) return 1 end print(f())")).is_err());
        let out = run("local function f() LUARIS_ATTRIBUTES(ENCRYPT(7,getkey()),INLINE(false)) return 1 end print(f())");
        assert_eq!(out.functions.len(), 1);
        assert!(out.functions[0].program.contains("INLINE(false)"));
    }

    #[test]
    fn recursion_is_now_supported_via_self_contained_program() {
        let out = run(
            "local function fac(n) LUARIS_ATTRIBUTES(ENCRYPT(7, k)) if n<=1 then return 1 end return n*fac(n-1) end\nreturn fac\n",
        );
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.functions.len(), 1);
        assert!(out.functions[0].program.contains("local function fac"), "{}", out.functions[0].program);
    }

    #[test]
    fn local_assignment_function() {
        let out = run(
            "local f = function(a) LUARIS_ATTRIBUTES(ENCRYPT(1, k)) return a * 2 end\nreturn f\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        assert!(out.functions[0].program.starts_with("return function(a)"), "{}", out.functions[0].program);
        assert!(out.source.contains(&format!("local f = {}", out.functions[0].placeholder)));
    }

    #[test]
    fn global_dotted_and_method_declarations() {
        let out = run(
            "function lib.util.add(a, b) LUARIS_ATTRIBUTES(ENCRYPT(2, k)) return a + b end\nfunction obj:greet(who) LUARIS_ATTRIBUTES(ENCRYPT(3, k)) return self.name .. who end\n",
        );
        assert_eq!(out.functions.len(), 2, "{:?}", out.warnings);
        assert!(out.source.contains(&format!("lib.util.add = {}", out.functions[0].placeholder)), "{}", out.source);
        assert!(out.source.contains(&format!("obj.greet = {}", out.functions[1].placeholder)), "{}", out.source);
        // Method gains an explicit self parameter.
        assert!(out.functions[1].program.replace(' ', "").starts_with("returnfunction(self,who)"), "{}", out.functions[1].program);
    }

    #[test]
    fn global_simple_function() {
        let out = run(
            "function ping(a) LUARIS_ATTRIBUTES(ENCRYPT(9, k)) return a end\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        assert!(out.source.contains(&format!("ping = {}", out.functions[0].placeholder)), "{}", out.source);
        assert!(out.functions[0].program.contains("local function ping"), "{}", out.functions[0].program);
    }

    #[test]
    fn accepts_readonly_upvalue_capture_via_factory() {
        let out = run(
            "local secret = 42\nlocal function f() LUARIS_ATTRIBUTES(ENCRYPT(1, k)) return secret end\nreturn f\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        let f = &out.functions[0];
        // Factory takes the read-only upvalue by value; the call site applies it.
        assert!(f.program.starts_with("return function(secret)"), "{}", f.program);
        assert_eq!(f.call_args, "(secret)");
        // The extractor emits the bare placeholder; the engine appends call_args.
        assert!(out.source.contains(&format!("local f = {}", f.placeholder)), "{}", out.source);
    }

    #[test]
    fn boxes_a_mutable_shared_upvalue() {
        // `counter` is reassigned inside and outside, so it is boxed into a shared
        // cell and passed by value (reference) into the factory.
        let out = run(
            "local counter = 0\nlocal function bump() LUARIS_ATTRIBUTES(ENCRYPT(1, k)) counter = counter + 1 return counter end\ncounter = 5\nreturn bump\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        // Declaration boxed, outer write and reads go through the cell.
        assert!(out.source.contains("local counter = {0}"), "{}", out.source);
        assert!(out.source.contains("counter[1] = 5"), "{}", out.source);
        // The factory receives the box by value.
        assert_eq!(out.functions[0].call_args, "(counter)");
        luaris_ast::parse(&out.source).unwrap();
    }

    #[test]
    fn boxes_a_captured_mutable_parameter() {
        // `n` is a parameter of `make` captured + mutated by the ENCRYPT'd `step`;
        // it is boxed by shadow insertion at `make`'s body start.
        let out = run(
            "local function make(n) local function step() LUARIS_ATTRIBUTES(ENCRYPT(1, k)) n = n + 1 return n end return step end\nreturn make\n",
        );
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.functions.len(), 1);
        assert!(out.source.contains("local n = {n}"), "{}", out.source);
        // The boxed read/write is inside the extracted program.
        assert!(out.functions[0].program.contains("n[1] = n[1] + 1"), "{}", out.functions[0].program);
        assert_eq!(out.functions[0].call_args, "(n)");
        luaris_ast::parse(&out.source).unwrap();
    }

    #[test]
    fn boxes_a_captured_mutable_multi_name_local() {
        let out = run(
            "local a, total = 1, 0\nlocal function add(x) LUARIS_ATTRIBUTES(ENCRYPT(1, k)) total = total + x return total end\nreturn add, a\n",
        );
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.functions.len(), 1);
        // `total` boxed by shadow insertion after the multi-name declaration.
        assert!(out.source.contains("local total = {total}"), "{}", out.source);
        assert_eq!(out.functions[0].call_args, "(total)");
        luaris_ast::parse(&out.source).unwrap();
    }

    #[test]
    fn boxes_a_captured_mutable_for_variable() {
        let out = run(
            "for i = 1, 3 do local function bump() LUARIS_ATTRIBUTES(ENCRYPT(1, k)) i = i + 1 return i end reg(bump) end\n",
        );
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.functions.len(), 1);
        assert!(out.source.contains("local i = {i}"), "{}", out.source);
        luaris_ast::parse(&out.source).unwrap();
    }

    #[test]
    fn anonymous_function_in_table_field() {
        let out = run(
            "local base = 3\nlocal t = { cb = function(x) LUARIS_ATTRIBUTES(ENCRYPT(1, k)) return x + base end }\nreturn t\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        // Captures the read-only `base` -> factory.
        assert!(out.functions[0].program.starts_with("return function(base)"), "{}", out.functions[0].program);
        assert!(out.source.contains(&format!("cb = {}", out.functions[0].placeholder)), "{}", out.source);
        luaris_ast::parse(&out.source).unwrap();
    }

    #[test]
    fn anonymous_function_as_call_argument() {
        let out = run(
            "register(function() LUARIS_ATTRIBUTES(ENCRYPT(2, k)) return 42 end)\n",
        );
        assert_eq!(out.functions.len(), 1, "{:?}", out.warnings);
        assert!(out.source.contains(&format!("register({}", out.functions[0].placeholder)), "{}", out.source);
    }

    #[test]
    fn leaves_unattributed_source_untouched() {
        let out = run("local function f(a) return a end\nreturn f\n");
        assert!(out.functions.is_empty());
        assert_eq!(out.source, "local function f(a) return a end\nreturn f\n");
    }
}
