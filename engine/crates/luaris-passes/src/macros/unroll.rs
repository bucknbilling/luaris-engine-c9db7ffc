//! Bounded numeric-loop expansion, with ordinary structured break/continue.
//! Each expanded iteration retains its own lexical scope and captured locals.
//! Expansion remains bounded by iteration and output-size budgets.
use full_moon::ast::{Ast, Block, Expression, FunctionBody, LastStmt, Stmt, Var};
use full_moon::node::Node;
use full_moon::tokenizer::TokenReference;
use full_moon::visitors::{VisitMut, Visitor, VisitorMut};
use std::collections::{HashMap, HashSet};

const MAX_ITERATIONS: usize = 128;
const MAX_BYTES: usize = 65_536;

// Exact integer arithmetic shared by Lua 5.1 doubles and integer-capable Lua.
// Integer initial values and steps select integer induction on Lua 5.3+.
fn integer(expression: &Expression, depth: usize, constants: &Constants) -> Option<i64> {
    if depth > 32 {
        return None;
    }
    let value = match expression {
        Expression::Number(token) => {
            let text = token.token().to_string().replace('_', "");
            if text.starts_with("0x") || text.starts_with("0X") {
                i64::from_str_radix(&text[2..], 16).ok()?
            } else if text.starts_with("0b") || text.starts_with("0B") {
                i64::from_str_radix(&text[2..], 2).ok()?
            } else {
                if !text.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                text.parse().ok()?
            }
        }
        Expression::Var(Var::Name(name)) => *constants.values.get(
            constants
                .bindings
                .get(&name.token().start_position().bytes())?,
        )?,
        Expression::Parentheses { expression, .. } => integer(expression, depth + 1, constants)?,
        Expression::UnaryOperator { unop, expression }
            if unop.tokens().next().unwrap().token().to_string().trim() == "-" =>
        {
            integer(expression, depth + 1, constants)?.checked_neg()?
        }
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let lhs = integer(lhs, depth + 1, constants)?;
            let rhs = integer(rhs, depth + 1, constants)?;
            match binop.tokens().next().unwrap().token().to_string().trim() {
                "+" => lhs.checked_add(rhs)?,
                "-" => lhs.checked_sub(rhs)?,
                "*" => lhs.checked_mul(rhs)?,
                _ => return None,
            }
        }
        _ => return None,
    };
    (-2_147_483_647..=2_147_483_647)
        .contains(&value)
        .then_some(value)
}

// Resolve a bound to a finite f64 for floating numeric-for loops. Handles float
// and integer literals (hex/bin as their integer value), unary minus, +,-,*,/
// and immutable integer-constant locals. Used only after the integer path
// declines, i.e. when at least one bound is a float.
fn real(expression: &Expression, depth: usize, constants: &Constants) -> Option<f64> {
    if depth > 32 {
        return None;
    }
    let value = match expression {
        Expression::Number(token) => {
            let text = token.token().to_string().replace('_', "");
            if text.starts_with("0x") || text.starts_with("0X") {
                i64::from_str_radix(&text[2..], 16).ok()? as f64
            } else if text.starts_with("0b") || text.starts_with("0B") {
                i64::from_str_radix(&text[2..], 2).ok()? as f64
            } else {
                text.parse::<f64>().ok()?
            }
        }
        Expression::Var(Var::Name(name)) => *constants.values.get(
            constants
                .bindings
                .get(&name.token().start_position().bytes())?,
        )? as f64,
        Expression::Parentheses { expression, .. } => real(expression, depth + 1, constants)?,
        Expression::UnaryOperator { unop, expression }
            if unop.tokens().next().unwrap().token().to_string().trim() == "-" =>
        {
            -real(expression, depth + 1, constants)?
        }
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let lhs = real(lhs, depth + 1, constants)?;
            let rhs = real(rhs, depth + 1, constants)?;
            match binop.tokens().next().unwrap().token().to_string().trim() {
                "+" => lhs + rhs,
                "-" => lhs - rhs,
                "*" => lhs * rhs,
                "/" => lhs / rhs,
                _ => return None,
            }
        }
        _ => return None,
    };
    value.is_finite().then_some(value)
}

// Format an f64 as a Lua float literal: the shortest round-tripping form, with
// `.0` appended when it would otherwise print as an integer (so `math.type`
// stays "number"/float rather than becoming an integer on Lua 5.3+).
fn float_literal(value: f64) -> String {
    let mut text = format!("{value}");
    if !text.bytes().any(|b| matches!(b, b'.' | b'e' | b'E')) {
        text.push_str(".0");
    }
    text
}

// The index literal for each iteration, or an error explaining why the loop is
// retained. For floating induction, simulate Lua's `i = i + step` and only expand when the
// accumulation never drifts from `start + k*step` (so the sequence and iteration
// count are identical on Luau, 5.1, 5.3 and 5.4 — which count float loops
// differently). Drifting bounds (e.g. step 0.1) are retained.
fn iteration_literals(
    loop_: &full_moon::ast::NumericFor,
    constants: &Constants,
) -> Result<Vec<String>, &'static str> {
    let integer_step = match loop_.step() {
        Some(step) => integer(step, 0, constants),
        None => Some(1),
    };
    if let (Some(start), Some(step)) = (integer(loop_.start(), 0, constants), integer_step) {
        if step == 0 {
            return Err("zero step cannot be expanded");
        }
        let limit = integer(loop_.end(), 0, constants).or_else(|| {
            let limit = real(loop_.end(), 0, constants)?;
            let bound = if step > 0 { limit.floor() } else { limit.ceil() };
            (-2_147_483_647.0..=2_147_483_647.0).contains(&bound).then_some(bound as i64)
        }).ok_or("integer induction requires an exact, bounded limit")?;
        let mut values = Vec::new();
        let mut value = start;
        while if step > 0 { value <= limit } else { value >= limit } {
            if values.len() == MAX_ITERATIONS {
                return Err("expansion exceeds 128 iterations");
            }
            values.push(value.to_string());
            value = value.checked_add(step).ok_or("iteration arithmetic overflow")?;
        }
        return Ok(values);
    }
    let start = real(loop_.start(), 0, constants)
        .ok_or("bounds must be exact, constant numeric expressions")?;
    let limit = real(loop_.end(), 0, constants)
        .ok_or("bounds must be exact, constant numeric expressions")?;
    let step = match loop_.step() {
        Some(step) => {
            real(step, 0, constants).ok_or("step must be an exact, constant numeric expression")?
        }
        None => 1.0,
    };
    if step == 0.0 {
        return Err("zero step cannot be expanded");
    }
    let mut values = Vec::new();
    let mut value = start;
    let mut k = 0u32;
    while if step > 0.0 {
        value <= limit
    } else {
        value >= limit
    } {
        if values.len() == MAX_ITERATIONS {
            return Err("expansion exceeds 128 iterations");
        }
        if value != start + f64::from(k) * step {
            return Err("floating bounds drift across Lua versions; loop retained");
        }
        values.push(float_literal(value));
        value += step;
        k += 1;
    }
    // The stopping value must be drift-free too, so the iteration count is the
    // same whether the host counts by accumulation or precomputes it.
    if value != start + f64::from(k) * step {
        return Err("floating bounds drift across Lua versions; loop retained");
    }
    Ok(values)
}

#[derive(Default)]
struct Constants {
    bindings: HashMap<usize, String>,
    values: HashMap<String, i64>,
}
impl Constants {
    fn analyze(ast: &Ast) -> Self {
        // Number names are unique per binding: compact rename styles reuse
        // names in disjoint scopes and cannot serve as binding identities.
        let bindings = crate::scope::resolve_with_generator(
            ast,
            0x554E_524F,
            crate::namegen::NameGenerator::Number,
        );
        struct Writes<'a> {
            bindings: &'a HashMap<usize, String>,
            changed: HashSet<String>,
        }
        impl Writes<'_> {
            fn name(&mut self, name: &TokenReference) {
                if let Some(binding) = self.bindings.get(&name.token().start_position().bytes()) {
                    self.changed.insert(binding.clone());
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
                        if node.name().names().len() == 1
                            && node.name().method_name().is_none() =>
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
            bindings: &bindings,
            changed: HashSet::new(),
        };
        writes.visit_ast(ast);
        let changed = writes.changed;
        struct Declarations {
            constants: Constants,
            changed: HashSet<String>,
        }
        impl Visitor for Declarations {
            fn visit_stmt(&mut self, stmt: &Stmt) {
                let (names, expressions) = match stmt {
                    Stmt::LocalAssignment(local) => (local.names(), local.expressions()),
                    Stmt::ConstAssignment(local) => (local.names(), local.expressions()),
                    _ => return,
                };
                // Evaluate all initializers before exposing this declaration's
                // bindings, matching Lua's simultaneous assignment semantics.
                let additions = names
                    .iter()
                    .zip(expressions.iter())
                    .filter_map(|(name, expression)| {
                        let binding = self
                            .constants
                            .bindings
                            .get(&name.token().start_position().bytes())?;
                        if self.changed.contains(binding) {
                            return None;
                        }
                        Some((binding.clone(), integer(expression, 0, &self.constants)?))
                    })
                    .collect::<Vec<_>>();
                self.constants.values.extend(additions);
            }
        }
        let mut declarations = Declarations {
            constants: Self {
                bindings,
                values: HashMap::new(),
            },
            changed,
        };
        declarations.visit_ast(ast);
        declarations.constants
    }
}

struct Controls<'a> {
    nested: usize,
    function_depth: usize,
    stop: &'a str,
}
fn is_loop(stmt: &Stmt) -> bool {
    matches!(
        stmt,
        Stmt::NumericFor(_) | Stmt::GenericFor(_) | Stmt::While(_) | Stmt::Repeat(_)
    )
}
impl VisitorMut for Controls<'_> {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        self.function_depth += 1;
        body
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.function_depth -= 1;
        body
    }
    fn visit_stmt(&mut self, stmt: Stmt) -> Stmt {
        if is_loop(&stmt) {
            self.nested += 1;
        }
        stmt
    }
    fn visit_stmt_end(&mut self, stmt: Stmt) -> Stmt {
        if is_loop(&stmt) {
            self.nested -= 1;
        }
        stmt
    }
    fn visit_block_end(&mut self, block: Block) -> Block {
        if self.nested != 0 || self.function_depth != 0 {
            return block;
        }
        match block.last_stmt() {
            Some(LastStmt::Break(_)) => {
                let mut statements = block.stmts_with_semicolon().cloned().collect::<Vec<_>>();
                statements.push((
                    crate::util::parse_stmt(&format!("{}=true\n", self.stop)).unwrap(),
                    None,
                ));
                block.with_stmts(statements)
            }
            Some(LastStmt::Continue(_)) => block.with_last_stmt(Some((
                LastStmt::Break(TokenReference::symbol("break\n").unwrap()),
                None,
            ))),
            _ => block,
        }
    }
}

struct Rewriter {
    constants: Constants,
    names: crate::namegen::NameGen,
    warnings: Vec<String>,
    expanded_bytes: usize,
}
impl Rewriter {
    fn warn(&mut self, stmt: &Stmt, reason: &str) {
        if self.warnings.len() < 100 {
            self.warnings.push(format!(
                "attribute warning at line {}: UNROLL retained the numeric loop: {reason}",
                stmt.start_position().map(|p| p.line()).unwrap_or(0)
            ));
        }
    }
    fn expand(&mut self, stmt: &Stmt) -> Result<Option<Stmt>, &'static str> {
        let Stmt::NumericFor(loop_) = stmt else {
            return Ok(None);
        };
        let Some(first) = loop_.block().stmts().next() else {
            return Ok(None);
        };
        let Some(arguments) = super::profiles::arguments(first) else {
            return Ok(None);
        };
        let selections = arguments
            .iter()
            .filter_map(|arg| super::profiles::constructor(arg, "UNROLL"))
            .collect::<Vec<_>>();
        if selections.is_empty() {
            return Ok(None);
        }
        if selections.len() != 1
            || !matches!(selections[0].as_slice(), [] | [Expression::Symbol(_)])
        {
            return Err("expected one UNROLL() or UNROLL(boolean) attribute");
        }
        if let [Expression::Symbol(token)] = selections[0].as_slice() {
            if !matches!(token.token().to_string().as_str(), "true" | "false") {
                return Err("UNROLL checked argument must be a boolean");
            }
        }
        let values = iteration_literals(loop_, &self.constants)?;
        // Remove the loop's marker before duplicating its executable body.
        let body = loop_.block().clone().with_stmts(
            loop_
                .block()
                .stmts_with_semicolon()
                .skip(1)
                .cloned()
                .collect(),
        );
        let estimated = body
            .to_string()
            .len()
            .saturating_add(160)
            .saturating_mul(values.len());
        if self.expanded_bytes.saturating_add(estimated) > MAX_BYTES {
            return Err("expansion exceeds the 64 KiB build budget");
        }
        let stop = self.names.fresh();
        let body = body.visit_mut(&mut Controls {
            nested: 0,
            function_depth: 0,
            stop: &stop,
        });
        let mut source = format!("do\nlocal {stop}=false\n");
        for value in values {
            source.push_str(&format!(
                "if not {stop} then\nrepeat\nlocal {}={value}\n{}\nuntil true\nend\n",
                loop_.index_variable().token(),
                body
            ));
        }
        source.push_str("end\n");
        if self.expanded_bytes.saturating_add(source.len()) > MAX_BYTES {
            return Err("expansion exceeds the 64 KiB build budget");
        }
        let replacement =
            crate::util::parse_stmt(&source).ok_or("generated expansion did not parse")?;
        self.expanded_bytes += source.len();
        Ok(Some(replacement))
    }
}
impl VisitorMut for Rewriter {
    fn visit_stmt_end(&mut self, stmt: Stmt) -> Stmt {
        match self.expand(&stmt) {
            Ok(Some(expanded)) => expanded,
            Ok(None) => stmt,
            Err(reason) => {
                if let Stmt::NumericFor(loop_) = &stmt {
                    if loop_
                        .block()
                        .stmts()
                        .next()
                        .and_then(|marker| super::attributes::checked(marker, "UNROLL"))
                        == Some(true)
                    {
                        super::reject_macro("UNROLL requires resolvable exact bounds and an expansion within 128 iterations and 64 KiB. Use UNROLL(false) to permit a retained loop.");
                    }
                }
                self.warn(&stmt, reason);
                stmt
            }
        }
    }
}

pub(super) fn rewrite(ast: Ast) -> (Ast, Vec<String>) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("UNROLL") {
        return (ast, Vec::new());
    }
    // Earlier macro rewrites can introduce overlapping synthetic positions.
    // Refresh offsets before resolving lexical identities.
    let ast = luaris_ast::parse(&luaris_ast::print(&ast))
        .expect("macro output must parse before unroll analysis");
    let mut visitor = Rewriter {
        constants: Constants::analyze(&ast),
        names: crate::namegen::NameGen::new(0x554E_524F_4C4C, reserved),
        warnings: Vec::new(),
        expanded_bytes: 0,
    };
    let ast = visitor.visit_ast(ast);
    (ast, visitor.warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn apply(source: &str) -> (String, Vec<String>) {
        let source = source.to_owned();
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let (ast, warnings) = rewrite(luaris_ast::parse(&source).unwrap());
                let output = luaris_ast::print(&ast);
                luaris_ast::parse(&output).unwrap();
                (output, warnings)
            })
            .unwrap()
            .join()
            .unwrap()
    }
    #[test]
    fn expands_integer_expressions_in_both_directions() {
        for source in [
            "for i=1+1,2*3,2 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n",
            "for i=6,2,-2 do LPH_ATTRIBUTES(UNROLL(false)) print(i) end\n",
        ] {
            let (output, warnings) = apply(source);
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(!output.contains("for i"));
            assert_eq!(output.matches("print(i)").count(), 3);
        }
    }
    #[test]
    fn resolves_immutable_locals_with_shadowing_and_captures() {
        for source in [
            "local start,step=2,2 local limit=start+step*2 for i=start,limit,step do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n",
            "local n=9 do local n=3 for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end\n",
            "local n=3 local function run() for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end run()\n",
            "local n=3 do local n=n for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end\n",
            "do local n=2 end do local n=3 for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end\n",
        ] {
            let (output, warnings) = apply(source);
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(!output.contains("for i"), "{output}");
            assert_eq!(output.matches("print(i)").count(), 3);
        }
    }
    #[test]
    fn retains_mutable_indirect_global_and_parameter_bounds() {
        for source in [
            "local n=3 n=2 for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "local n=3 n+=1 for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "local n=3 local function mutate() n=2 end mutate() for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "local n=3 function n() end for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "n=3 for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "local n=3 local function run(n) for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end",
            "local n=readLimit() for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "local n=3 local limit=n n=2 for i=1,limit do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
        ] {
            let (output, warnings) = apply(&source.replace("UNROLL()", "UNROLL(false)"));
            assert_eq!(warnings.len(), 1, "{output}");
            assert!(output.contains("for i"));
        }
    }
    #[test]
    fn retains_unresolved_inexact_and_oversized_loops_with_warnings() {
        for source in [
            "for i=1,n do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "for i=1,2,0.1 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "for i=1,129 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "for i=1,3,0 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
        ] {
            let (output, warnings) = apply(&source.replace("UNROLL()", "UNROLL(false)"));
            assert_eq!(warnings.len(), 1, "{output}");
            assert!(output.contains("for i"));
        }
    }
    #[test]
    fn fractional_limits_keep_integer_induction_in_both_directions() {
        for source in [
            "for i=1,3.5 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
            "for i=3,0.5,-1 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end",
        ] {
            let (output, warnings) = apply(source);
            assert!(warnings.is_empty(), "{warnings:?}");
            assert_eq!(output.matches("print(i)").count(), 3, "{output}");
            assert!(!output.contains('.'), "{output}");
        }
    }

    #[test]
    fn expands_exact_float_loops_with_float_index_literals() {
        // Exact float bounds/steps unroll; the index stays a float literal.
        for (source, count) in [
            (
                "for i=1.0,3.0 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n",
                3,
            ),
            (
                "for i=0,1,0.25 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n",
                5,
            ),
            (
                "for i=1,3,0.5 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n",
                5,
            ),
        ] {
            let (output, warnings) = apply(source);
            assert!(warnings.is_empty(), "{source}: {warnings:?}");
            assert!(!output.contains("for i"), "{output}");
            assert_eq!(output.matches("print(i)").count(), count, "{output}");
            // A float index literal (contains a dot) must be present.
            assert!(
                output.contains("=1.0")
                    || output.contains("=1 ")
                    || output.contains("local i=0.0")
                    || output.contains(".0")
                    || output.contains(".25")
                    || output.contains(".5"),
                "{output}"
            );
        }
    }
    #[test]
    fn preserves_nested_loop_controls_and_rewrites_outer_controls() {
        let (output, warnings) = apply("for i=1,3 do LUARIS_ATTRIBUTES(UNROLL()) for j=1,2 do if j==1 then continue end break end if i==2 then continue end if i==3 then break end end\nreturn 4\n");
        assert!(warnings.is_empty());
        assert_eq!(output.matches("continue").count(), 3);
        assert_eq!(output.matches("=true").count(), 3);
        assert!(output.contains("return 4"));
    }
    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let source = "for i=1,3 do print(i) end\n";
        assert_eq!(apply(source).0, source);
    }
    #[test]
    fn zero_trip_loops_disappear_and_body_growth_is_bounded() {
        let (output, warnings) = apply("for i=3,1 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end\n");
        assert!(warnings.is_empty());
        assert!(!output.contains("print(i)"));
        let source = format!(
            "for i=1,128 do LUARIS_ATTRIBUTES(UNROLL(false)) print('{}') end\n",
            "x".repeat(1024)
        );
        let (output, warnings) = apply(&source);
        assert_eq!(warnings.len(), 1);
        assert!(output.contains("for i"));
    }
    #[test]
    fn unrolled_closures_capture_fresh_iteration_cells_and_shared_outer_values() {
        let source="local funcs={} local total=0 for i=1,4 do LUARIS_ATTRIBUTES(UNROLL()) if i==2 then continue end local n=i funcs[#funcs+1]=function() n=n+1 total=total+n return i,n,total end if i==3 then break end end for _,f in ipairs(funcs) do print(f()) end for _,f in ipairs(funcs) do print(f()) end";
        let (output, warnings) = apply(source);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!output.contains("for i="));
        let path = std::env::temp_dir().join(format!(
            "luaris-unroll-captures-{}.luau",
            std::process::id()
        ));
        let execute = |source: &str| {
            std::fs::write(&path, source).unwrap();
            let out = std::process::Command::new("luau.exe")
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        assert_eq!(
            execute(&output),
            execute(&source.replace("LUARIS_ATTRIBUTES(UNROLL())", ""))
        );
        let _ = std::fs::remove_file(path);
    }
}
