//! Per-function `OPTIMIZE(n)` and `UNSAFE_ENVIRONMENT` handling.
//!
//! luaris's optimization ladder is coarser than Luraph's four compiler levels:
//! the meaningful, safe lever here is global localization, so `OPTIMIZE(2)` and
//! `OPTIMIZE(3)` cache the globals a function reads (and never writes) into locals
//! at the top of its body, turning repeated global-table lookups into local reads
//! and adding a layer of indirection. `OPTIMIZE(0)` and `OPTIMIZE(1)` are the
//! no-op default. `UNSAFE_ENVIRONMENT` (deprecated spelling: `STATIC_ENVIRONMENT`)
//! promises the environment never changes and
//! licenses the same localization: on a function it localizes that function, and
//! at the chunk (its first statement) it localizes every function in the program.
//! Only globals read at least twice and never assigned inside the function are
//! cached, so a body that reassigns a global keeps reading it live. Marked
//! functions keep their marker for any co-listed attribute; the transformed body
//! still flows through the pipeline.
use full_moon::ast::{
    Ast, Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Index, Prefix, Suffix, UnOp,
};
use full_moon::node::Node;
use full_moon::visitors::VisitorMut;
use std::collections::{BTreeSet, HashSet};

const SALT: u64 = 0x4F50_5449_4D5A; // "OPTIMZ"

pub(super) fn parse_level(values: &[&Expression]) -> Option<i64> {
    match values {
        [Expression::Number(token)] => token.token().to_string().trim().parse::<i64>()
            .ok().filter(|level| (0..=3).contains(level)),
        _ => None,
    }
}

/// The requested optimization level, or None when the marker is not `OPTIMIZE`.
fn level(body: &FunctionBody) -> Option<i64> {
    let first = body.block().stmts().next()?;
    let arguments = super::profiles::arguments(first)?;
    for argument in arguments {
        if let Some(values) = super::profiles::constructor(argument, "OPTIMIZE") {
            return Some(parse_level(&values).unwrap_or(-1));
        }
    }
    None
}

/// Global names read at least twice and never written inside `source`.
fn cacheable_globals(source: &str) -> Vec<String> {
    let Ok(mini) = luaris_ast::parse(source) else {
        return Vec::new();
    };
    let info = crate::scope::analyze(&mini, SALT);
    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for name in info.global_reads.values() {
        *counts.entry(name.as_str()).or_default() += 1;
    }
    counts
        .into_iter()
        .filter(|(name, count)| *count >= 2 && !info.globals_written.contains(*name))
        .map(|(name, _)| name.to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// True when the marker lists the bare `UNSAFE_ENVIRONMENT` attribute (or its
/// deprecated `STATIC_ENVIRONMENT` spelling), which promises the environment
/// never changes and so licenses global localization.
fn wants_static_env(stmt: &full_moon::ast::Stmt) -> bool {
    super::profiles::arguments(stmt).is_some_and(|arguments| {
        arguments.iter().any(|argument| {
            matches!(argument, Expression::Var(full_moon::ast::Var::Name(name))
                if matches!(name.token().to_string().as_str(), "UNSAFE_ENVIRONMENT" | "STATIC_ENVIRONMENT"))
        })
    })
}

/// Caches the read-only globals of `body` into locals at the top of it. When
/// `has_marker` the leading attributes statement is preserved ahead of them.
fn localize_body(body: FunctionBody, has_marker: bool) -> FunctionBody {
    let (marker, rest) = if has_marker {
        let first = body.block().stmts_with_semicolon().next().cloned();
        (
            first,
            body.block()
                .clone()
                .with_stmts(body.block().stmts_with_semicolon().skip(1).cloned().collect()),
        )
    } else {
        (None, body.block().clone())
    };
    let rest_source = rest.to_string();
    let globals = cacheable_globals(&rest_source);
    if globals.is_empty() {
        return body;
    }
    let mut source = String::new();
    for global in &globals {
        source.push_str(&format!("local {global}={global}\n"));
    }
    source.push_str(&rest_source);
    let Ok(mini) = luaris_ast::parse(&source) else {
        return body;
    };
    let block = mini.nodes().clone();
    let statements = marker
        .into_iter()
        .chain(block.stmts_with_semicolon().cloned())
        .collect();
    body.with_block(block.with_stmts(statements))
}

fn optimize_body(body: FunctionBody, chunk_static: bool, warnings: &mut Vec<String>) -> FunctionBody {
    let opt_level = level(&body);
    let static_env = body.block().stmts().next().is_some_and(wants_static_env);
    if let Some(level) = opt_level {
        if level < 0 {
            let line = body
                .block()
                .stmts()
                .next()
                .and_then(|s| s.start_position())
                .map(|p| p.line())
                .unwrap_or(0);
            if warnings.len() < 100 {
                warnings.push(format!(
                    "attribute warning at line {line}: OPTIMIZE takes a single integer level 0 to 3; ignored"
                ));
            }
            return body;
        }
    }
    let by_level = matches!(opt_level, Some(level) if level >= 2);
    if !(by_level || static_env || chunk_static) {
        return body;
    }
    let has_marker = opt_level.is_some() || static_env;
    localize_body(body, has_marker)
}

/// The chunk marker's valid `OPTIMIZE` level and environment promise.
fn chunk_markers(ast: &Ast) -> (Option<i64>, bool) {
    let Some(first) = ast.nodes().stmts().next() else {
        return (None, false);
    };
    let level = super::profiles::arguments(first).and_then(|arguments| {
        arguments.iter().find_map(|argument| {
            super::profiles::constructor(argument, "OPTIMIZE")
                .and_then(|values| parse_level(&values))
        })
    });
    (level, wants_static_env(first))
}

/// Whether the chunk requests program-wide localization: its first statement is
/// a bare `UNSAFE_ENVIRONMENT` marker or a chunk-level `OPTIMIZE(2)`/`OPTIMIZE(3)`.
/// Both localize every function in the program.
fn chunk_requests_localization(ast: &Ast) -> bool {
    let (level, unsafe_env) = chunk_markers(ast);
    unsafe_env || matches!(level, Some(level) if level >= 2)
}

/// Below 2^53 every dialect reads a literal exactly, and Lua 5.3 integer
/// comparisons and conversions agree with doubles.
const EXACT: f64 = 9_007_199_254_740_992.0;

/// A finite numeric literal, optionally negated: (value, unsigned spelling).
fn number(expression: &Expression) -> Option<(f64, String)> {
    let (token, negated) = match expression {
        Expression::Number(token) => (token, false),
        Expression::UnaryOperator { unop: UnOp::Minus(_), expression } => match expression.as_ref() {
            Expression::Number(token) => (token, true),
            _ => return None,
        },
        _ => return None,
    };
    let spelling = token.token().to_string();
    let magnitude = crate::numbers::parse_number(&spelling).filter(|value| *value < EXACT)?;
    Some((if negated { -magnitude } else { magnitude }, spelling))
}

/// Results every host computes identically (libm transcendental functions do
/// not), spelled with the subtype a Lua 5.3+ host returns: abs, max and min
/// reuse an argument's literal, floor and ceil give integers, sqrt a float.
fn fold_math(name: &str, args: &[(f64, String)]) -> Option<String> {
    let (value, spelling) = match (name, args) {
        ("abs", [(value, spelling)]) => (value.abs(), spelling.clone()),
        ("floor" | "ceil", [(value, _)]) => {
            let rounded = if name == "floor" { value.floor() } else { value.ceil() };
            (rounded, (rounded.abs() as u64).to_string())
        }
        // Hosts may order zeros differently; the first winner keeps its token.
        ("max" | "min", [first, rest @ ..]) if !args.iter().any(|(value, _)| *value == 0.0 && value.is_sign_negative()) => {
            let wins = |a: f64, b: f64| if name == "max" { a > b } else { a < b };
            let winner = rest.iter().fold(first, |winner, arg| if wins(arg.0, winner.0) { arg } else { winner });
            winner.clone()
        }
        ("sqrt", [(value, _)]) if *value >= 0.0 => {
            let root = value.sqrt();
            let text = root.to_string();
            (root, if text.contains(['.', 'e']) { text } else { format!("{text}.0") })
        }
        _ => return None,
    };
    if !value.is_finite() || (value == 0.0 && value.is_sign_negative()) || spelling.len() > 32
        || crate::numbers::parse_number(&spelling) != Some(value.abs())
    {
        return None;
    }
    // Parentheses keep `-4` intact after `-` or under `^`.
    Some(if value < 0.0 { format!("(-{spelling})") } else { spelling })
}

fn math_call(call: &FunctionCall, math: &HashSet<usize>) -> Option<String> {
    let Prefix::Name(prefix) = call.prefix() else {
        return None;
    };
    if !math.contains(&prefix.token().start_position().bytes()) {
        return None;
    }
    let suffixes = call.suffixes().collect::<Vec<_>>();
    let [Suffix::Index(Index::Dot { name, .. }), Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        return None;
    };
    let args = arguments.iter().map(number).collect::<Option<Vec<_>>>()?;
    fold_math(&name.token().to_string(), &args)
}

/// Folds `math` calls where the effective level is 3 under an environment
/// promise. Function markers override the chunk's level, as for localization.
struct FoldMath<'a> {
    math: &'a HashSet<usize>,
    chunk: (Option<i64>, bool),
    enabled: Vec<bool>,
    folded: bool,
}
impl VisitorMut for FoldMath<'_> {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let level = level(&body).filter(|level| *level >= 0).or(self.chunk.0);
        let unsafe_env = self.chunk.1 || body.block().stmts().next().is_some_and(wants_static_env);
        self.enabled.push(level == Some(3) && unsafe_env);
        body
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.enabled.pop();
        body
    }
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let expression = super::separate_concat(expression);
        if !self.enabled.last().copied().unwrap_or(false) {
            return expression;
        }
        let Some(source) = (match &expression {
            Expression::FunctionCall(call) => math_call(call, self.math),
            _ => None,
        }) else {
            return expression;
        };
        self.folded = true;
        let (leading, trailing) = crate::util::source_trivia(&expression);
        crate::util::graft_parsed_trivia(
            crate::util::parse_expr(&source).expect("a folded number must parse"),
            leading,
            trailing,
        )
    }
}

fn fold_math_calls(ast: Ast, identifiers: &HashSet<String>) -> Ast {
    if !["math", "OPTIMIZE"].iter().all(|name| identifiers.contains(*name))
        || !["UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT"].iter().any(|name| identifiers.contains(*name))
    {
        return ast;
    }
    let (level, unsafe_env) = chunk_markers(&ast);
    // Earlier passes splice nodes from other parses; offsets must be unique.
    let ast = luaris_ast::parse(&luaris_ast::print(&ast)).expect("optimize input must parse");
    // Only reads that resolve to the global `math`, and only if no code assigns it.
    let scope = crate::scope::analyze_with_generator(&ast, SALT, crate::namegen::NameGenerator::Number);
    if scope.globals_written.contains("math") {
        return ast;
    }
    let math = scope.global_reads.iter().filter(|(_, name)| *name == "math").map(|(offset, _)| *offset).collect();
    let mut fold = FoldMath {
        math: &math,
        chunk: (level, unsafe_env),
        enabled: vec![level == Some(3) && unsafe_env],
        folded: false,
    };
    let ast = fold.visit_ast(ast);
    if !fold.folded {
        return ast;
    }
    luaris_ast::parse(&luaris_ast::print(&ast)).expect("folded math calls must parse")
}

struct Rewriter {
    chunk_static: bool,
    warnings: Vec<String>,
}
impl VisitorMut for Rewriter {
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        optimize_body(body, self.chunk_static, &mut self.warnings)
    }
}

pub(super) fn rewrite(ast: Ast) -> (Ast, Vec<String>) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !["OPTIMIZE", "UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT"].iter().any(|name| reserved.contains(*name)) {
        return (ast, Vec::new());
    }
    let ast = fold_math_calls(ast, &reserved);
    let chunk_static = chunk_requests_localization(&ast);
    let mut rewriter = Rewriter {
        chunk_static,
        warnings: Vec::new(),
    };
    let ast = rewriter.visit_ast(ast);
    (ast, rewriter.warnings)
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
    fn caches_repeated_read_only_globals_at_level_two_and_up() {
        for lvl in ["2", "3"] {
            let (output, warnings) = apply(&format!(
                "local function f(x) LUARIS_ATTRIBUTES(OPTIMIZE({lvl})) return print(x)+print(x) end\n"
            ));
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(output.contains("local print=print"), "{output}");
        }
    }

    #[test]
    fn levels_zero_and_one_are_no_ops() {
        for lvl in ["0", "1"] {
            let (output, warnings) = apply(&format!(
                "local function f(x) LUARIS_ATTRIBUTES(OPTIMIZE({lvl})) return print(x)+print(x) end\n"
            ));
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(!output.contains("local print=print"), "level {lvl}: {output}");
        }
    }

    #[test]
    fn never_caches_a_global_the_function_reassigns() {
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3)) count=count+1 return count+count end\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!output.contains("local count=count"), "{output}");
    }

    #[test]
    fn single_use_globals_are_left_alone() {
        let (output, warnings) = apply(
            "local function f(x) LUARIS_ATTRIBUTES(OPTIMIZE(3)) return print(x) end\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!output.contains("local print=print"), "{output}");
    }

    #[test]
    fn non_integer_level_warns() {
        let (_output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(OPTIMIZE(fast)) return print()+print() end\n",
        );
        assert_eq!(warnings.len(), 1);
    }
    #[test]
    fn out_of_range_levels_do_not_enable_function_or_chunk_localization() {
        for value in ["4", "-1", "1.5", "9999999999999999999999999"] {
            let (out, warnings) = apply(&format!("local function f() LUARIS_ATTRIBUTES(OPTIMIZE({value})) return print()+print() end"));
            assert_eq!(warnings.len(), 1, "{value}");
            assert!(!out.contains("local print=print"), "{out}");
            let chunk = crate::macros::apply_macros_with_warnings(
                &format!("LUARIS_ATTRIBUTES(OPTIMIZE({value})) local function f() return print()+print() end"),
                &Default::default(),
            ).unwrap();
            assert_eq!(chunk.warnings.len(), 1, "{value}: {:?}", chunk.warnings);
            assert!(!chunk.source.contains("local print=print"), "{}", chunk.source);
        }
    }

    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let source = "local function f(x) return print(x)+print(x) end\n";
        let (output, warnings) = apply(source);
        assert!(warnings.is_empty());
        assert_eq!(output, source);
    }

    #[test]
    fn unsafe_environment_on_a_function_localizes_it() {
        for marker in ["UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT"] {
            let (output, warnings) = apply(&format!(
                "local function f(x) LUARIS_ATTRIBUTES({marker}) return print(x)+print(x) end\n"
            ));
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(output.contains("local print=print"), "{marker}: {output}");
        }
    }

    #[test]
    fn chunk_unsafe_environment_localizes_every_function() {
        for marker in ["UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT"] {
            let (output, warnings) = apply(&format!(
                "LUARIS_ATTRIBUTES({marker})\nlocal function f(x) return print(x)+print(x) end\nlocal function g(y) return tostring(y)..tostring(y) end\n"
            ));
            assert!(warnings.is_empty(), "{warnings:?}");
            assert!(output.contains("local print=print"), "{marker}: {output}");
            assert!(output.contains("local tostring=tostring"), "{marker}: {output}");
        }
    }

    fn folds(source: &str) -> bool {
        let ast = luaris_ast::parse(source).unwrap();
        let identifiers = crate::scope::all_identifier_texts(&ast);
        luaris_ast::print(&fold_math_calls(ast.clone(), &identifiers)) != luaris_ast::print(&ast)
    }

    #[test]
    fn level_three_with_an_environment_promise_folds_portable_math_calls() {
        for marker in ["UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT"] {
            let (output, _) = apply(&format!(
                "local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),{marker}) return math.abs(-5),math.abs(-2.5),math.floor(-3.5),math.ceil(2.25),math.max(1,3,3.0),math.min(2.0,2,5),math.sqrt(16),math.sqrt(2),math.max(-7,-9) end\n"
            ));
            assert!(output.contains("return 5,2.5,(-4),3,3,2.0,4.0,1.4142135623730951,(-7)"), "{marker}: {output}");
        }
        let (output, _) = apply("LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT)\nlocal x=math.floor(7.5) local function f() return math.abs(-1) end\n");
        assert!(output.contains("local x=7") && output.contains("return 1"), "{output}");
    }

    #[test]
    fn math_calls_stay_without_level_three_the_promise_the_global_or_a_portable_result() {
        for source in [
            "local function f() LUARIS_ATTRIBUTES(OPTIMIZE(2),UNSAFE_ENVIRONMENT) return math.abs(-5) end",
            "local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3)) return math.abs(-5) end",
            "LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) local function f() LUARIS_ATTRIBUTES(OPTIMIZE(2)) return math.abs(-5) end",
            "local math={abs=function() return 7 end} local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return math.abs(-5) end",
            "local function f(math) LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return math.abs(-5) end",
            "math=nil local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return math.abs(-5) end",
        ] {
            assert!(!folds(source), "{source}");
        }
        for call in [
            "math.sin(0)", "math.exp(0)", "math.pow(2,2)", "math.random(1)", "math.abs(x)", "math.abs(1,2)",
            "math['abs'](-1)", "math.abs((-1))", "math:abs(-1)", "math.abs(-1).x",
            "math.abs(1e309)", "math.floor(1e300)", "math.abs(-9007199254740993)",
            "math.sqrt(-4)", "math.sqrt(-0.0)", "math.ceil(-0.5)", "math.floor(-0)", "math.max(-0,0)", "math.min(0,-0.0)", "math.max()",
        ] {
            assert!(!folds(&format!("local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return {call} end")), "{call}");
        }
    }

    #[test]
    fn spliced_code_still_sees_a_shadowed_math() {
        use crate::onyx_vm::language::tests::execute;
        for source in [
            "local math={abs=function() return 7 end} local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT,TRANSFORM(CONTROL_FLOW)) local a=math.abs(-5) return a end return f()",
            "local math={abs=function() return 7 end} local function g() LUARIS_ATTRIBUTES(INLINE()) return math.abs(-5) end local function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return g() end return f()",
        ] {
            let output = crate::macros::apply_macros(source, &Default::default()).unwrap();
            assert_eq!(execute(&output, false), execute("return 7", false), "{output}");
        }
    }

    #[test]
    fn folded_math_returns_the_host_values() {
        use crate::onyx_vm::language::tests::execute;
        let body = "return math.abs(-5),math.abs(-2.5),math.abs(-0),math.floor(-3.5),math.floor(3.999),math.ceil(2.25),math.ceil(-2.5),math.max(1,3,3.0),math.min(2.0,2,5),math.max(-7,-9),math.sqrt(16),math.sqrt(2),math.sqrt(0.5),1-math.floor(-1.5),2^math.floor(-1.5),math.floor(-1.5)^2,math.abs(0x10),math.min(-1e15,4),math.abs(-5)..'x'..math.floor(2.5)..'y'";
        let marker = "LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT)";
        let (output, _) = apply(&format!("local function f() {marker} {body} end return f()"));
        assert!(!output.contains("math."), "{output}");
        let folded = output.replace(marker, "");
        let plain = format!("local function f() {body} end return f()");
        assert_eq!(execute(&folded, false), execute(&plain, false), "{folded}");
        if std::env::var_os("LUARIS_LUA51").is_some() {
            assert_eq!(execute(&folded, true), execute(&plain, true), "{folded}");
        }
    }

    #[test]
    fn chunk_optimize_level_localizes_every_function() {
        let (output, warnings) = apply(
            "LUARIS_ATTRIBUTES(OPTIMIZE(3))\nlocal function f(x) return print(x)+print(x) end\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(output.contains("local print=print"), "{output}");
    }
}
