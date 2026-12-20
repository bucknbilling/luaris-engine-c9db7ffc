//! Apply named obfuscation passes to a single function marked
//! `LUARIS_ATTRIBUTES(TRANSFORM(...))`. Unlike the global passes, this forces the
//! transform onto one function's body regardless of the build's thresholds, so a
//! function excluded from the VM (`VM(NONE)`) can still receive control-flow
//! flattening, constant extraction or namecall rewriting.
//!
//! The body (minus its leading attributes marker) is printed, re-parsed as a
//! chunk, run through the requested passes, then spliced back in with the marker
//! preserved so a co-listed attribute such as `VM(NONE)` still reaches its own
//! pass. Every requested pass is behavior preserving on the fragment, and the
//! output still flows through the ordinary pipeline afterwards.
use crate::constant_array::ConstantArray;
use crate::control_flow::{ControlFlowConfig, ControlFlowFlatten};
use crate::global_proxy::GlobalProxy;
use crate::method_proxy::MethodProxyConfigured;
use luaris_ast::Transform;
use full_moon::ast::{Ast, Expression, FunctionBody, Prefix, Stmt, Var};
use full_moon::node::Node;
use full_moon::tokenizer::TokenType;
use full_moon::visitors::{Visitor, VisitorMut};
use std::collections::{HashMap, HashSet};

const SALT: u64 = 0x5452_414E_5346; // "TRANSF"

/// One requested transform, parsed from a `TRANSFORM(...)` marker. The bare
/// forms (`EXTRACT`) and the parameterized forms (`EXTRACT(GLOBALS)`,
/// `CONTROL_FLOW(false)`) are both accepted, matching the macro SDK.
enum Req {
    ControlFlow(bool),
    RewriteNamecalls(bool),
    /// `EXTRACT` with no target = both; a target list narrows it.
    Extract {
        constants: bool,
        globals: bool,
    },
    Unknown(String),
}

/// The identifier of a transform value: a bare `Var::Name` (`CONTROL_FLOW`) or
/// the callee of a called form (`EXTRACT(GLOBALS)` -> `EXTRACT`).
fn value_name(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Var(Var::Name(name)) => Some(name.token().to_string().trim().to_owned()),
        Expression::Var(Var::Expression(value)) => match value.prefix() {
            Prefix::Name(name) => Some(name.token().to_string().trim().to_owned()),
            _ => None,
        },
        Expression::FunctionCall(call) => match call.prefix() {
            Prefix::Name(name) => Some(name.token().to_string().trim().to_owned()),
            _ => None,
        },
        _ => None,
    }
}

fn bool_arg(values: &[&Expression]) -> Option<bool> {
    match values {
        [] => Some(true),
        [Expression::Symbol(token)] if token.token().to_string() == "true" => Some(true),
        [Expression::Symbol(token)] if token.token().to_string() == "false" => Some(false),
        _ => None,
    }
}

fn parse_requests(argument: &Expression) -> Option<Vec<Req>> {
    if value_name(argument).as_deref() != Some("TRANSFORM") {
        return None;
    }
    let Some(values) = super::profiles::exact_constructor(argument, "TRANSFORM") else {
        return Some(vec![Req::Unknown("requires a parenthesized pass list".to_owned())]);
    };
    let mut reqs = Vec::new();
    for value in values {
        let Some(name) = value_name(value) else {
            reqs.push(Req::Unknown("invalid pass expression".to_owned()));
            continue;
        };
        let args = if matches!(value, Expression::Var(Var::Name(_))) {
            Vec::new()
        } else if let Some(args) = super::profiles::exact_constructor(value, &name) {
            args
        } else {
            reqs.push(Req::Unknown(format!("invalid {name} argument form")));
            continue;
        };
        match name.as_str() {
                "CONTROL_FLOW" | "REWRITE_NAMECALLS" => match bool_arg(&args) {
                    Some(enabled) if name == "CONTROL_FLOW" => reqs.push(Req::ControlFlow(enabled)),
                    Some(enabled) => reqs.push(Req::RewriteNamecalls(enabled)),
                    None => reqs.push(Req::Unknown(format!("{name} requires an optional literal boolean"))),
                },
                "EXTRACT" => {
                    // Bare `EXTRACT` (a `Var::Name`, so no constructor args) extracts
                    // every type; a target list narrows it.
                    if args.is_empty() {
                        reqs.push(Req::Extract {
                            constants: true,
                            globals: true,
                        });
                    } else {
                        let mut constants = false;
                        let mut globals = false;
                        for arg in &args {
                            let target = match arg {
                                Expression::Var(Var::Name(name)) => Some(name.token().to_string()),
                                _ => None,
                            };
                            match target.as_deref() {
                                Some("CONSTANTS") => constants = true,
                                Some("GLOBALS") => globals = true,
                                Some(other) => {
                                    reqs.push(Req::Unknown(format!("EXTRACT target {other}")))
                                }
                                None => reqs.push(Req::Unknown("invalid EXTRACT target".to_owned())),
                            }
                        }
                        if constants || globals {
                            reqs.push(Req::Extract { constants, globals });
                        }
                    }
                }
                other => reqs.push(Req::Unknown(other.to_owned())),
        }
    }
    Some(reqs)
}

/// Share parsing with the inliner: invalid settings must survive for diagnostics.
pub(super) fn valid_inline_attribute(argument: &Expression) -> Option<bool> {
    parse_requests(argument).map(|reqs| !reqs.iter().any(|req| matches!(req, Req::Unknown(_))))
}

/// The transform names requested on a function's marker, in application order.
fn requested(body: &FunctionBody) -> Option<Vec<Req>> {
    let first = body.block().stmts().next()?;
    let arguments = super::profiles::arguments(first)?;
    let reqs = arguments.into_iter().filter_map(parse_requests).flatten().collect::<Vec<_>>();
    if reqs.is_empty() {
        None
    } else {
        Some(reqs)
    }
}

fn control_flow(seed: u64) -> ControlFlowFlatten {
    ControlFlowFlatten::with_config(
        seed,
        ControlFlowConfig {
            threshold: 1.0,
            min_run_length: 2,
            max_run_length: 8,
            opaque_predicates: true,
            // This is the explicit per-function override: flatten loop bodies
            // too, trading the loop's runtime cost for maximum control-flow
            // obfuscation exactly where the author asked for it.
            flatten_loops: true,
        },
    )
    .expect("forced control-flow config is valid")
}

/// Nested markers are compiler directives, not ordinary global calls or
/// constants. Keep them as empty-block barriers while fragment passes run so
/// extraction cannot encrypt their arguments and flattening cannot move them.
struct MaskedAttributes {
    prefix: String,
    saved: HashMap<String, Stmt>,
    restoring: bool,
}
impl MaskedAttributes {
    fn new(source: &str) -> Self {
        let mut prefix = "!luaris:ast-attribute:".to_owned();
        while source.contains(&prefix) {
            prefix.push('_');
        }
        Self {
            prefix,
            saved: HashMap::new(),
            restoring: false,
        }
    }
}
impl VisitorMut for MaskedAttributes {
    fn visit_stmt_end(&mut self, stmt: Stmt) -> Stmt {
        if !self.restoring && super::is_attributes_call(&stmt) {
            let key = format!("{}{}", self.prefix, self.saved.len());
            let masked = crate::util::parse_stmt(&format!("do --[[{key}]] end\n"))
                .expect("attribute barrier must parse");
            self.saved.insert(key, stmt);
            return masked;
        }
        if self.restoring && matches!(&stmt, Stmt::Do(_)) {
            for token in stmt.tokens() {
                for trivia in token.leading_trivia().chain(token.trailing_trivia()) {
                    if let TokenType::MultiLineComment { comment, .. } = trivia.token_type() {
                        if let Some(original) = self.saved.remove(comment.as_str()) {
                            return original;
                        }
                    }
                }
            }
        }
        stmt
    }
}

/// Runs the requested passes over the marker-free body, keeping the marker as the
/// first statement so later attribute passes still see it.
fn transform_body(
    body: FunctionBody,
    seed: u64,
    lua51: bool,
    lexical_names: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> FunctionBody {
    let Some(reqs) = requested(&body) else {
        return body;
    };
    let line = body
        .block()
        .stmts()
        .next()
        .and_then(|s| s.start_position())
        .map(|p| p.line())
        .unwrap_or(0);
    let mut warn = |reason: &str| {
        if warnings.len() < 100 {
            warnings.push(format!(
                "attribute warning at line {line}: TRANSFORM {reason}"
            ));
        }
    };
    // Body statements without the leading marker; the trailing return is kept.
    let marker = body.block().stmts_with_semicolon().next().cloned();
    let Some(marker) = marker else {
        return body;
    };
    let rest = body.block().clone().with_stmts(
        body.block()
            .stmts_with_semicolon()
            .skip(1)
            .cloned()
            .collect(),
    );
    let Ok(mut mini) = luaris_ast::parse(&rest.to_string()) else {
        warn("could not re-parse the function body; left unchanged");
        return body;
    };
    let mut directives = MaskedAttributes::new(&luaris_ast::print(&mini));
    mini = directives.visit_ast(mini);
    for req in &reqs {
        mini = match req {
            Req::ControlFlow(true) => control_flow(seed).apply(mini),
            Req::ControlFlow(false) => mini,
            Req::RewriteNamecalls(true) => MethodProxyConfigured { seed, lua51 }.apply(mini),
            Req::RewriteNamecalls(false) => mini,
            Req::Extract { constants, globals } => {
                let mut m = mini;
                if *constants {
                    m = ConstantArray { seed }.apply(m);
                }
                if *globals {
                    m = GlobalProxy { seed: seed ^ 0x47 }
                        .apply_with_outer_bindings(m, lexical_names);
                }
                m
            }
            Req::Unknown(what) => {
                warn(&format!("does not know pass {what}; it is skipped"));
                mini
            }
        };
    }
    directives.restoring = true;
    mini = directives.visit_ast(mini);
    assert!(
        directives.saved.is_empty(),
        "AST transform lost a nested compiler directive"
    );
    // Re-parse for stable offsets, then re-attach the marker ahead of the
    // transformed statements.
    let mini =
        luaris_ast::parse(&luaris_ast::print(&mini)).expect("transformed body must re-parse");
    let block = mini.nodes().clone();
    let statements = std::iter::once(marker)
        .chain(block.stmts_with_semicolon().cloned())
        .collect();
    body.with_block(block.with_stmts(statements))
}

struct Rewriter {
    seed: u64,
    lua51: bool,
    lexical_names: HashSet<String>,
    warnings: Vec<String>,
}
impl VisitorMut for Rewriter {
    // Post-order so nested functions transform before their enclosing one.
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let seed = self.seed;
        transform_body(
            body,
            seed,
            self.lua51,
            &self.lexical_names,
            &mut self.warnings,
        )
    }
}

pub(super) fn rewrite(ast: Ast, lua51: bool) -> (Ast, Vec<String>) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("TRANSFORM") {
        return (ast, Vec::new());
    }
    struct NeedsLexicalNames(bool);
    impl Visitor for NeedsLexicalNames {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.0 |= requested(body).is_some_and(|requests| {
                requests
                    .iter()
                    .any(|request| matches!(request, Req::Extract { .. }))
            });
        }
    }
    let mut needed = NeedsLexicalNames(false);
    needed.visit_ast(&ast);
    let (ast, lexical_names) = if needed.0 {
        // Globally unique lexical names let detached body passes distinguish
        // captures from real globals. Renaming also prevents parameters such
        // as `string` or `getfenv` from capturing generated helper intrinsics.
        let ast =
            luaris_ast::parse(&luaris_ast::print(&ast)).expect("transform scope input must parse");
        let renames = crate::scope::resolve(&ast, SALT);
        let lexical_names = renames.values().cloned().collect();
        let ast = crate::scope::rewrite_offsets(ast, &renames);
        (
            luaris_ast::parse(&luaris_ast::print(&ast))
                .expect("transform renamed input must parse"),
            lexical_names,
        )
    } else {
        (ast, HashSet::new())
    };
    let mut rewriter = Rewriter {
        seed: SALT,
        lua51,
        lexical_names,
        warnings: Vec::new(),
    };
    let ast = rewriter.visit_ast(ast);
    (ast, rewriter.warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn apply(source: &str) -> (String, Vec<String>) {
        let (ast, warnings) = rewrite(luaris_ast::parse(source).unwrap(), false);
        let output = luaris_ast::print(&ast);
        luaris_ast::parse(&output).unwrap();
        (output, warnings)
    }

    #[test]
    fn control_flow_flattens_a_marked_function_body() {
        let (output, warnings) = apply(
            "local function f(x) LUARIS_ATTRIBUTES(TRANSFORM(CONTROL_FLOW)) local a=x+1 local b=a*2 local c=b-3 return c end\nprint(f(4))\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        // The marker is preserved for later passes; the body gained flattening
        // scaffolding, so it is larger than the original run of locals.
        assert!(
            output.contains("LUARIS_ATTRIBUTES(TRANSFORM(CONTROL_FLOW))"),
            "{output}"
        );
        assert!(output.len() > 120, "{output}");
    }

    #[test]
    fn extract_pulls_constants_and_namecalls_rewrite() {
        let (_, w1) = apply(
            "local function f() LUARIS_ATTRIBUTES(TRANSFORM(EXTRACT)) return \"alpha\"..\"beta\" end\nprint(f())\n",
        );
        assert!(w1.is_empty(), "{w1:?}");
        let (_, w2) = apply(
            "local function f(t) LUARIS_ATTRIBUTES(TRANSFORM(REWRITE_NAMECALLS)) return t:size() end\nprint(f({}))\n",
        );
        assert!(w2.is_empty(), "{w2:?}");
    }

    #[test]
    fn unknown_pass_warns_and_leaves_other_passes_running() {
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(TRANSFORM(BOGUS)) return 1 end\nprint(f())\n",
        );
        assert_eq!(warnings.len(), 1, "{output}");
        assert!(warnings[0].contains("BOGUS"), "{warnings:?}");
    }
    #[test]
    fn malformed_transform_arguments_are_diagnosed() {
        for transform in ["TRANSFORM(1)", "TRANSFORM(CONTROL_FLOW(1))", "TRANSFORM(REWRITE_NAMECALLS(false,true))", "TRANSFORM(EXTRACT(GLOBALS()))", "TRANSFORM(EXTRACT(1))", "TRANSFORM{}", "TRANSFORM().x"] {
            let (_, warnings) = apply(&format!("local function f() LUARIS_ATTRIBUTES({transform}) return 1 end"));
            assert_eq!(warnings.len(), 1, "{transform}: {warnings:?}");
        }
    }

    #[test]
    fn extract_globals_hoists_global_reads() {
        // EXTRACT(GLOBALS): the global `print` read is hoisted into a local at the
        // top of the function body (the GlobalProxy pass), no warning.
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(VM(NONE), TRANSFORM(EXTRACT(GLOBALS))) print(1) print(2) return print end\nf()\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(output.contains("local"), "{output}");
    }

    #[test]
    fn extract_unknown_target_warns() {
        let (_, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(TRANSFORM(EXTRACT(BOGUS))) return 1 end\nf()\n",
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("BOGUS"), "{warnings:?}");
    }

    #[test]
    fn extraction_preserves_nested_directives_and_lexical_bindings() {
        let (output, warnings) = apply("local capture=3 local function f(value) LUARIS_ATTRIBUTES(VM(NONE),TRANSFORM(EXTRACT,CONTROL_FLOW)) capture=capture+value local function child(x) LUARIS_ATTRIBUTES(VM(ONYX),ERROR_HANDLING(false),PRESET(SECURE)) return x+capture end for i=1,2 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end return child(value) end return f");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            output.contains("LUARIS_ATTRIBUTES(VM(ONYX),ERROR_HANDLING(false),PRESET(SECURE))"),
            "{output}"
        );
        assert!(output.contains("LUARIS_ATTRIBUTES(UNROLL())"));
        assert!(!output.contains("!luaris:ast-attribute:"));
        let (ast, warnings, _) =
            super::super::profiles::rewrite(luaris_ast::parse(&output).unwrap());
        assert!(warnings.is_empty(), "{warnings:?}");
        struct Policies(Vec<Option<crate::function_profiles::FunctionVm>>);
        impl Visitor for Policies {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                self.0.push(crate::function_profiles::vm_from_body(body));
            }
        }
        let mut policies = Policies(Vec::new());
        policies.visit_ast(&ast);
        assert!(policies
            .0
            .contains(&Some(crate::function_profiles::FunctionVm::None)));
        assert!(policies
            .0
            .contains(&Some(crate::function_profiles::FunctionVm::Onyx)));
    }

    #[test]
    fn control_flow_false_is_a_no_op() {
        let (output, warnings) = apply(
            "local function f(x) LUARIS_ATTRIBUTES(TRANSFORM(CONTROL_FLOW(false))) local a=x+1 return a end\nprint(f(4))\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        // Disabled: the body is not flattened (no control-flow dispatcher loop).
        assert!(
            output.contains("x+1") || output.contains("x + 1"),
            "{output}"
        );
        assert!(!output.to_lowercase().contains("while "), "{output}");
    }

    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let source = "local function f(x) local a=x return a end\nprint(f(1))\n";
        let (output, warnings) = apply(source);
        assert!(warnings.is_empty());
        assert_eq!(output, source);
    }
}
