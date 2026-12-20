//! Lift capture-free startup checks into the bytecode decryption dependency.
use full_moon::ast::{Expression, Field, FunctionBody, FunctionCall, Prefix, Stmt, Var};
use full_moon::node::Node;
use full_moon::visitors::{Visit, Visitor, VisitorMut};
use std::collections::{HashMap, HashSet};

const MODULUS: u64 = 16_777_213;
#[derive(Default)]
struct Lifecycle(bool);
impl Visitor for Lifecycle {
    fn visit_identifier(&mut self, token: &full_moon::tokenizer::Token) {
        self.0 |= matches!(
            token.to_string().as_str(),
            "LUARIS_TRACK" | "LUARIS_ON_UNLOAD"
        );
    }
}
pub struct ExtractedPrechecks {
    pub source: String,
    pub program: Option<String>,
    pub expected: u64,
    pub warnings: Vec<String>,
}

fn numeric_key(expression: &Expression) -> Option<(String, u64)> {
    let value = match expression {
        Expression::Number(token) => crate::numbers::parse_number(&token.token().to_string())?,
        Expression::UnaryOperator { unop, expression } if unop.tokens().next().unwrap().token().to_string().trim() == "-" => {
            let Expression::Number(token) = expression.as_ref() else {
                return None;
            };
            -crate::numbers::parse_number(&token.token().to_string())?
        }
        _ => return None,
    };
    if value.fract() != 0.0 || value.abs() > 9_007_199_254_740_991.0 {
        return None;
    }
    Some((
        expression.to_string().trim().to_owned(),
        value.rem_euclid(MODULUS as f64) as u64,
    ))
}

fn check(
    statement: &Stmt,
    bindings: &HashMap<usize, String>,
    named: &HashMap<String, FunctionBody>,
) -> Option<(FunctionBody, Vec<(String, u64)>, bool)> {
    let Stmt::FunctionCall(call) = statement else {
        return None;
    };
    let [function, key] = super::two_call_args(call, &["LUARIS_PRECHECK", "LPH_PRECHECK"])?;
    let function = match function {
        Expression::Function(function) => function.body(),
        Expression::Var(Var::Name(name)) => {
            named.get(bindings.get(&name.token().start_position().bytes())?)?
        }
        _ => return None,
    };
    if !function.parameters().is_empty() {
        return None;
    }
    let mut lifecycle = Lifecycle::default();
    function.visit(&mut lifecycle);
    if lifecycle.0 {
        return None;
    }
    let (keys, table) = match key {
        Expression::TableConstructor(table) => {
            let keys = table
                .fields()
                .iter()
                .map(|field| match field {
                    Field::NoKey(expression) => numeric_key(expression),
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            if keys.is_empty() || keys.len() > 32 {
                return None;
            }
            (keys, true)
        }
        key => (vec![numeric_key(key)?], false),
    };
    Some((function.clone(), keys, table))
}

fn capture_free(body: &FunctionBody, bindings: &HashMap<usize, String>) -> bool {
    let begin = body.start_position().unwrap().bytes();
    let end = body.end_position().unwrap().bytes();
    let mut definitions = HashMap::<&str, usize>::new();
    for (offset, binding) in bindings {
        definitions
            .entry(binding)
            .and_modify(|first| *first = (*first).min(*offset))
            .or_insert(*offset);
    }
    body.tokens().all(|token| {
        bindings
            .get(&token.token().start_position().bytes())
            .is_none_or(|binding| {
                let at = definitions[binding.as_str()];
                at >= begin && at < end
            })
    })
}

fn named_functions(
    ast: &full_moon::ast::Ast,
    bindings: &HashMap<usize, String>,
) -> HashMap<String, FunctionBody> {
    let mutable = super::inline::mutable_bindings(ast, bindings);
    let mut out = HashMap::new();
    for statement in ast.nodes().stmts() {
        let pair = match statement {
            Stmt::LocalFunction(f) => Some((f.name(), f.body())),
            Stmt::LocalAssignment(a) if a.names().len() == 1 && a.expressions().len() == 1 => {
                match a.expressions().iter().next().unwrap() {
                    Expression::Function(f) => Some((a.names().iter().next().unwrap(), f.body())),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((name, body)) = pair {
            if let Some(id) = bindings
                .get(&name.token().start_position().bytes())
                .filter(|id| !mutable.contains(*id))
            {
                out.insert(id.clone(), body.clone());
            }
        }
    }
    out
}

struct Remaining<'a> {
    lifted: &'a HashSet<usize>,
    warnings: Vec<String>,
}
impl Visitor for Remaining<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if !matches!(call.prefix(), Prefix::Name(name) if matches!(name.token().to_string().as_str(), "LUARIS_PRECHECK" | "LPH_PRECHECK"))
        {
            return;
        }
        let position = call.start_position().unwrap();
        if !self.lifted.contains(&position.bytes()) && self.warnings.len() < 100 {
            self.warnings.push(format!("precheck error at line {}: PRECHECK requires an enabled bytecode VM, a top-level call, an immutable capture-free function without parameters or unload registrations, and literal integer keys", position.line()));
        }
    }
}

pub fn extract_loader_prechecks(
    source: &str,
    enabled: bool,
    seed: u64,
) -> Result<ExtractedPrechecks, Vec<full_moon::Error>> {
    let normalized = super::normalize_macro_aliases(source)?;
    let source = normalized.as_ref();
    if !source.contains("LUARIS_PRECHECK") && !source.contains("LPH_PRECHECK") {
        return Ok(ExtractedPrechecks {
            source: source.to_owned(),
            program: None,
            expected: 0,
            warnings: Vec::new(),
        });
    }
    let ast = super::hints::rewrite(luaris_ast::parse(source)?);
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("LUARIS_PRECHECK") && !reserved.contains("LPH_PRECHECK") {
        return Ok(ExtractedPrechecks {
            source: source.to_owned(),
            program: None,
            expected: 0,
            warnings: Vec::new(),
        });
    }
    let mut names = crate::namegen::NameGen::new(seed ^ 0x5052_4543_4845_434B, reserved);
    // Resolve line-sensitive macros at their original positions before the
    // leading checks move into a separately compiled loader program.
    let ast = super::MacroRewriter {
        version: super::DEFAULT_MACRO_VERSION,
    }
    .visit_ast(ast);
    let bindings =
        crate::scope::resolve_with_generator(&ast, seed, crate::namegen::NameGenerator::Number);
    let named = named_functions(&ast, &bindings);
    let accumulator = names.fresh();
    let mut expected = 104_729u64;
    let mut program = String::new();
    let mut lifted = HashSet::new();
    for (index, statement) in ast.nodes().stmts().enumerate() {
        if !enabled {
            break;
        }
        if index == 0 && super::is_attributes_call(statement) {
            // Protect loader checks independently of the main chunk's VM or
            // preset selection, including a main chunk marked VM(NONE).
            continue;
        }
        let Some((function, keys, table)) = check(statement, &bindings, &named) else {
            continue;
        };
        if !capture_free(&function, &bindings) {
            continue;
        }
        if lifted.len() >= 256 {
            super::reject_macro("PRECHECK supports at most 256 startup checks in one build");
        }
        if lifted.is_empty() {
            program.push_str(&format!("local {accumulator}=104729\n"));
        }
        let result = names.fresh();
        program.push_str(&format!("do\nlocal {result}=(function{function})()\n"));
        if table {
            program.push_str(&format!(
                "if type({result})~=\"table\" then error(\"LUARIS_PRECHECK_FAILED\",0) end\n"
            ));
        }
        for (index, (literal, normalized)) in keys.iter().enumerate() {
            let value = names.fresh();
            let expression = if table {
                format!("{result}[{}]", index + 1)
            } else {
                result.clone()
            };
            program.push_str(&format!("local {value}={expression}\nif {value}~=({literal}) then error(\"LUARIS_PRECHECK_FAILED\",0) end\n{accumulator}=({accumulator}*257+({value}%{MODULUS})+{})%{MODULUS}\n", index + 1));
            expected = (expected * 257 + normalized + index as u64 + 1) % MODULUS;
        }
        program.push_str("end\n");
        lifted.insert(statement.start_position().unwrap().bytes());
    }
    let mut diagnostics = Remaining {
        lifted: &lifted,
        warnings: Vec::new(),
    };
    diagnostics.visit_ast(&ast);
    if !diagnostics.warnings.is_empty() {
        super::reject_macro("PRECHECK requires an enabled bytecode VM, a top-level call, an immutable capture-free function without parameters or unload registrations, and literal integer keys");
    }
    if lifted.is_empty() {
        return Ok(ExtractedPrechecks {
            source: source.to_owned(),
            program: None,
            expected: 0,
            warnings: diagnostics.warnings,
        });
    }
    program.push_str(&format!("return {accumulator}\n"));
    let statements = ast
        .nodes()
        .stmts_with_semicolon()
        .filter(|(stmt, _)| !lifted.contains(&stmt.start_position().unwrap().bytes()))
        .cloned()
        .collect();
    let block = ast.nodes().clone().with_stmts(statements);
    let source = luaris_ast::print(&ast.with_nodes(block));
    Ok(ExtractedPrechecks {
        source,
        program: Some(program),
        expected,
        warnings: diagnostics.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_leading_checks_and_preserves_the_chunk() {
        let out = extract_loader_prechecks("LUARIS_PRECHECK(function() return 7 end,7)\nLPH_PRECHECK(function() return {1,-2} end,{1,-2})\nprint('main')\n", true, 42).unwrap();
        assert_eq!(out.source, "print('main')\n");
        assert!(out.warnings.is_empty());
        assert_eq!(
            out.program
                .as_ref()
                .unwrap()
                .matches("LUARIS_PRECHECK_FAILED")
                .count(),
            4
        );
        luaris_ast::parse(out.program.as_ref().unwrap()).unwrap();
    }
    #[test]
    fn rejects_captured_mutable_nested_and_non_vm_checks() {
        for (source, enabled) in [
            (
                "local key=7\nLUARIS_PRECHECK(function() return key end,7)\n",
                true,
            ),
            ("LUARIS_PRECHECK(function() return 7 end,7)\n", false),
            ("LUARIS_PRECHECK(function(x) return x end,7)\n", true),
            (
                "local function f() return 7 end f=function() return 8 end LUARIS_PRECHECK(f,7)",
                true,
            ),
            (
                "local function f() LUARIS_PRECHECK(function() return 7 end,7) end",
                true,
            ),
            (
                "local _ENV={} LUARIS_PRECHECK(function() return _ENV.x end,7)",
                true,
            ),
        ] {
            let error = std::panic::catch_unwind(|| extract_loader_prechecks(source, enabled, 42))
                .err()
                .expect("invalid precheck must reject");
            assert!(error.is::<super::super::MacroError>());
        }
    }
    #[test]
    fn no_prechecks_leave_source_byte_identical() {
        let source = "local answer=42\nreturn answer\n";
        assert_eq!(
            extract_loader_prechecks(source, true, 42).unwrap().source,
            source
        );
    }
    #[test]
    fn preserves_original_line_macros_when_checks_move() {
        let out = extract_loader_prechecks(
            "LUARIS_PRECHECK(function()\nreturn LPH_LINE\nend,2)\nprint(LUARIS_LINE)\n",
            true,
            42,
        )
        .unwrap();
        assert!(out.program.as_ref().unwrap().contains("return 2"));
        assert!(out.source.contains("print(4)"), "{}", out.source);
    }
    #[test]
    fn lifecycle_checks_keep_the_main_program_binding() {
        let source = "LUARIS_PRECHECK(function() LUARIS_ON_UNLOAD(function() print('cleanup') end) return 7 end,7)\n";
        assert!(std::panic::catch_unwind(|| extract_loader_prechecks(source, true, 42)).is_err());
    }
    #[test]
    fn lifts_named_and_late_checks_with_internal_locals() {
        let source="local unrelated=1 local function key() local t={7} local function f() return t[1] end return f() end LUARIS_PRECHECK(key,7) print(unrelated) LUARIS_PRECHECK(function() return {8,9} end,{8,9})";
        let out = extract_loader_prechecks(source, true, 42).unwrap();
        assert!(out.warnings.is_empty());
        assert!(!out.source.contains("PRECHECK"));
        assert!(!out.program.as_ref().unwrap().contains("while true"));
        luaris_ast::parse(out.program.as_ref().unwrap()).unwrap();
    }
    #[test]
    fn main_chunk_native_selection_does_not_disable_precheck_protection() {
        let out = extract_loader_prechecks(
            "LUARIS_ATTRIBUTES(VM(NONE)) LUARIS_PRECHECK(function() return 7 end,7) return 1",
            true,
            42,
        )
        .unwrap();
        assert!(out.source.contains("VM(NONE)"));
        assert!(!out.program.unwrap().contains("VM(NONE)"));
    }
}
