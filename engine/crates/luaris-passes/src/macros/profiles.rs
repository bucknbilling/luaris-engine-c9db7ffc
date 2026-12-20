//! Validate and inherit VM intensity attributes before removing source markers.
use crate::function_profiles::{self, FunctionPreset, FunctionVm};
use full_moon::ast::{
    Ast, Call, Expression, FunctionArgs, FunctionBody, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;
use full_moon::visitors::VisitorMut;

pub(super) fn arguments(statement: &Stmt) -> Option<Vec<&Expression>> {
    if !super::is_attributes_call(statement) {
        return None;
    }
    let Stmt::FunctionCall(call) = statement else {
        return None;
    };
    let suffixes = call.suffixes().collect::<Vec<_>>();
    match suffixes.as_slice() {
        [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] => {
            Some(arguments.iter().collect())
        }
        _ => None,
    }
}

pub(super) fn constructor<'a>(
    expression: &'a Expression,
    wanted: &str,
) -> Option<Vec<&'a Expression>> {
    let Expression::FunctionCall(call) = expression else {
        return None;
    };
    if !matches!(call.prefix(), Prefix::Name(name) if name.token().to_string() == wanted) {
        return None;
    }
    let suffixes = call.suffixes().collect::<Vec<_>>();
    match suffixes.as_slice() {
        [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] => {
            Some(arguments.iter().collect())
        }
        _ => Some(Vec::new()),
    }
}

/// Strict form for directives whose empty argument list has meaning. A chained
/// call or shorthand argument must not accidentally become a zero-argument call.
pub(super) fn exact_constructor<'a>(
    expression: &'a Expression,
    wanted: &str,
) -> Option<Vec<&'a Expression>> {
    let Expression::FunctionCall(call) = expression else { return None; };
    if !matches!(call.prefix(), Prefix::Name(name) if name.token().to_string() == wanted) {
        return None;
    }
    let suffixes = call.suffixes().collect::<Vec<_>>();
    match suffixes.as_slice() {
        [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] => {
            Some(arguments.iter().collect())
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Default)]
struct Context {
    preset: Option<FunctionPreset>,
    vm: Option<FunctionVm>,
    errors: Option<bool>,
}

fn context(statement: Option<&Stmt>, parent: Context, warnings: &mut Vec<String>) -> Context {
    let Some(statement) = statement else {
        return parent;
    };
    let Some(arguments) = arguments(statement) else {
        return parent;
    };
    let vm = arguments
        .iter()
        .find_map(|argument| {
            constructor(argument, "VM").and_then(|values| match values.as_slice() {
                [Expression::Var(Var::Name(name))] => FunctionVm::parse(&name.token().to_string()),
                _ => None,
            })
        })
        .or(parent.vm);
    let native = vm == Some(FunctionVm::None);
    let mut selected = None;
    let mut seen = 0;
    for argument in arguments {
        if let Some(values) = constructor(argument, "PRESET") {
            seen += 1;
            selected = match values.as_slice() {
                [Expression::Var(Var::Name(name))] => {
                    FunctionPreset::parse(&name.token().to_string())
                }
                _ => None,
            };
        }
    }
    if seen > 0 && (seen != 1 || selected.is_none() || native) {
        let reason = if seen > 1 {
            "PRESET may appear only once"
        } else if native {
            "PRESET is VM-only and cannot apply inside a native region"
        } else {
            "PRESET requires FAST, BALANCED or SECURE"
        };
        if warnings.len() < 100 {
            warnings.push(format!(
                "attribute warning at line {}: {reason}; retaining the inherited build profile",
                statement.start_position().map(|p| p.line()).unwrap_or(0)
            ));
        }
        selected = None;
    }
    let mut errors = parent.errors;
    if let Some(args) = arguments_of_errors(statement) {
        match args.as_slice() {
            [Expression::Symbol(token)] if matches!(token.token().to_string().as_str(), "true" | "false") => {
                errors = Some(token.token().to_string() == "true");
            }
            _ => warnings.push("ERROR_HANDLING requires exactly one literal boolean; retaining the inherited setting".to_owned()),
        }
    }
    Context {
        errors,
        preset: if native {
            None
        } else {
            selected.or(parent.preset)
        },
        vm,
    }
}

fn arguments_of_errors(statement: &Stmt) -> Option<Vec<&Expression>> {
    arguments(statement)?.into_iter().find_map(|arg| constructor(arg, "ERROR_HANDLING"))
}

struct Rewriter {
    stack: Vec<Context>,
    warnings: Vec<String>,
    used: bool,
}
impl VisitorMut for Rewriter {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let inherited = *self.stack.last().unwrap();
        let current = context(body.block().stmts().next(), inherited, &mut self.warnings);
        self.stack.push(current);
        let mut body = body;
        if let Some(errors) = current.errors {
            self.used = true;
            body = function_profiles::annotate_error_handling(body, errors);
        }
        if let Some(vm) = current.vm {
            self.used = true;
            body = function_profiles::annotate_vm(body, vm);
        }
        if let Some(preset) = current.preset {
            self.used = true;
            function_profiles::annotate(body, preset)
        } else {
            body
        }
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.stack.pop();
        body
    }
}

pub(super) fn rewrite(ast: Ast) -> (Ast, Vec<String>, bool) {
    // Keep unattributed builds byte-identical and avoid an extra print/parse.
    let identifiers = crate::scope::all_identifier_texts(&ast);
    if !identifiers.contains("PRESET") && !identifiers.contains("VM") && !identifiers.contains("ERROR_HANDLING") {
        return (ast, Vec::new(), false);
    }
    let mut warnings = Vec::new();
    let root = context(
        ast.nodes().stmts().next(),
        Context::default(),
        &mut warnings,
    );
    let mut visitor = Rewriter {
        stack: vec![root],
        warnings,
        used: root.preset.is_some() || root.vm.is_some() || root.errors.is_some(),
    };
    let mut ast = visitor.visit_ast(ast);
    if root.preset.is_some() || root.vm.is_some() || root.errors.is_some() {
        // The root marker must attach to real code, not to the source
        // ATTRIBUTES statement which the following macro visitor removes.
        let statements = ast
            .nodes()
            .stmts_with_semicolon()
            .skip(1)
            .cloned()
            .collect();
        let block = ast.nodes().clone().with_stmts(statements);
        ast = ast.with_nodes(block);
    }
    let prefix = root
        .preset
        .map(function_profiles::root_marker)
        .unwrap_or_default();
    let vm_prefix = root
        .vm
        .map(function_profiles::root_vm_marker)
        .unwrap_or_default();
    let errors_prefix = root.errors.map(function_profiles::root_error_marker).unwrap_or_default();
    let ast = luaris_ast::parse(&format!("{prefix}{vm_prefix}{errors_prefix}{}", luaris_ast::print(&ast)))
        .expect("function profile annotations must parse");
    (ast, visitor.warnings, visitor.used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use full_moon::visitors::Visitor;

    #[derive(Default)]
    struct Collect(Vec<Option<FunctionPreset>>);
    impl Visitor for Collect {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.0.push(function_profiles::from_body(body));
        }
    }

    #[test]
    fn inherits_presets_and_honors_child_overrides_after_reparse() {
        let ast = luaris_ast::parse("local function a(x) LUARIS_ATTRIBUTES(PRESET(FAST)) local function b() return x end local function c(...) LUARIS_ATTRIBUTES(PRESET(SECURE)) return ... end return b,c end\nlocal function d() return 1 end\n").unwrap();
        let (ast, warnings, _) = rewrite(ast);
        assert!(warnings.is_empty());
        let mut collect = Collect::default();
        collect.visit_ast(&ast);
        assert_eq!(
            collect.0,
            vec![
                Some(FunctionPreset::Fast),
                Some(FunctionPreset::Fast),
                Some(FunctionPreset::Secure),
                None
            ]
        );
    }

    #[test]
    fn rejects_invalid_duplicate_and_native_profile_properties_with_warnings() {
        for attributes in [
            "PRESET(UNKNOWN)",
            "PRESET(FAST),PRESET(SECURE)",
            "VM(NONE),PRESET(FAST)",
        ] {
            let ast = luaris_ast::parse(&format!(
                "local function f() LUARIS_ATTRIBUTES({attributes}) return 1 end\n"
            ))
            .unwrap();
            let (ast, warnings, _) = rewrite(ast);
            assert_eq!(warnings.len(), 1);
            let mut collect = Collect::default();
            collect.visit_ast(&ast);
            assert_eq!(collect.0, vec![None]);
        }
    }

    #[test]
    fn chunk_preset_becomes_root_metadata_and_child_default() {
        let (ast, warnings, _) = rewrite(
            luaris_ast::parse(
                "LUARIS_ATTRIBUTES(PRESET(BALANCED))\nlocal function f() return 1 end\n",
            )
            .unwrap(),
        );
        assert!(warnings.is_empty());
        assert_eq!(
            function_profiles::root(&ast),
            Some(FunctionPreset::Balanced)
        );
        let mut collect = Collect::default();
        collect.visit_ast(&ast);
        assert_eq!(collect.0, vec![Some(FunctionPreset::Balanced)]);
    }

    #[test]
    fn production_maximum_passes_preserve_function_profiles_until_vm_compilation() {
        std::thread::Builder::new().stack_size(64 * 1024 * 1024).spawn(|| {
            let source = "LUARIS_ATTRIBUTES(PRESET(BALANCED))\nlocal function a(x) LUARIS_ATTRIBUTES(PRESET(FAST)) local function b(y) return x+y end return b(2) end\nlocal function c(x) LUARIS_ATTRIBUTES(PRESET(SECURE)) return x*3 end\nprint(a(4),c(7))\n";
            let expanded = crate::macros::apply_macros(source, &Default::default()).unwrap();
            let mut ast = luaris_ast::parse(&expanded).unwrap();
            for pass in crate::maximum_pipeline(42, false) {
                if pass.name() == "bytecode_vm" {
                    let mut collect = Collect::default(); collect.visit_ast(&ast);
                    assert_eq!(collect.0.iter().filter(|value| **value == Some(FunctionPreset::Fast)).count(), 2, "{:?}", collect.0);
                    assert_eq!(collect.0.iter().filter(|value| **value == Some(FunctionPreset::Secure)).count(), 1, "{:?}", collect.0);
                    assert_eq!(function_profiles::root(&ast), Some(FunctionPreset::Balanced));
                    return;
                }
                ast = pass.apply(ast);
            }
            panic!("maximum must include bytecode VM compilation");
        }).unwrap().join().unwrap();
    }
}
