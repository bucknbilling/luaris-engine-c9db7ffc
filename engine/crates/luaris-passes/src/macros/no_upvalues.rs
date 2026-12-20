//! Zero-upvalue callback adapters for Lua 5.1 / Luau's setfenv runtimes.
//! Only the generated adapter factory is omitted; the user's function remains
//! in the protected pipeline. Each invocation creates a fresh closure and env.
use luaris_ast::parse;
use full_moon::ast::{
    Ast, Block, Call, Expression, FunctionArgs, FunctionBody, Prefix, Stmt, Suffix, Var,
};
use full_moon::visitors::VisitorMut;

fn requested(body: &FunctionBody) -> bool {
    let Some(statement) = body.block().stmts().next() else {
        return false;
    };
    if !super::is_attributes_call(statement) {
        return false;
    }
    let Stmt::FunctionCall(call) = statement else {
        return false;
    };
    let suffixes = call.suffixes().collect::<Vec<_>>();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        return false;
    };
    arguments.iter().any(|argument| matches!(argument, Expression::Var(Var::Name(name)) if name.token().to_string() == "NO_UPVALUES"))
}

struct Rewriter {
    entry: String,
}

impl Rewriter {
    fn wrap(&self, target: &str) -> String {
        let entry = &self.entry;
        // NO_OBF lifts a factory rather than the callback itself. The omit
        // registry reuses capture-free entries, so omitting the callback would
        // share its environment across distinct wrappers and misroute calls.
        format!("(function(__cf_target)\nlocal __cf_setenv=setfenv\nif type(__cf_setenv)~=\"function\" then error(\"LUARIS_NO_UPVALUES_REQUIRES_SETFENV\",0) end\nlocal __cf_make=NO_OBF(function() return function(...) return {entry}(...) end end)\nlocal __cf_wrapper=__cf_make()\n__cf_setenv(__cf_wrapper,{{{entry}=__cf_target}})\nreturn __cf_wrapper\nend)(\n{target}\n)")
    }

    fn statement(&self, statement: &Stmt) -> Option<Vec<Stmt>> {
        match statement {
            Stmt::LocalFunction(function) if requested(function.body()) => {
                let name = function.name().token().to_string();
                let target = self.wrap(&format!("function{}", function.body()));
                Some(vec![
                    crate::util::parse_stmt(&format!("local {name}\n"))?,
                    crate::util::parse_stmt(&format!("{name}={target}\n"))?,
                ])
            }
            Stmt::FunctionDeclaration(function) if requested(function.body()) => {
                let mut name = function
                    .name()
                    .names()
                    .iter()
                    .map(|name| name.token().to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                let body = if let Some(method) = function.name().method_name() {
                    name.push('.');
                    name.push_str(&method.token().to_string());
                    crate::method_proxy::explicit_self(function.body())
                } else {
                    function.body().clone()
                };
                Some(vec![crate::util::parse_stmt(&format!(
                    "{name}={}\n",
                    self.wrap(&format!("function{body}"))
                ))?])
            }
            _ => None,
        }
    }
}

impl VisitorMut for Rewriter {
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let target = match &expression {
            Expression::Function(function) if requested(function.body()) => {
                Some(expression.to_string())
            }
            Expression::FunctionCall(call) if matches!(call.prefix(), Prefix::Name(name) if matches!(name.token().to_string().as_str(), "LUARIS_NO_UPVALUES" | "LPH_NO_UPVALUES")) =>
            {
                let suffixes = call.suffixes().collect::<Vec<_>>();
                match suffixes.as_slice() {
                    [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                        arguments,
                        ..
                    }))] if arguments.len() == 1 => {
                        arguments.iter().next().map(ToString::to_string)
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        match target {
            Some(target) => crate::util::parse_expr(&self.wrap(&target))
                .expect("generated zero-upvalue adapter must parse"),
            None => expression,
        }
    }

    fn visit_block_end(&mut self, block: Block) -> Block {
        let mut statements = Vec::new();
        for (statement, semicolon) in block.stmts_with_semicolon().cloned() {
            if let Some(replacements) = self.statement(&statement) {
                let last = replacements.len() - 1;
                for (index, replacement) in replacements.into_iter().enumerate() {
                    statements.push((
                        replacement,
                        if index == last {
                            semicolon.clone()
                        } else {
                            None
                        },
                    ));
                }
            } else {
                statements.push((statement, semicolon));
            }
        }
        block.with_stmts(statements)
    }
}

pub(super) fn rewrite(ast: Ast) -> Ast {
    let identifiers = crate::scope::all_identifier_texts(&ast);
    if !["NO_UPVALUES", "LUARIS_NO_UPVALUES", "LPH_NO_UPVALUES"]
        .iter()
        .any(|name| identifiers.contains(*name))
    {
        return ast;
    }
    let mut entry = "__luaris_no_upvalues_entry".to_owned();
    while identifiers.contains(&entry) {
        entry.push('_');
    }
    let result = Rewriter { entry }.visit_ast(ast);
    // Refresh offsets before the next macro visitor traverses inserted nodes.
    parse(&luaris_ast::print(&result)).expect("zero-upvalue macro expansion must parse")
}

#[cfg(test)]
mod tests {
    use crate::macros::{apply_macros, MacroOptions};

    #[test]
    fn adapts_attributes_and_callable_aliases_without_omitting_the_target() {
        for source in [
            "local function f(x) LUARIS_ATTRIBUTES(NO_UPVALUES) return x end\nreturn f\n",
            "function t:m(x) LPH_ATTRIBUTES(NO_UPVALUES) return self,x end\n",
            "return function(...) LUARIS_ATTRIBUTES(NO_UPVALUES) return ... end\n",
            "return LUARIS_NO_UPVALUES(callback)\n",
            "return LPH_NO_UPVALUES(callback)\n",
        ] {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            assert!(output.contains("NO_OBF(function() return function(...) return __luaris_no_upvalues_entry(...) end end)"), "{output}");
            assert_eq!(output.matches("__cf_setenv(__cf_wrapper").count(), 1);
            assert!(!output.contains("ATTRIBUTES("));
            assert!(!output.contains("NO_VM("));
        }
    }

    #[test]
    fn adapter_global_cannot_capture_a_customer_local() {
        let output = apply_macros("local __luaris_no_upvalues_entry=1\nreturn LUARIS_NO_UPVALUES(function() return __luaris_no_upvalues_entry end)\n", &Default::default()).unwrap();
        assert!(output.contains("return __luaris_no_upvalues_entry_(...)"));
    }

    #[test]
    fn native_and_zero_upvalue_attributes_can_be_combined() {
        let output = apply_macros(
            "local function f() LUARIS_ATTRIBUTES(NO_UPVALUES,VM(NONE)) return 1 end\nreturn f\n",
            &Default::default(),
        )
        .unwrap();
        assert_eq!(output.matches("NO_OBF(").count(), 1);
        assert_eq!(output.matches("!luaris:function:vm:none").count(), 1);
        assert!(!output.contains("ATTRIBUTES("));
    }

    #[test]
    fn every_spelling_still_adapts_and_warns_that_it_is_deprecated() {
        for (source, name) in [
            ("return LUARIS_NO_UPVALUES(callback)\n", "LUARIS_NO_UPVALUES"),
            ("return LPH_NO_UPVALUES(callback)\n", "LPH_NO_UPVALUES"),
            ("return CIPHER_NO_UPVALUES(callback)\n", "LUARIS_NO_UPVALUES"),
            ("local function f(x) LUARIS_ATTRIBUTES(NO_UPVALUES) return x end\nreturn f\n", "NO_UPVALUES"),
        ] {
            let output = crate::macros::apply_macros_with_warnings(source, &MacroOptions::default()).unwrap();
            assert_eq!(output.warnings.len(), 1, "{:?}", output.warnings);
            assert!(output.warnings[0].ends_with(&format!("{name} is deprecated and will be removed in a future update")), "{:?}", output.warnings);
            assert!(output.source.contains("__cf_setenv(__cf_wrapper"), "{}", output.source);
        }
    }
}
