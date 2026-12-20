//! Lower lexical globals to indexed accesses through their actual environment cells.

use std::collections::HashSet;

use full_moon::{
    ast::{Call, Expression, FunctionArgs, Prefix, Stmt, Suffix},
    node::Node,
    visitors::{Visit, Visitor},
};

pub fn lower(source: &str, include_root: bool) -> Result<std::borrow::Cow<'_, str>, Vec<full_moon::Error>> {
    if !source.contains("_ENV") {
        return Ok(std::borrow::Cow::Borrowed(source));
    }
    let ast = luaris_ast::parse(source)?;
    let bindings = crate::scope::environment_bindings(&ast, include_root);
    if bindings.aliases.is_empty() && bindings.globals.is_empty() {
        return Ok(std::borrow::Cow::Borrowed(source));
    }

    #[derive(Default)]
    struct Context {
        function_heads: HashSet<usize>,
        attributes: HashSet<usize>,
    }
    impl Visitor for Context {
        fn visit_stmt(&mut self, statement: &Stmt) {
            if let Stmt::FunctionDeclaration(function) = statement {
                if let Some(head) = function.name().names().iter().next() {
                    self.function_heads.insert(head.token().start_position().bytes());
                }
            }
            if !crate::macros::is_attributes_call(statement) {
                return;
            }
            let Stmt::FunctionCall(call) = statement else { return; };
            let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))) =
                call.suffixes().next()
            else { return; };
            for attribute in arguments.iter() {
                // Encryption has a runtime key expression. Its ordinary
                // variable reads still use the surrounding lexical environment.
                if let Expression::FunctionCall(call) = attribute {
                    if let Prefix::Name(head) = call.prefix() {
                        if head.token().to_string() == "ENCRYPT" {
                            self.attributes.insert(head.token().start_position().bytes());
                            continue;
                        }
                    }
                }
                self.attributes.extend(attribute.tokens().map(|token| token.token().start_position().bytes()));
            }
        }
    }
    let mut context = Context::default();
    context.visit_ast(&ast);
    let mut edits = bindings.aliases.into_iter()
        .map(|(offset, alias)| (offset, "_ENV".len(), alias))
        .collect::<Vec<_>>();
    for (offset, (alias, name)) in bindings.globals {
        if context.attributes.contains(&offset) || crate::macros::is_compiler_macro(&name) {
            continue;
        }
        let replacement = if context.function_heads.contains(&offset) {
            format!("{alias}.{name}")
        } else {
            format!("{alias}[\"{name}\"]")
        };
        edits.push((offset, name.len(), replacement));
    }
    if let Some(root) = bindings.root {
        let declaration = luaris_ast::provenance::mark_generated_kernels(
            luaris_ast::parse(&format!("local {root}=(function() return _ENV end)();\n"))
                .expect("owned environment bridge"),
        );
        let offset = ast.nodes().stmts_with_semicolon().next()
            .filter(|(statement, _)| crate::macros::is_attributes_call(statement))
            .and_then(|(statement, semicolon)| {
                semicolon.as_ref().map(|token| token.token().end_position().bytes()).or_else(|| {
                    statement.tokens().map(|token| token.token().end_position().bytes()).max()
                })
            })
            .unwrap_or_else(|| {
                if source.starts_with("#!") { source.find('\n').map_or(source.len(), |at| at + 1) }
                else { 0 }
            });
        edits.push((offset, 0, format!("\n{}", luaris_ast::print(&declaration))));
    }
    edits.sort_unstable_by_key(|(at, length, _)| (*at, *length));
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0;
    for (offset, length, replacement) in edits {
        output.push_str(&source[cursor..offset]);
        output.push_str(&replacement);
        cursor = offset + length;
    }
    output.push_str(&source[cursor..]);
    Ok(std::borrow::Cow::Owned(output))
}
