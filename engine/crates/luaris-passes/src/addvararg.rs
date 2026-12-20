//! Rebind fixed-arity parameters from an anonymous incoming tuple.
//!
//! Fixed formal names move into a simultaneous local declaration; existing
//! variadic functions retain their original binding contract. Missing values,
//! surplus arguments, typed bindings and implicit method receivers survive.
//! This changes call shape; it is not a confidentiality boundary by itself.

use std::collections::{HashMap, HashSet};
use crate::scope::function_offset;

use luaris_ast::Transform;
use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{Ast, Block, FunctionBody, Parameter, Stmt};
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::{Visitor, VisitorMut};

#[derive(Default)]
pub struct AddVararg {
    pub lua51: bool,
}

impl Transform for AddVararg {
    fn name(&self) -> &'static str {
        "addvararg"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let arg_scopes = if self.lua51 { lua51_arg_scopes(&ast) } else { HashSet::new() };
        Rewriter { arg_scopes, bindings: Vec::new() }.visit_ast(ast).update_positions()
    }
}

pub fn make_legacy_args_explicit(ast: Ast) -> Ast {
    let decisions = crate::scope::used_legacy_args(&ast);
    if decisions.is_empty() {
        return ast;
    }
    let nil = crate::util::parse_stmt(" local arg=nil\n").unwrap();
    let pack = luaris_ast::provenance::mark_generated_kernels(
        luaris_ast::parse(" local arg=(function(...) return arg end)(...);\n").unwrap(),
    );
    let pack = pack.nodes().stmts_with_semicolon().next().unwrap().clone();

    struct Rewrite {
        decisions: HashMap<usize, bool>,
        nil: Stmt,
        pack: (Stmt, Option<TokenReference>),
    }
    impl VisitorMut for Rewrite {
        fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
            let Some(&with_dots) = self.decisions.get(&function_offset(&body)) else { return body; };
            let (mut statements, last) = crate::util::take_block_statements(body.block().clone());
            let insertion = usize::from(statements.first().is_some_and(|(stmt, _)| crate::macros::is_attributes_call(stmt)));
            let binding = if with_dots { (self.nil.clone(), None) } else { self.pack.clone() };
            statements.insert(insertion, binding);
            body.with_block(Block::new().with_stmts(statements).with_last_stmt(last))
        }
    }

    Rewrite { decisions, nil, pack }.visit_ast(ast).update_positions()
}

fn lua51_arg_scopes(ast: &Ast) -> HashSet<usize> {
    // Lua 5.1 can insert an implicit local named arg into every variadic
    // function. Preserve the binding in that function and any nested closure.
    #[derive(Default)]
    struct ArgScopes {
        frames: Vec<(usize, bool)>,
        affected: HashSet<usize>,
    }
    impl Visitor for ArgScopes {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.frames.push((function_offset(body), false));
        }

        fn visit_token(&mut self, token: &Token) {
            if let Some((_, uses_arg)) = self.frames.last_mut() {
                *uses_arg |= matches!(token.token_type(), TokenType::Identifier { identifier } if identifier.as_str() == "arg");
            }
        }

        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            let (key, uses_arg) = self.frames.pop().expect("function argument scope");
            if uses_arg {
                self.affected.insert(key);
                if let Some((_, captured_arg)) = self.frames.last_mut() {
                    *captured_arg = true;
                }
            }
        }
    }
    let mut scopes = ArgScopes::default();
    scopes.visit_ast(ast);
    scopes.affected
}

struct Rewriter {
    arg_scopes: HashSet<usize>,
    // One frame per function, consumed by that function's own block. Keeping
    // the binding until visit_block gives us ownership of the original body.
    bindings: Vec<Option<Stmt>>,
}

fn is_ellipse(p: &Parameter) -> bool {
    matches!(p, Parameter::Ellipsis(_))
}

impl VisitorMut for Rewriter {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        if body.parameters().iter().last().is_some_and(is_ellipse)
            || self.arg_scopes.contains(&function_offset(&body))
        {
            self.bindings.push(None);
            return body;
        }
        let vararg = Parameter::Ellipsis(TokenReference::symbol("...").expect("... is a symbol"));
        let type_specifiers = body
            .type_specifiers()
            .map(|specifier| specifier.cloned())
            .collect::<Vec<_>>();
        let names = body
            .parameters()
            .iter()
            .map(|param| match param {
                Parameter::Name(name) => name.token().to_string(),
                _ => unreachable!("a fixed-arity parameter is a name"),
            })
            .collect::<Vec<_>>();
        let binding = if names.is_empty() {
            None
        } else {
            let parsed = luaris_ast::parse(&format!("local {}=...\n", names.join(",")))
                .expect("tuple parameter binding");
            let Stmt::LocalAssignment(binding) = parsed.nodes().stmts().next().unwrap() else {
                unreachable!()
            };
            Some(Stmt::LocalAssignment(
                binding.clone().with_type_specifiers(type_specifiers),
            ))
        };
        self.bindings.push(binding);
        let params: Punctuated<Parameter> = [Pair::End(vararg)].into_iter().collect();
        body.with_parameters(params)
            .with_type_specifiers(vec![None])
    }

    fn visit_block(&mut self, block: Block) -> Block {
        match self.bindings.last_mut().and_then(Option::take) {
            Some(binding) => crate::util::prepend_block_statements(block, vec![(binding, None)]),
            None => block,
        }
    }

    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.bindings.pop().expect("function binding frame");
        body
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    #[test]
    fn appends_vararg_and_reparses() {
        let out = print(
            &AddVararg::default()
                .apply(parse("local function f(a, b) return a + b end\nprint(f(1, 2))\n").unwrap()),
        );
        assert!(out.contains("..."), "must add a vararg: {out:?}");
        assert!(parse(&out).is_ok(), "must re-parse: {out:?}");
    }

    #[test]
    fn no_double_vararg() {
        let out = print(
            &AddVararg::default().apply(
                parse("local f = function(...) return select('#', ...) end\nprint(f(1,2,3))\n")
                    .unwrap(),
            ),
        );
        assert_eq!(
            out.matches("...").count(),
            2,
            "existing vararg must not be doubled (decl + select use): {out:?}"
        );
    }

    #[test]
    fn empty_params_get_vararg() {
        let out = print(
            &AddVararg::default().apply(parse("local function g() return 1 end\nprint(g())\n").unwrap()),
        );
        assert!(
            out.contains("(...)") || out.contains("( ...)") || out.contains("...)"),
            "empty params get `...`: {out:?}"
        );
        assert!(parse(&out).is_ok(), "must re-parse: {out:?}");
    }

    #[test]
    fn lua51_keeps_arg_bindings_through_nested_functions() {
        let source = "local function outer(x) local function inner(y) return arg+y end return inner(x) end\nlocal function safe(x) return x end";
        let output = print(&AddVararg { lua51: true }.apply(parse(source).unwrap()));
        assert!(output.contains("outer(x)"));
        assert!(output.contains("inner(y)"));
        assert!(output.contains("safe(...)"));
    }

    #[test]
    fn preserves_typed_parameter_alignment() {
        let out = print(&AddVararg::default().apply(
            parse("local function typed(a: number, b: string): number return a end\n").unwrap(),
        ));
        assert!(out.contains("a: number"), "first type lost: {out:?}");
        assert!(out.contains("b: string"), "second type lost: {out:?}");
        assert!(
            out.contains("(...)") || out.contains("( ...)") || out.contains("...)"),
            "vararg missing: {out:?}"
        );
        assert!(parse(&out).is_ok(), "typed output must reparse: {out:?}");
    }
}
