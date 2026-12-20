//! WrapInFunction: obtain a private entry closure from a scope factory, then
//! forward the original chunk tuple to that entry.
//! `return` preserves a ModuleScript's value (dropping it would break Roblox
//! modules), including nil holes and multiple return values. The anonymous
//! variadic call introduces no names, globals, argument tables, or numeric work.
//!
//! This is a structural scope layer, not encryption or an integrity check.
//! An extra function frame necessarily changes stack/debug introspection and
//! adds two lexical function levels; the factory returns before entry runs.
//! Source that
//! relies on exact caller frames must disable this pass. Existing pass budgets
//! and the CLI's large parser stack still apply; this pass does not deepen
//! customer expressions or recursively wrap their nested functions.

use std::collections::HashSet;
use luaris_ast::{parse, Transform};
use full_moon::ast::{Ast, Expression, FunctionBody, Parameter};
use full_moon::tokenizer::{Symbol, Token, TokenReference, TokenType};
use full_moon::visitors::{VisitMut, Visitor, VisitorMut};

pub struct WrapInFunction;

/// Final structural shell: a seeded table method invoking the complete chunk.
/// The inner variadic function keeps the receiver out of customer registers.
pub struct WrapInTable {
    pub seed: u64,
}

/// Optional whole-chunk callable table. This is additional indirection, not
/// encryption or a boundary against a host that can inspect raw metatables.
/// Requires the host's setmetatable and adds observable call/debug frames.
pub struct WrapInCallableTable {
    pub seed: u64,
    pub lock_metatable: bool,
}

impl Transform for WrapInCallableTable {
    fn name(&self) -> &'static str { "wrap_in_callable_table" }

    fn apply(&self, ast: Ast) -> Ast {
        let mut names = crate::namegen::NameGen::new(
            self.seed ^ 0x4341_4C4C_5441_424C,
            crate::scope::all_identifier_texts(&ast),
        );
        let receiver = names.fresh();
        let lock = if self.lock_metatable { ",__metatable=false" } else { "" };
        // Keep the implicit receiver in a separate lexical function. Merely
        // naming it `self` would capture a customer's free global of that name.
        // No packing, pcall, coroutine adapter, or result truncation here.
        let template = parse(&format!(
            "return setmetatable({{}},{{__call=function({receiver},...) return (function(...)\nend)(...) end{lock}}})(...)\n"
        )).expect("callable table wrapper template must parse");
        wrap_with_template(ast, template)
    }
}

impl Transform for WrapInTable {
    fn name(&self) -> &'static str {
        "wrap_in_table"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let mut names = crate::namegen::NameGen::new(
            self.seed ^ 0x5441_424C_4557_5241,
            crate::scope::all_identifier_texts(&ast),
        );
        let method = names.fresh();
        let receiver = names.fresh();
        let template = parse(&format!(
            "return ({{{method}=function({receiver},...) return (function(...)\nend)(...) end}}):{method}(...)\n"
        )).expect("table wrapper template must parse");
        wrap_with_template(ast, template)
    }
}

fn with_leading(token: &TokenReference, leading: Vec<Token>) -> TokenReference {
    TokenReference::new(
        leading,
        token.token().clone(),
        token.trailing_trivia().cloned().collect(),
    )
}

impl Transform for WrapInFunction {
    fn name(&self) -> &'static str {
        "wrap_in_function"
    }

    fn apply(&self, ast: Ast) -> Ast {
        // Only the fixed, tiny shell is parsed. A broken internal template is
        // an invariant failure, never permission to silently omit protection.
        let template = parse("return (function() return function(...)\nend end)()(...)\n")
            .expect("WrapInFunction's static template must parse");
        wrap_with_template(ast, template)
    }
}

pub enum Lua51Wrapper {
    Function,
    Table(WrapInTable),
    Callable(WrapInCallableTable),
}

impl Transform for Lua51Wrapper {
    fn name(&self) -> &'static str {
        match self {
            Self::Function => WrapInFunction.name(),
            Self::Table(wrapper) => wrapper.name(),
            Self::Callable(wrapper) => wrapper.name(),
        }
    }

    fn apply(&self, ast: Ast) -> Ast {
        let reserved = crate::scope::all_identifier_texts(&ast);
        if !reserved.contains("arg") || !references_chunk_arg(&ast) {
            return match self {
                Self::Function => WrapInFunction.apply(ast),
                Self::Table(wrapper) => wrapper.apply(ast),
                Self::Callable(wrapper) => wrapper.apply(ast),
            };
        }

        // The main chunk has no implicit arg, but every explicit Lua 5.1
        // variadic function introduces one. Define the body at chunk scope.
        let seed = match self {
            Self::Function => 0,
            Self::Table(wrapper) => wrapper.seed,
            Self::Callable(wrapper) => wrapper.seed,
        };
        let mut names = crate::namegen::NameGen::new(seed ^ 0x4152_475f_4c55_4135, reserved);
        let entry = names.fresh();
        let mut root_dots = RootDots::default();
        root_dots.visit_ast(&ast);
        let (ast, prelude) = if root_dots.found {
            let arguments = names.fresh();
            let unpacker = names.fresh();
            let invocation = crate::util::parse_expr(&format!("{unpacker}({arguments},1,{arguments}.n)")).unwrap();
            let ast = ReplaceRootDots { depth: 0, invocation }.visit_ast(ast);
            (ast, format!("local {arguments},{unpacker}={{n=select('#',...),...}},unpack;"))
        } else {
            (ast, String::new())
        };
        let receiver = names.fresh();
        let invoke = match self {
            Self::Function => format!("return {entry}()"),
            Self::Table(_) => {
                let method = names.fresh();
                format!("return ({{{method}=function({receiver}) return {entry}() end}}):{method}()")
            }
            Self::Callable(wrapper) => {
                let lock = if wrapper.lock_metatable { ",__metatable=false" } else { "" };
                format!("return setmetatable({{}},{{__call=function({receiver}) return {entry}() end{lock}}})()")
            }
        };
        let template = parse(&format!("{prelude}local {entry}=(function() return function()\nend end)();{invoke}\n"))
            .expect("Lua 5.1 wrapper template must parse");
        wrap_with_template(ast, template)
    }
}

fn references_chunk_arg(ast: &Ast) -> bool {
    let globals = crate::scope::analyze(ast, 0);
    let offsets = globals.global_reads.iter().chain(&globals.global_writes)
        .filter_map(|(offset, name)| (name == "arg").then_some(*offset))
        .collect::<HashSet<_>>();
    if offsets.is_empty() {
        return false;
    }

    struct GlobalArg<'a> {
        offsets: &'a HashSet<usize>,
        variadic_depth: usize,
        found: bool,
    }
    impl Visitor for GlobalArg<'_> {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            if body.parameters().iter().any(|param| matches!(param, Parameter::Ellipsis(_))) {
                self.variadic_depth += 1;
            }
        }

        fn visit_function_body_end(&mut self, body: &FunctionBody) {
            if body.parameters().iter().any(|param| matches!(param, Parameter::Ellipsis(_))) {
                self.variadic_depth -= 1;
            }
        }

        fn visit_identifier(&mut self, token: &Token) {
            self.found |= self.variadic_depth == 0 && self.offsets.contains(&token.start_position().bytes());
        }
    }
    let mut scan = GlobalArg { offsets: &offsets, variadic_depth: 0, found: false };
    scan.visit_ast(ast);
    scan.found
}

#[derive(Default)]
struct RootDots {
    depth: usize,
    found: bool,
}

fn is_dots(expression: &Expression) -> bool {
    matches!(expression, Expression::Symbol(token) if token.is_symbol(Symbol::Ellipsis))
}

impl Visitor for RootDots {
    fn visit_function_body(&mut self, _: &FunctionBody) { self.depth += 1; }
    fn visit_function_body_end(&mut self, _: &FunctionBody) { self.depth -= 1; }
    fn visit_expression(&mut self, expression: &Expression) {
        self.found |= self.depth == 0 && is_dots(expression);
    }
}

struct ReplaceRootDots {
    depth: usize,
    invocation: Expression,
}

impl VisitorMut for ReplaceRootDots {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        self.depth += 1;
        body
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.depth -= 1;
        body
    }
    fn visit_expression(&mut self, expression: Expression) -> Expression {
        if self.depth == 0 && is_dots(&expression) {
            let Expression::Symbol(token) = expression else { unreachable!() };
            let mut leading = token.leading_trivia().cloned().collect::<Vec<_>>();
            let mut trailing = token.trailing_trivia().cloned().collect::<Vec<_>>();
            leading.push(Token::new(TokenType::spaces(1)));
            trailing.insert(0, Token::new(TokenType::spaces(1)));
            return crate::util::graft_trivia(self.invocation.clone(), leading, trailing);
        }
        expression
    }
}

fn wrap_with_template(mut ast: Ast, template: Ast) -> Ast {
    let block = std::mem::take(ast.nodes_mut());

    // Keep file-level trivia (especially shebangs and --! directives) at
    // the start of the file. Move the body rather than cloning it. EOF owns
    // all trivia for empty/comment-only chunks and may own a final comment
    // after the last statement of a nonempty chunk.
    #[derive(Default)]
    struct Header {
        leading: Option<Vec<Token>>,
    }
    impl VisitorMut for Header {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            if self.leading.is_some() {
                return token;
            }
            self.leading = Some(token.leading_trivia().cloned().collect());
            with_leading(&token, Vec::new())
        }
    }
    let mut header = Header::default();
    let block = block.visit_mut(&mut header);
    let mut eof: Vec<Token> = ast
        .eof()
        .leading_trivia()
        .chain(ast.eof().trailing_trivia())
        .cloned()
        .collect();
    let mut leading = header.leading.unwrap_or_else(|| std::mem::take(&mut eof));
    if !leading.is_empty() {
        // A comment-only header need not have a terminating newline.
        leading.push(Token::new(TokenType::Whitespace {
            characters: "\n".into(),
        }));
    }
    // Always separate the body (or its final single-line comment) from
    // `end`, independent of source trailing whitespace or a later minify.
    eof.push(Token::new(TokenType::Whitespace {
        characters: "\n".into(),
    }));
    struct Insert {
        block: Option<full_moon::ast::Block>,
        leading: Option<Vec<Token>>,
        eof: Vec<Token>,
    }
    impl VisitorMut for Insert {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            match self.leading.take() {
                Some(leading) => with_leading(&token, leading),
                None => token,
            }
        }

        fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
            if self.block.is_none() {
                return body;
            }
            // Insert after visiting the empty shell, so this visitor never
            // traverses or accidentally targets a customer function.
            let end = with_leading(body.end_token(), std::mem::take(&mut self.eof));
            body.with_end_token(end).with_block(
                self.block
                    .take()
                    .expect("wrapper template must contain an insertion function"),
            )
        }
    }
    let mut insert = Insert {
        block: Some(block),
        leading: Some(leading),
        eof,
    };
    let wrapped = insert.visit_ast(template);
    assert!(
        insert.block.is_none(),
        "WrapInFunction must insert the customer block"
    );
    // Offset-keyed passes must work immediately after wrapping, including
    // custom pass orders. This linear walk avoids a whole-source reparse.
    wrapped.update_positions()
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::print;

    #[test]
    fn preserves_module_return() {
        let out = print(&WrapInFunction.apply(parse("local t = {v = 5}\nreturn t\n").unwrap()));
        assert!(out.contains("function(...)"), "must wrap: {out:?}");
        assert!(
            out.trim_start().starts_with("return"),
            "must return the wrapper: {out:?}"
        );
        assert!(parse(&out).is_ok());
    }

    #[test]
    fn forwards_chunk_varargs() {
        let out = print(&WrapInFunction.apply(parse("local first = ...\nreturn first\n").unwrap()));
        assert!(
            out.contains("end)()(...)"),
            "wrapper call must forward varargs: {out:?}"
        );
        assert_eq!(
            out.matches("...").count(),
            3,
            "declaration, body and call must retain varargs: {out:?}"
        );
        assert!(parse(&out).is_ok());
    }

    #[test]
    fn standalone_output_handles_missing_newlines_and_comments() {
        for source in [
            "return 1",
            "return",
            "local x=true",
            "return ...",
            "print(1)-- trailing",
            "return 1-- trailing",
            "-- only comment",
            "--[[only long comment]]",
            "",
            " \r\n\t",
            "return 1\n-- EOF marker",
            "return 1;-- semicolon comment",
        ] {
            let out = print(&WrapInFunction.apply(parse(source).unwrap()));
            assert!(
                parse(&out).is_ok(),
                "invalid wrapper for {source:?}: {out:?}"
            );
            for marker in [
                "trailing",
                "only comment",
                "only long comment",
                "EOF marker",
                "semicolon comment",
            ] {
                if source.contains(marker) {
                    assert_eq!(
                        out.matches(marker).count(),
                        1,
                        "lost/duplicated {marker}: {out:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn keeps_file_headers_before_the_wrapper() {
        for source in [
            "#!/usr/bin/env luau\nreturn 1",
            "#!/usr/bin/env luau\n-- header only",
            "--!strict\n--!native\nreturn 1",
        ] {
            let out = print(&WrapInFunction.apply(parse(source).unwrap()));
            let first_line = source.lines().next().unwrap();
            assert!(
                out.starts_with(first_line),
                "header moved inside function: {out:?}"
            );
            assert!(parse(&out).is_ok(), "invalid file header: {out:?}");
        }
    }

    #[test]
    fn preserves_trivia_for_every_top_level_statement_shape() {
        for statement in [
            "local x=1",
            "x=1",
            "x+=1",
            "print(1)",
            "local function f() return 1 end",
            "function f() return 1 end",
            "if true then print(1) end",
            "do print(1) end",
            "while false do end",
            "repeat print(1) until true",
            "for i=1,2 do print(i) end",
            "for k,v in pairs({}) do print(k,v) end",
            "type T = number",
            "export type T = number",
            "return function() end",
        ] {
            let source = format!("--!strict\r\n-- header\r\n{statement}\r\n-- EOF 🙂");
            let output = print(&WrapInFunction.apply(parse(&source).unwrap()));
            assert!(
                output.starts_with("--!strict\r\n-- header\r\n"),
                "{output:?}"
            );
            assert!(output.contains(statement), "body changed: {output:?}");
            assert_eq!(
                output.matches("-- EOF 🙂").count(),
                1,
                "EOF lost: {output:?}"
            );
            assert!(parse(&output).is_ok(), "invalid output: {output:?}");
        }
    }

    #[test]
    fn rebases_body_positions_before_offset_keyed_passes() {
        use full_moon::node::Node;
        let ast = WrapInFunction.apply(
            parse("-- header 🙂\r\nlocal x = 1\r\nreturn function() return x end\r\n-- EOF")
                .unwrap(),
        );
        let reparsed = parse(&print(&ast)).unwrap();
        let positions = |ast: &Ast| {
            ast.nodes()
                .tokens()
                .map(|token| {
                    (
                        token.token().start_position().bytes(),
                        token.token().end_position().bytes(),
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(positions(&ast), positions(&reparsed));
    }
}
