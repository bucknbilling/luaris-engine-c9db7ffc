//! Constructor-local compiler type names. Call only on freshly emitted runtime
//! templates before customer AST/descriptor/packet grafting. This neither marks
//! user expressions trusted nor exempts any initializer from later protection.
use crate::{
    namegen::NameGen,
    scope::all_identifier_texts,
    string_encrypt::{expression_string_bytes, lua_bytes},
    util::{graft_trivia, parse_expr, prepend_block_statements},
};
use full_moon::{
    ast::{Ast, Block, Expression, FunctionBody},
    visitors::VisitorMut,
};
use std::collections::BTreeMap;

fn sentinel(value: &[u8]) -> bool {
    matches!(
        value,
        b"nil"
            | b"boolean"
            | b"number"
            | b"string"
            | b"function"
            | b"userdata"
            | b"thread"
            | b"table"
    )
}

/// At most eight private scalar bindings per outer constructor. Nested runtime
/// routines use the immutable scalar, while the original string initializer is
/// still selected/encoded by ConstantArray normally. No plaintext value cache,
/// customer literal exemption, table mutation, or new runtime API is introduced.
pub(crate) fn bind_runtime_type_literals(ast: Ast, seed: u64) -> Ast {
    struct Bind {
        functions: usize,
        blocks: usize,
        constructor_block: Option<usize>,
        values: BTreeMap<Vec<u8>, String>,
        names: NameGen,
    }
    impl VisitorMut for Bind {
        fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
            if self.functions == 0 {
                self.values.clear();
                self.constructor_block = None;
            }
            self.functions += 1;
            body
        }
        fn visit_block(&mut self, block: Block) -> Block {
            self.blocks += 1;
            if self.functions == 1 && self.constructor_block.is_none() {
                self.constructor_block = Some(self.blocks);
            }
            block
        }
        fn visit_expression(&mut self, expression: Expression) -> Expression {
            if self.functions < 2 {
                return expression;
            }
            let Expression::String(token) = &expression else {
                return expression;
            };
            let Some(value) = expression_string_bytes(&expression) else {
                return expression;
            };
            if !sentinel(&value) {
                return expression;
            }
            let name = self
                .values
                .entry(value)
                .or_insert_with(|| self.names.fresh());
            graft_trivia(
                parse_expr(name).expect("owned type scalar"),
                token.leading_trivia().cloned().collect(),
                token.trailing_trivia().cloned().collect(),
            )
        }
        fn visit_block_end(&mut self, block: Block) -> Block {
            let prefix = self.functions == 1
                && self.constructor_block == Some(self.blocks)
                && !self.values.is_empty();
            self.blocks -= 1;
            if !prefix {
                return block;
            }
            let declarations = self
                .values
                .iter()
                .map(|(value, name)| format!("local {name}={}\n", lua_bytes(value)))
                .collect::<String>();
            let prefix = luaris_ast::parse(&declarations).expect("owned type scalar declarations");
            prepend_block_statements(
                block,
                prefix.nodes().stmts_with_semicolon().cloned().collect(),
            )
        }
        fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
            self.functions -= 1;
            body
        }
    }
    let names = NameGen::new(seed ^ 0x5459_5045_5343_414c, all_identifier_texts(&ast));
    Bind {
        functions: 0,
        blocks: 0,
        constructor_block: None,
        values: BTreeMap::new(),
        names,
    }
    .visit_ast(ast)
}

/// The expression is compiler-owned code only. Packet literals and customer
/// builders are deliberately provided separately by every production caller.
pub(crate) fn bind_runtime_type_expression(source: &str, seed: u64) -> String {
    let ast = luaris_ast::parse(&format!("return {source}")).expect("owned runtime expression");
    let output = luaris_ast::print(&bind_runtime_type_literals(ast, seed));
    output
        .strip_prefix("return ")
        .expect("owned runtime return prefix")
        .to_owned()
}

#[cfg(test)]
mod tests;
