//! Conservative peephole optimization for the full_moon CST.
//!
//! This ports Luaris's `PeepholeOptimize.lua`: remove empty statements, trim
//! redundant trailing nils, fold literal-only binary expressions, and prune
//! branches whose condition is a literal. Every rewrite is deliberately
//! fail-soft. If the rewritten CST does not reparse, the original tree is
//! returned unchanged.
//!
//! Luaris tags numbers emitted by NumbersToExpressions in AST metadata. That
//! metadata cannot survive a full_moon print/parse boundary, so the post pass
//! conservatively treats every parenthesized arithmetic tree as frozen. N2E
//! always emits that shape. The broader, constant-time check may merely miss an
//! optimization on a similarly-shaped user expression; it never changes
//! behaviour and avoids repeatedly rescanning large generated expression trees.

use std::cell::Cell;
use luaris_ast::{parse, print, Transform};
use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{Ast, BinOp, Block, Do, Expression, Stmt, UnOp};
use full_moon::node::Node;
use full_moon::tokenizer::{Symbol, Token};
use full_moon::visitors::VisitorMut;

use crate::util::{graft_trailing, graft_trivia, last_trailing, parse_expr, parse_stmt, take_block_statements};
#[path = "peephole_optimize/literal_lengths.rs"]
mod literal_lengths;

// The customer tree has already passed PRE before expansion. Rewalking a giant
// generated VM/guard tree in POST is redundant and can turn a linear build into
// minutes of immutable CST cloning. Keep POST bounded; final minification still
// removes generated trivia and every protection pass remains active.
const POST_VISITOR_MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeepholeOptimize {
    /// Preserve the syntactic shape emitted by NumbersToExpressions.
    pub preserve_obfuscated_numbers: bool,
    skipped_large_tree: Cell<bool>,
}

impl PeepholeOptimize {
    /// Optimizer used before literal obfuscation.
    pub const PRE: Self = Self {
        preserve_obfuscated_numbers: false,
        skipped_large_tree: Cell::new(false),
    };
    /// Optimizer used after literal obfuscation.
    pub const POST: Self = Self {
        preserve_obfuscated_numbers: true,
        skipped_large_tree: Cell::new(false),
    };
}

impl Default for PeepholeOptimize {
    fn default() -> Self {
        Self::PRE
    }
}

impl Transform for PeepholeOptimize {
    fn name(&self) -> &'static str {
        "peephole_optimize"
    }

    fn apply(&self, ast: Ast) -> Ast {
        // The size guard only needs the final token's end offset. `tokens().last()`
        // drives the whole O(n^2) forward iterator (full_moon pops from the front
        // of a growing frontier); `next_back()` walks just the right spine, so the
        // early skip that protects huge post-VM trees no longer costs more than
        // the pass it is skipping.
        let skip = self.preserve_obfuscated_numbers
            && ast
                .nodes()
                .tokens()
                .next_back()
                .is_some_and(|token| token.token().end_position().bytes() > POST_VISITOR_MAX_BYTES);
        self.skipped_large_tree.set(skip);
        if skip {
            return ast;
        }
        let ast = if self.preserve_obfuscated_numbers { ast } else { literal_lengths::apply(ast) };
        let rewritten = Optimizer {
            preserve_obfuscated_numbers: self.preserve_obfuscated_numbers,
            frozen_stack: Vec::new(),
        }
        .visit_ast(ast);

        // CST surgery should already be valid. Reparse is a final fail-closed
        // gate against trivia/semicolon edge cases at statement boundaries.
        parse(&print(&rewritten)).expect("optimized AST must parse; refusing a silent recovery")
    }

    fn skipped_reason(&self) -> Option<&'static str> {
        self.skipped_large_tree.get().then_some("post peephole optimization exceeded its 2 MiB input budget")
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Constant {
    Nil,
    Bool(bool),
    Number { value: f64, integer: bool },
    String(String),
}

fn simple_string(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 2
        || !matches!(
            (bytes[0], bytes[bytes.len() - 1]),
            (b'"', b'"') | (b'\'', b'\'')
        )
    {
        return None;
    }
    let body = &text[1..text.len() - 1];
    if body.contains(['\\', '\n', '\r']) {
        return None;
    }
    Some(body.to_owned())
}

const MAX_PORTABLE_INTEGER: f64 = 9_007_199_254_740_991.0;

fn simple_number(text: &str) -> Option<Constant> {
    // Rust and Luau agree on ordinary decimal/scientific literals. Hex,
    // binary, separators and infinities are intentionally left alone.
    if text.starts_with("0x")
        || text.starts_with("0X")
        || text.starts_with("0b")
        || text.starts_with("0B")
        || text.contains('_')
    {
        return None;
    }
    let integer = text.bytes().all(|byte| byte.is_ascii_digit());
    let normalized;
    let text = if text.starts_with('.') {
        normalized = format!("0{text}");
        &normalized
    } else if text.ends_with('.') {
        normalized = format!("{text}0");
        &normalized
    } else {
        text
    };
    let value: f64 = text.parse().ok()?;
    (value.is_finite() && (!integer || value <= MAX_PORTABLE_INTEGER))
        .then_some(Constant::Number { value, integer })
}

fn constant(expr: &Expression) -> Option<Constant> {
    match expr {
        Expression::Parentheses { expression, .. } => constant(expression),
        Expression::Number(token) => {
            simple_number(&token.token().to_string())
        }
        Expression::String(token) => {
            simple_string(&token.token().to_string()).map(Constant::String)
        }
        Expression::Symbol(token) => match token.token().to_string().as_str() {
            "nil" => Some(Constant::Nil),
            "true" => Some(Constant::Bool(true)),
            "false" => Some(Constant::Bool(false)),
            _ => None,
        },
        _ => None,
    }
}

fn truthy(expr: &Expression) -> Option<bool> {
    match constant(expr)? {
        Constant::Nil | Constant::Bool(false) => Some(false),
        _ => Some(true),
    }
}

fn is_nil(expr: &Expression) -> bool {
    matches!(constant(expr), Some(Constant::Nil))
}

fn is_multi_return(expr: &Expression) -> bool {
    match expr {
        Expression::FunctionCall(_) => true,
        Expression::Symbol(token) => token.token().to_string() == "...",
        _ => false,
    }
}

fn trim_trailing_nils(expressions: &Punctuated<Expression>) -> Option<Punctuated<Expression>> {
    if expressions.len() <= 1 {
        return None;
    }
    let values: Vec<&Expression> = expressions.iter().collect();
    let mut keep = values.len();
    while keep > 1 && is_nil(values[keep - 1]) {
        if is_multi_return(values[keep - 2]) {
            break;
        }
        keep -= 1;
    }
    if keep == values.len() {
        return None;
    }

    let mut pairs: Vec<Pair<Expression>> = expressions.pairs().take(keep).cloned().collect();
    if let Some(last) = pairs.pop() {
        // The removed final nil owns the statement's newline/comment trivia.
        // Move that trivia to the new final expression or the next statement
        // can fuse, making the reparse safety gate correctly reject the edit.
        pairs.push(Pair::End(graft_trailing(
            last.into_value(),
            last_trailing(expressions),
        )));
    }
    Some(pairs.into_iter().collect())
}

fn is_arithmetic(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::Plus(_)
            | BinOp::Minus(_)
            | BinOp::Star(_)
            | BinOp::Slash(_)
            | BinOp::Percent(_)
            | BinOp::Caret(_)
    )
}

fn frozen_number_root(expr: &Expression) -> bool {
    let Expression::Parentheses { expression, .. } = expr else {
        return false;
    };
    matches!(expression.as_ref(), Expression::BinaryOperator { binop, .. } if is_arithmetic(binop))
}

fn lua_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn number_source(value: f64, integer: bool) -> Option<String> {
    if !value.is_finite() || (integer && value.abs() > MAX_PORTABLE_INTEGER) {
        return None;
    }
    if value == 0.0 && value.is_sign_negative() {
        return Some("-0.0".to_owned());
    }
    let mut text = value.to_string();
    if !integer && !text.contains(['.', 'e', 'E']) {
        text.push_str(".0");
    }
    Some(text)
}

fn replacement_source(op: &BinOp, left: &Constant, right: &Constant) -> Option<String> {
    use Constant::*;

    let boolean = |value: bool| Some(if value { "true" } else { "false" }.to_owned());
    match op {
        BinOp::TwoEqual(_) | BinOp::TildeEqual(_) => {
            let equal = match (left, right) {
                (Nil, Nil) => true,
                (Bool(a), Bool(b)) => a == b,
                (Number { value: a, .. }, Number { value: b, .. }) => a == b,
                (String(a), String(b)) => a == b,
                // Literal values of different primitive types are never equal.
                _ => false,
            };
            boolean(if matches!(op, BinOp::TildeEqual(_)) {
                !equal
            } else {
                equal
            })
        }
        BinOp::LessThan(_)
        | BinOp::LessThanEqual(_)
        | BinOp::GreaterThan(_)
        | BinOp::GreaterThanEqual(_) => {
            let ordering = match (left, right) {
                (Number { value: a, .. }, Number { value: b, .. }) => a.partial_cmp(b),
                // Standard Lua orders strings using the runtime locale.
                _ => None,
            }?;
            let value = match op {
                BinOp::LessThan(_) => ordering.is_lt(),
                BinOp::LessThanEqual(_) => !ordering.is_gt(),
                BinOp::GreaterThan(_) => ordering.is_gt(),
                BinOp::GreaterThanEqual(_) => !ordering.is_lt(),
                _ => unreachable!(),
            };
            boolean(value)
        }
        BinOp::TwoDots(_) => match (left, right) {
            (String(a), String(b)) => Some(lua_quote(&format!("{a}{b}"))),
            _ => None,
        },
        BinOp::Plus(_)
        | BinOp::Minus(_)
        | BinOp::Star(_)
        | BinOp::Slash(_)
        | BinOp::Percent(_) => {
            let (Number { value: a, integer: ai }, Number { value: b, integer: bi }) = (left, right) else {
                return None;
            };
            let integer = *ai && *bi && !matches!(op, BinOp::Slash(_));
            let value = match op {
                BinOp::Plus(_) => a + b,
                BinOp::Minus(_) => a - b,
                BinOp::Star(_) => a * b,
                BinOp::Slash(_) if *b != 0.0 => a / b,
                _ => return None,
            };
            number_source(value, integer)
        }
        // Host powi precision is unspecified; the target compiler owns powers.
        _ => None,
    }
}

fn fold_expression(expr: Expression) -> Expression {
    let replacement = match &expr {
        Expression::UnaryOperator { unop: UnOp::Not(_), expression } => {
            truthy(expression).and_then(|value| parse_expr(if value { "false" } else { "true" }))
        }
        Expression::BinaryOperator { lhs, binop, rhs } => match binop {
            // A live right operand must stay scalar. A bare call can return many values.
            BinOp::And(_) | BinOp::Or(_) => truthy(lhs).and_then(|left_truth| {
                if left_truth == matches!(binop, BinOp::Or(_)) {
                    Some(lhs.as_ref().clone())
                } else {
                    constant(rhs).map(|_| rhs.as_ref().clone())
                }
            }),
            _ => constant(lhs).and_then(|left| {
                let right = constant(rhs)?;
                parse_expr(&replacement_source(binop, &left, &right)?)
            }),
        },
        _ => None,
    };
    let Some(replacement) = replacement else {
        return expr;
    };
    let leading: Vec<Token> = expr
        .tokens()
        .next()
        .map(|token| token.leading_trivia().cloned().collect())
        .unwrap_or_default();
    graft_trivia(replacement, leading, last_trailing(&expr))
}

fn empty_do(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Do(block) if block.block().stmts().next().is_none() && block.block().last_stmt().is_none())
}

fn loop_control_in(block: &Block) -> bool {
    // Conservatively retain the repeat if *any* nested token is loop control.
    // A break belonging to a nested loop would technically be safe, but
    // missing that optimization is preferable to moving a repeat-owned break
    // into a plain do block where it would be invalid.
    block.tokens().any(|token| {
        let text = token.token().to_string();
        text == "break" || text == "continue"
    })
}

struct Optimizer {
    preserve_obfuscated_numbers: bool,
    // VisitorMut has pre/post expression callbacks. Carrying this stack lets a
    // frozen parent suppress folding anywhere in its subtree.
    frozen_stack: Vec<bool>,
}

impl VisitorMut for Optimizer {
    fn visit_expression(&mut self, expression: Expression) -> Expression {
        let inherited = self.frozen_stack.last().copied().unwrap_or(false);
        let frozen =
            inherited || (self.preserve_obfuscated_numbers && frozen_number_root(&expression));
        self.frozen_stack.push(frozen);
        expression
    }

    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let frozen = self.frozen_stack.pop().unwrap_or(false);
        if frozen {
            expression
        } else {
            fold_expression(expression)
        }
    }

    fn visit_stmt_end(&mut self, stmt: Stmt) -> Stmt {
        // Full_moon's statement post-hook is the stable ownership boundary for
        // list replacement (and matches the other luaris CST passes).
        let stmt = match stmt {
            Stmt::Assignment(assignment) => match trim_trailing_nils(assignment.expressions()) {
                Some(expressions) => Stmt::Assignment(assignment.with_expressions(expressions)),
                None => Stmt::Assignment(assignment),
            },
            Stmt::LocalAssignment(assignment) => {
                match trim_trailing_nils(assignment.expressions()) {
                    Some(expressions) => {
                        Stmt::LocalAssignment(assignment.with_expressions(expressions))
                    }
                    None => Stmt::LocalAssignment(assignment),
                }
            }
            other => other,
        };
        let trailing = last_trailing(&stmt);
        match &stmt {
            Stmt::If(branch) => match truthy(branch.condition()) {
                Some(true) => crate::util::graft_trailing(
                    Stmt::Do(Do::new().with_block(branch.block().clone())),
                    trailing,
                ),
                Some(false) if branch.else_if().is_none_or(Vec::is_empty) => {
                    match branch.else_block() {
                        Some(block) => crate::util::graft_trailing(
                            Stmt::Do(Do::new().with_block(block.clone())),
                            trailing,
                        ),
                        None => Stmt::Do(Do::new()),
                    }
                }
                _ => stmt,
            },
            Stmt::While(loop_stmt) if truthy(loop_stmt.condition()) == Some(false) => {
                Stmt::Do(Do::new())
            }
            Stmt::Repeat(loop_stmt)
                if truthy(loop_stmt.until()) == Some(true)
                    && !loop_control_in(loop_stmt.block()) =>
            {
                crate::util::graft_trailing(
                    Stmt::Do(Do::new().with_block(loop_stmt.block().clone())),
                    trailing,
                )
            }
            _ => stmt,
        }
    }

    fn visit_block_end(&mut self, block: Block) -> Block {
        if !block.stmts().any(empty_do) {
            return block;
        }
        let (original, last) = take_block_statements(block);
        let mut input = original.into_iter().peekable();
        let mut statements = Vec::new();
        while let Some((stmt, semicolon)) = input.next() {
            if !empty_do(&stmt) {
                statements.push((stmt, semicolon));
            } else if input.peek().is_some_and(|(next, _)| {
                next.tokens().next().is_some_and(|token| token.is_symbol(Symbol::LeftParen))
            }) {
                // Removing the last barrier before a parenthesized statement can
                // turn it into call arguments on the preceding statement. A bare
                // Do::new() prints `doend`, which would become that call's callee.
                statements.push((parse_stmt(" do end ").expect("spaced barrier parses"), semicolon));
            }
        }
        Block::new().with_stmts(statements).with_last_stmt(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_numbers_only_with_portable_precision_and_subtypes() {
        let source = "return 1.0+2.0, 4/2, 2+5, 9007199254740991+2, 9007199254740992==9007199254740993";
        let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
        assert_eq!(output.split_whitespace().collect::<String>(),
            "return3.0,2.0,7,9007199254740991+2,9007199254740992==9007199254740993");
    }

    #[test]
    fn drops_only_unreachable_logical_operands() {
        let source = "return false and dead(), nil and dead(), 0 or dead(), '' or dead(), true and live(), false or live(), flag and live()";
        let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
        assert!(!output.contains("dead"));
        assert_eq!(output.split_whitespace().collect::<String>(), "returnfalse,nil,0,'',trueandlive(),falseorlive(),flagandlive()");
    }

    #[test]
    fn folds_literal_negation_without_dropping_live_calls() {
        let source = "if not 0 then dead() end return not nil, not false, not '', not (not true), not live()";
        let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
        assert_eq!(output.split_whitespace().collect::<String>(), "returntrue,true,false,true,notlive()");
    }

    #[test]
    fn folding_keeps_the_separator_after_a_delimited_dead_operand() {
        // The dropped operand ends in `)`, `]` or `}`; its trailing space must survive.
        for (source, expected) in [
            ("return (false and (2) or x)", "return (false or x)"),
            ("return false and f(1) or x", "return false or x"),
            ("return nil and t[1] or x", "return nil or x"),
            ("return false and {} or x", "return false or x"),
            ("if false and f() then g() end return x", "return x"),
            ("while true and f() do g() end", "while true and f() do g() end"),
            ("local a = true and (x) return a", "local a = true and (x) return a"),
        ] {
            let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
            assert!(parse(&output).is_ok(), "{source} => {output}");
            assert_eq!(output.split_whitespace().collect::<Vec<_>>(), expected.split_whitespace().collect::<Vec<_>>(), "{source}");
        }
    }

    #[test]
    fn dead_statement_before_a_parenthesized_call_leaves_a_real_barrier() {
        for source in [
            "local n = 0 if false then n = 1 end (print)(n)",
            "local n = 0 while false do n = 1 end (print)(n)",
            "f() if nil then g() end (h)()",
        ] {
            let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
            assert!(!output.contains("doend"), "{source} => {output}");
            assert!(output.split_whitespace().collect::<String>().contains("doend("), "{source} => {output}");
            assert!(parse(&output).is_ok(), "{source} => {output}");
        }
    }

    #[test]
    fn leaves_locale_sensitive_string_ordering_to_the_host() {
        let source = "return 'a'<'B', 'a'>='B', 'a'=='a'";
        let output = print(&PeepholeOptimize::PRE.apply(parse(source).unwrap()));
        assert!(output.contains("'a'<'B'"));
        assert!(output.contains("'a'>='B'"));
        assert!(!output.contains("=="));
    }

    #[test]
    fn post_budget_skips_redundant_multi_megabyte_generated_trees() {
        let source = format!(
            "--{}\nreturn 1+2\n",
            "generated".repeat(POST_VISITOR_MAX_BYTES / 9 + 1)
        );
        let ast = parse(&source).expect("large generated fixture parses");
        let post = PeepholeOptimize::POST;
        let output = print(&post.apply(ast));
        assert!(post.skipped_reason().is_some());
        assert!(output.ends_with("return 1+2\n"));
        post.apply(parse("return 1+2").unwrap());
        assert!(post.skipped_reason().is_none());
    }
}
