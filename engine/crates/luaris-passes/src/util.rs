//! Shared building blocks for literal-obfuscation passes.

use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{
    Ast, Block, Call, Do, Expression, FunctionArgs, FunctionCall, Index, LastStmt, Prefix, Return, Stmt, Suffix, Var,
    VarExpression,
};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference};
use full_moon::visitors::{Visit, VisitMut, Visitor, VisitorMut};

/// Environment expression for routed global reads and writes.
///
/// Prefers the executor's shared `getgenv()` table so separately loaded tree
/// bundles share one environment, but only when it resolves the standard
/// library. A bare `getgenv()` table without it falls back to the chunk's own
/// environment, then `_G`. A plain table is returned (no proxy metamethods):
/// a per-read `__index` closure cost about 11x on global-heavy loops.
pub const SHARED_ENVIRONMENT_EXPR: &str = "((function(f,g) \
if type(f)~=\"table\" then f=nil end \
if type(g)~=\"table\" then g=nil end \
if g and g~=f then \
local ok,lib=pcall(function() return g.string end) \
if not ok or type(lib)~=\"table\" then g=nil end \
end \
return g or f or _G \
end)(getfenv and getfenv(),getgenv and getgenv()))";

/// Chunk name for a loader layer's inner `loadstring`: the running chunk's
/// own short source, so runtime errors in the decrypted layer report the
/// customer's chunk name. Without it Luau names the layer after its first
/// source bytes and every error message leaks a slice of decrypted code.
/// Evaluates to nil (default naming) where `debug.info` is unavailable.
pub const LAYER_CHUNK_NAME_EXPR: &str = "(function() local ok,n=pcall(function() return debug.info(1,\"s\") end) if ok and type(n)==\"string\" then return \"=\"..n end end)()";

/// Prepend a small prelude's statements onto the front of `ast`'s top-level
/// chunk without reprinting and reparsing the (potentially multi-megabyte)
/// body. Passes that hoist constants or metatables emit a compact prelude and
/// then need it above a huge already-transformed body; splicing the prelude's
/// parsed statements is bounded by the prelude, where the previous
/// `parse(prelude + print(body))` paid for the whole body on every such pass.
///
/// The body, including its trailing `return`, is moved instead of cloned.
/// Invalid generated
/// preludes fail the build; their definitions must never be silently omitted.
pub fn prepend_chunk_prelude(mut ast: Ast, prelude: &str) -> Ast {
    match luaris_ast::parse(prelude) {
        Ok(prelude_ast) => {
            let stmts: Vec<(Stmt, Option<TokenReference>)> = prelude_ast
                .nodes()
                .stmts_with_semicolon()
                .map(|(statement, semicolon)| (statement.clone(), semicolon.clone()))
                .collect();
            let base = std::mem::take(ast.nodes_mut());
            ast.with_nodes(prepend_block_statements(base, stmts))
        }
        Err(errors) => panic!("generated prelude failed to parse: {errors:?}"),
    }
}

/// Splice a prefix without copying or descending into the block's subtrees.
/// full_moon exposes borrowed statement iterators but no consuming iterator.
/// Its owning visitor lets us take each root statement and replace it with an
/// empty node before traversal would reach its children. Only the small root
/// semicolon tokens need cloning; nested bodies and the last statement move.
pub fn prepend_block_statements(
    block: Block,
    mut prefix: Vec<(Stmt, Option<TokenReference>)>,
) -> Block {
    if prefix.is_empty() {
        return block;
    }
    let (statements, last) = take_block_statements(block);
    prefix.extend(statements);
    Block::new().with_stmts(prefix).with_last_stmt(last)
}

/// Move direct statements out before the owning visitor descends into their bodies.
pub(crate) fn take_block_statements(
    block: Block,
) -> (Vec<(Stmt, Option<TokenReference>)>, Option<(LastStmt, Option<TokenReference>)>) {
    let semicolons = block
        .stmts_with_semicolon()
        .map(|(_, semicolon)| semicolon.clone())
        .collect::<Vec<_>>();
    let last_semicolon = block
        .last_stmt_with_semicolon()
        .and_then(|(_, semicolon)| semicolon.clone());
    struct Take {
        statements: Vec<Stmt>,
        last: Option<LastStmt>,
    }
    impl VisitorMut for Take {
        fn visit_stmt(&mut self, statement: Stmt) -> Stmt {
            self.statements.push(statement);
            Stmt::Do(Do::new())
        }

        fn visit_last_stmt(&mut self, statement: LastStmt) -> LastStmt {
            self.last = Some(statement);
            LastStmt::Return(Return::new())
        }
    }
    let mut take = Take {
        statements: Vec::with_capacity(semicolons.len()),
        last: None,
    };
    block.visit_mut(&mut take);
    (
        take.statements.into_iter().zip(semicolons).collect(),
        take.last.map(|statement| (statement, last_semicolon)),
    )
}

/// A node whose lexically final token is reachable along its right spine.
///
/// full_moon lists a contained span's two delimiters before its contents, so
/// `Node::tokens().next_back()` and `surrounding_trivia` answer with an inner
/// token for anything ending in `)`, `]`, `}` or `>`, and with nothing at all
/// for a one-token node. Rewrites that trusted them dropped the whitespace
/// after `f(x)`, `t[1]` or `(x)`, which fused `false and f() or y` into
/// `falseor y`. `None` means the shape is not modelled here.
pub trait FinalToken {
    fn final_token(&self) -> Option<&TokenReference>;
}

fn args_final(args: &FunctionArgs) -> Option<&TokenReference> {
    match args {
        FunctionArgs::Parentheses { parentheses, .. } => Some(parentheses.tokens().1),
        FunctionArgs::String(token) => Some(token),
        FunctionArgs::TableConstructor(table) => Some(table.braces().tokens().1),
        _ => None,
    }
}

fn suffix_final(suffix: &Suffix) -> Option<&TokenReference> {
    match suffix {
        Suffix::Call(Call::AnonymousCall(args)) => args_final(args),
        Suffix::Call(Call::MethodCall(method)) => args_final(method.args()),
        Suffix::Index(Index::Brackets { brackets, .. }) => Some(brackets.tokens().1),
        Suffix::Index(Index::Dot { name, .. }) => Some(name),
        _ => None,
    }
}

fn prefix_final(prefix: &Prefix) -> Option<&TokenReference> {
    match prefix {
        Prefix::Name(token) => Some(token),
        Prefix::Expression(expression) => expression.final_token(),
        _ => None,
    }
}

impl FinalToken for FunctionCall {
    fn final_token(&self) -> Option<&TokenReference> {
        match self.suffixes().last() {
            Some(suffix) => suffix_final(suffix),
            None => prefix_final(self.prefix()),
        }
    }
}

impl FinalToken for VarExpression {
    fn final_token(&self) -> Option<&TokenReference> {
        match self.suffixes().last() {
            Some(suffix) => suffix_final(suffix),
            None => prefix_final(self.prefix()),
        }
    }
}

impl FinalToken for Expression {
    fn final_token(&self) -> Option<&TokenReference> {
        match self {
            Expression::BinaryOperator { rhs, .. } => rhs.final_token(),
            Expression::Parentheses { contained, .. } => Some(contained.tokens().1),
            Expression::UnaryOperator { expression, .. } => expression.final_token(),
            Expression::Function(function) => Some(function.body().end_token()),
            Expression::FunctionCall(call) => call.final_token(),
            Expression::IfExpression(branch) => branch.else_expression().final_token(),
            Expression::InterpolatedString(string) => Some(string.last_string()),
            Expression::TableConstructor(table) => Some(table.braces().tokens().1),
            Expression::Number(token) | Expression::String(token) | Expression::Symbol(token) => Some(token),
            Expression::Var(Var::Name(token)) => Some(token),
            Expression::Var(Var::Expression(var)) => var.final_token(),
            // Type assertions end inside arbitrary type syntax.
            _ => None,
        }
    }
}

impl FinalToken for Punctuated<Expression> {
    fn final_token(&self) -> Option<&TokenReference> {
        match self.last()? {
            Pair::End(expression) => expression.final_token(),
            Pair::Punctuated(_, separator) => Some(separator),
        }
    }
}

impl FinalToken for Stmt {
    fn final_token(&self) -> Option<&TokenReference> {
        match self {
            Stmt::Assignment(assignment) => assignment.expressions().final_token(),
            Stmt::CompoundAssignment(assignment) => assignment.rhs().final_token(),
            Stmt::Do(block) => Some(block.end_token()),
            Stmt::FunctionCall(call) => call.final_token(),
            Stmt::FunctionDeclaration(function) => Some(function.body().end_token()),
            Stmt::GenericFor(statement) => Some(statement.end_token()),
            Stmt::If(statement) => Some(statement.end_token()),
            Stmt::LocalAssignment(assignment) if !assignment.expressions().is_empty() => assignment.expressions().final_token(),
            // A bare declaration ends at its last name unless a type follows it.
            Stmt::LocalAssignment(assignment) if assignment.type_specifiers().all(|specifier| specifier.is_none()) => {
                assignment.names().last().map(|name| name.value())
            }
            Stmt::LocalFunction(function) => Some(function.body().end_token()),
            Stmt::NumericFor(statement) => Some(statement.end_token()),
            Stmt::Repeat(statement) => statement.until().final_token(),
            Stmt::While(statement) => Some(statement.end_token()),
            _ => None,
        }
    }
}

/// Trailing trivia of a node's final token (the line's newline lives here).
///
/// The modelled shapes cost one walk down the right spine. The obvious
/// `node.tokens().last()` is O(n^2): the `Tokens` iterator pops from the front
/// of a growing frontier vector, so draining it to the last element is
/// quadratic on the wide flat tables the VM emits, which is what stalled large
/// proxify builds. Unmodelled shapes (type syntax) fall back to one lexical scan.
pub fn last_trailing<T: FinalToken + Node + Visit>(node: &T) -> Vec<Token> {
    match node.final_token() {
        Some(token) => token.trailing_trivia().cloned().collect(),
        None => source_trivia(node).1,
    }
}

fn count_token_references<T: Visit>(node: &T) -> usize {
    struct Counter(usize);
    impl Visitor for Counter {
        fn visit_token_reference(&mut self, _: &TokenReference) {
            self.0 += 1;
        }
    }
    let mut counter = Counter(0);
    node.visit(&mut counter);
    counter.0
}

/// Locate a freshly parsed node's boundary token references without draining full_moon's
/// quadratic token iterator or confusing visitor order with lexical order.
fn boundary_token_indices<T: Node + Visit>(node: &T) -> (usize, usize) {
    // Visitor order places both delimiters before a contained expression.
    // Node::tokens has the same issue for contained spans, and consuming its
    // first token also loses trailing trivia on a one-token node. Match the
    // lexical token positions instead of traversal order. Some full_moon node
    // end_position implementations also end at an inner expression's token.
    struct Counter {
        count: usize,
        first: Option<usize>,
        last: Option<usize>,
        start: Option<full_moon::tokenizer::Position>,
        end: Option<full_moon::tokenizer::Position>,
    }
    impl Visitor for Counter {
        fn visit_token_reference(&mut self, node: &TokenReference) {
            self.count += 1;
            if self.start.is_none_or(|p| node.token().start_position() < p) {
                self.first = Some(self.count);
                self.start = Some(node.token().start_position());
            }
            if self.end.is_none_or(|p| node.token().end_position() >= p) {
                self.last = Some(self.count);
                self.end = Some(node.token().end_position());
            }
        }
    }
    let mut counter = Counter {
        count: 0,
        first: None,
        last: None,
        start: None,
        end: None,
    };
    node.visit(&mut counter);
    (
        counter.first.unwrap_or(1),
        counter.last.unwrap_or(counter.count),
    )
}

/// Preserve a parsed node's lexical boundary comments/whitespace, including singleton and
/// parenthesized nodes that full_moon's surrounding_trivia does not handle.
/// The caller must normalize mixed/generated token offsets before using this.
pub fn source_trivia<T: Node + Visit>(node: &T) -> (Vec<Token>, Vec<Token>) {
    let (first, last) = boundary_token_indices(node);
    struct Capture {
        i: usize,
        first: usize,
        last: usize,
        leading: Vec<Token>,
        trailing: Vec<Token>,
    }
    impl Visitor for Capture {
        fn visit_token_reference(&mut self, node: &TokenReference) {
            self.i += 1;
            if self.i == self.first {
                self.leading = node.leading_trivia().cloned().collect();
            }
            if self.i == self.last {
                self.trailing = node.trailing_trivia().cloned().collect();
            }
        }
    }
    let mut capture = Capture {
        i: 0,
        first,
        last,
        leading: vec![],
        trailing: vec![],
    };
    node.visit(&mut capture);
    (capture.leading, capture.trailing)
}

/// Parse a single statement (for structural rewrites like method-proxy).
pub fn parse_stmt(src: &str) -> Option<Stmt> {
    let ast = luaris_ast::parse(src).ok()?;
    let stmt = ast.nodes().stmts().next()?.clone();
    Some(stmt)
}

/// Move `trailing` trivia onto the last token of `expr`. Literals carry the
/// line's newline in their trailing trivia; a replacement that drops it fuses
/// with the next statement. Grafting it back preserves statement separation.
/// Set the first token's leading trivia and the last token's trailing trivia.
/// Needed when the replaced token could be at a statement boundary on either
/// side (e.g. a variable at line start): the newline lives in leading trivia.
pub fn graft_trivia<T: Node + Visit + VisitMut + Clone>(
    node: T,
    leading: Vec<Token>,
    trailing: Vec<Token>,
) -> T {
    let last = count_token_references(&node);
    graft_indices(node, leading, trailing, 1, last)
}

/// Graft onto a freshly parsed replacement. Source positions must belong to
/// that one parse; composed ASTs use the traversal-based graft above.
pub fn graft_parsed_trivia<T: Node + Visit + VisitMut + Clone>(
    node: T,
    leading: Vec<Token>,
    trailing: Vec<Token>,
) -> T {
    let (first, last) = boundary_token_indices(&node);
    graft_indices(node, leading, trailing, first, last)
}

fn graft_indices<T: Node + VisitMut + Clone>(
    node: T,
    leading: Vec<Token>,
    trailing: Vec<Token>,
    first: usize,
    last: usize,
) -> T {
    if last == 0 {
        return node;
    }
    struct Ends {
        i: usize,
        first: usize,
        last: usize,
        leading: Vec<Token>,
        trailing: Vec<Token>,
    }
    impl VisitorMut for Ends {
        fn visit_token_reference(&mut self, node: TokenReference) -> TokenReference {
            self.i += 1;
            let lead = if self.i == self.first {
                self.leading.clone()
            } else {
                node.leading_trivia().cloned().collect()
            };
            let trail = if self.i == self.last {
                self.trailing.clone()
            } else {
                node.trailing_trivia().cloned().collect()
            };
            TokenReference::new(lead, node.token().clone(), trail)
        }
    }
    node.visit_mut(&mut Ends {
        i: 0,
        first,
        last,
        leading,
        trailing,
    })
}

pub fn graft_trailing<T: Node + Visit + VisitMut + Clone>(node: T, trailing: Vec<Token>) -> T {
    let total = count_token_references(&node);
    if total == 0 {
        return node;
    }
    struct Last {
        i: usize,
        total: usize,
        trailing: Vec<Token>,
    }
    impl VisitorMut for Last {
        fn visit_token_reference(&mut self, node: TokenReference) -> TokenReference {
            self.i += 1;
            if self.i == self.total {
                let leading: Vec<Token> = node.leading_trivia().cloned().collect();
                TokenReference::new(leading, node.token().clone(), self.trailing.clone())
            } else {
                node
            }
        }
    }
    node.visit_mut(&mut Last {
        i: 0,
        total,
        trailing,
    })
}

/// Build an `Expression` by parsing `return <src>` and lifting the return value.
/// The space after `return` stays on that keyword: the lifted expression has
/// no leading trivia. Literal replacements use `separate_literal_replacement`.
pub fn parse_expr(src: &str) -> Option<Expression> {
    let ast = luaris_ast::parse(&format!("return {src}")).ok()?;
    match ast.nodes().last_stmt()? {
        LastStmt::Return(r) => r.returns().iter().next().cloned(),
        _ => None,
    }
}

/// A quoted literal may touch a neighbouring word in minified source
/// (`or"x"`, `"x"and`). A replacement that starts or ends with a word would
/// fuse with it once printed, so add one space on each such side. Returns the
/// replacement and the literal's trailing trivia (padded when it was empty).
pub fn separate_literal_replacement(replacement: Expression, literal: &TokenReference) -> (Expression, Vec<Token>) {
    fn wordy(text: &str, last: bool) -> bool {
        let byte = if last { text.bytes().last() } else { text.bytes().next() };
        byte.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
    }
    let edges: Vec<String> = replacement.tokens().map(|token| token.token().to_string()).collect();
    let mut trailing: Vec<Token> = literal.trailing_trivia().cloned().collect();
    if trailing.is_empty() && edges.last().is_some_and(|text| wordy(text, true)) {
        trailing.push(Token::new(full_moon::tokenizer::TokenType::spaces(1)));
    }
    if literal.leading_trivia().next().is_some() || !edges.first().is_some_and(|text| wordy(text, false)) {
        return (replacement, trailing);
    }
    struct First(bool);
    impl VisitorMut for First {
        fn visit_token_reference(&mut self, node: TokenReference) -> TokenReference {
            if self.0 {
                return node;
            }
            self.0 = true;
            let mut leading: Vec<Token> = node.leading_trivia().cloned().collect();
            leading.insert(0, Token::new(full_moon::tokenizer::TokenType::spaces(1)));
            TokenReference::new(leading, node.token().clone(), node.trailing_trivia().cloned().collect())
        }
    }
    (replacement.visit_mut(&mut First(false)), trailing)
}

/// A plain non-negative decimal integer literal, exact in f64 (< 2^52). Rejects
/// floats, hex, and scientific notation so number rewrites can't lose precision.
pub fn simple_int(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = text.parse().ok()?;
    if n < (1u64 << 52) {
        Some(n)
    } else {
        None
    }
}

/// A double-quoted string with no escapes and no raw newline — safe to store
/// verbatim in a table or split at any char boundary.
pub fn is_simple_dquote(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() >= 2
        && b[0] == b'"'
        && b[b.len() - 1] == b'"'
        && !text[1..text.len() - 1].contains('\\')
        && !text.contains('\n')
}

/// Split a simple double-quoted literal into two quoted halves at a char
/// boundary near the middle. Returns None if it isn't splittable.
pub fn split_dquote(text: &str) -> Option<(String, String)> {
    if !is_simple_dquote(text) {
        return None;
    }
    let inner = &text[1..text.len() - 1];
    if inner.chars().count() < 2 {
        return None;
    }
    let mid = inner.len() / 2;
    // land on a char boundary
    let mut cut = mid;
    while cut > 0 && !inner.is_char_boundary(cut) {
        cut -= 1;
    }
    if cut == 0 || cut == inner.len() {
        return None;
    }
    Some((
        format!("\"{}\"", &inner[..cut]),
        format!("\"{}\"", &inner[cut..]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    #[test]
    fn readonly_token_count_includes_delimiters_but_not_comment_trivia() {
        assert_eq!(count_token_references(&Block::new()), 0);
        assert_eq!(count_token_references(&parse_expr("(value + 1)").unwrap()), 5);
        assert_eq!(count_token_references(&parse_expr("{1,-- comment\n2,nil,false}").unwrap()), 9);
    }

    #[test]
    fn prelude_splicing_preserves_nested_bodies_last_statements_and_trivia() {
        let prelude = "local guard = function() return true end;\n";
        for source in [
            "-- only EOF trivia\n",
            "local x = 1; -- statement trivia\nreturn x; -- EOF trivia\n",
            "do local x = function(a) return function(b) return a+b end end; end;\nreturn function() return nil, false end;\n",
            "while true do if true then break; end; continue; end;\n",
            "return function(...) return ... end; -- trailing comment\n",
        ] {
            let ast = parse(source).unwrap();
            // Compatibility oracle: the previous splice copied these exact
            // statements. Compare the complete AST, including token positions.
            let base = ast.nodes().clone();
            let mut statements = parse(prelude)
                .unwrap()
                .nodes()
                .stmts_with_semicolon()
                .cloned()
                .collect::<Vec<_>>();
            statements.extend(base.stmts_with_semicolon().cloned());
            let expected = ast.clone().with_nodes(base.with_stmts(statements));
            let actual = prepend_chunk_prelude(ast, prelude);
            assert_eq!(actual.nodes(), expected.nodes(), "source: {source}");
            assert_eq!(actual.eof(), expected.eof());
            assert!(parse(&print(&actual)).is_ok());
        }
    }

    #[test]
    fn empty_prefix_preserves_the_complete_block() {
        let ast = parse("local x=1; return function() return x end;\n").unwrap();
        let block = ast.nodes().clone();
        assert_eq!(prepend_block_statements(block.clone(), vec![]), block);
    }

    #[test]
    fn expression_replacements_preserve_lexical_boundary_trivia() {
        for source in [
            "x -- keep\n",
            "(x) -- keep\n",
            "#(x) -- keep\n",
            "x[1] -- keep\n",
            "f(x) -- keep\n",
        ] {
            let old = parse_expr(source).unwrap();
            let (leading, trailing) = source_trivia(&old);
            for replacement in ["nil", "(3)", "(function(x) return x end)(3)", "a[2]"] {
                let output = graft_parsed_trivia(
                    parse_expr(replacement).unwrap(),
                    leading.clone(),
                    trailing.clone(),
                )
                .to_string();
                assert!(output.ends_with("-- keep\n"), "{source} => {output}");
                assert!(
                    parse(&format!("local value={output}local next=1\n")).is_ok(),
                    "{output}"
                );
            }
        }
    }

    #[test]
    fn last_trailing_reads_the_lexically_final_token() {
        for source in [
            "x", "(x)", "f(x)", "f(x)(y)", "t[1]", "t.a", "{1}", "f{1}", "f'x'", "o:m(1)", "function() end",
            "#(x)", "not (x)", "-(x)", "a + (b)", "a .. f(b)", "a and (b)", "(a)(b)", "if a then b else (c)",
            "`a{b}`", "(x :: number)", "x :: {a: number}", "f(x) :: T<U>", "x :: (number) -> (string)",
        ] {
            let expr = parse_expr(&format!("{source} --[[M]]\n")).unwrap();
            let trailing = last_trailing(&expr).iter().map(ToString::to_string).collect::<String>();
            assert!(trailing.contains("--[[M]]"), "{source}: {trailing:?}");
            // Only type syntax may need the positional scan, which a regrafted tree cannot trust.
            assert_eq!(expr.final_token().is_some(), !source.contains("::") || source.starts_with('('), "{source}");
        }
        for source in ["local a = (b)", "a = f(b)", "f(a)", "do end", "while a do end", "repeat until (a)", "local a", "local a, b",
            "local function f() end", "function t.f() end", "for i = 1, 2 do end", "for k in t do end", "if a then end", "a += (b)",
            "local a: {b: number}"] {
            let stmt = parse_stmt(&format!("{source} --[[M]]\n")).unwrap();
            let trailing = last_trailing(&stmt).iter().map(ToString::to_string).collect::<String>();
            assert!(trailing.contains("--[[M]]"), "{source}: {trailing:?}");
            assert_eq!(stmt.final_token().is_some(), !source.contains(": {"), "{source}");
        }
    }

    #[test]
    #[should_panic(expected = "generated prelude failed to parse")]
    fn invalid_preludes_still_fail_closed() {
        prepend_chunk_prelude(parse("return 1").unwrap(), "local =");
    }
}

/// `f"x"` / `f[[x]]` -> `f("x")`. String passes only rewrite
/// `Expression::String`, so the call-sugar form otherwise ships in plaintext.
pub fn parenthesize_string_calls(ast: Ast) -> Ast {
    use full_moon::ast::punctuated::{Pair, Punctuated};
    use full_moon::ast::span::ContainedSpan;
    use full_moon::ast::FunctionArgs;
    struct Calls;
    impl VisitorMut for Calls {
        fn visit_function_args(&mut self, args: FunctionArgs) -> FunctionArgs {
            let FunctionArgs::String(value) = args else {
                return args;
            };
            let mut arguments = Punctuated::new();
            arguments.push(Pair::End(Expression::String(value)));
            FunctionArgs::Parentheses {
                parentheses: ContainedSpan::new(
                    TokenReference::symbol("(").unwrap(),
                    TokenReference::symbol(")").unwrap(),
                ),
                arguments,
            }
        }
    }
    Calls.visit_ast(ast)
}
