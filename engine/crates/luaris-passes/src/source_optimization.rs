//! Safe, opt-in source cleanup before the obfuscation pipeline.
//!
//! The pass deliberately treats parsing as a capability check. Normalizing a
//! UTF-8 BOM and line endings is always safe; every structural optimization is
//! applied only after full_moon accepts the input and the rewritten output.
//! This lets valid Luau syntax use the optimizations without making an optional
//! pre-pass a new source of rejected builds.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use full_moon::ast::{
    Ast, Call, Expression, FunctionArgs, FunctionBody, FunctionCall,
    GenericFor, LastStmt, LocalFunction, NumericFor, Prefix, Repeat, Stmt, Suffix, While,
};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::{Visitor, VisitorMut};

use crate::scope;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SourceOptimizationMode {
    #[default]
    Off,
    Standard,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SourceOptimizationOptions {
    pub mode: SourceOptimizationMode,
    pub auto_jit_macros: bool,
    pub auto_inline_small_helpers: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceOptimizationOutcome {
    pub source: String,
    pub notes: Vec<String>,
}

/// Optimize customer source without allowing an optional optimization to turn
/// parser-version drift into a rejected build.
pub fn optimize_source(
    source: &str,
    options: &SourceOptimizationOptions,
) -> SourceOptimizationOutcome {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut output = crate::dialect::normalize_line_endings(source, false).into_owned();
    let mut notes = Vec::new();

    if options.mode == SourceOptimizationMode::Standard {
        if let Some(standard) = standard_cleanup(&output) {
            output = standard.source;
            if standard.comments > 0 {
                notes.push(format!(
                    "Removed {} comment{} before obfuscation.",
                    standard.comments,
                    if standard.comments == 1 { "" } else { "s" }
                ));
            }
            if standard.layout_changed {
                notes.push(
                    "Normalized line endings, trailing whitespace, and excessive blank lines."
                        .to_owned(),
                );
            }
        }
    }

    if options.auto_inline_small_helpers && output.contains("function") {
        let (rewritten, count) = inline_literal_helpers(&output);
        output = rewritten;
        if count > 0 {
            notes.push(format!(
                "Inlined {count} safe literal helper{}.",
                if count == 1 { "" } else { "s" }
            ));
        }
    }

    if options.auto_jit_macros && output.contains("function") {
        let (rewritten, count) = annotate_loop_functions(&output);
        output = rewritten;
        if count > 0 {
            notes.push(format!(
                "Applied WYNF_JIT_MAX to {count} loop-heavy local function{}.",
                if count == 1 { "" } else { "s" }
            ));
        }
    }

    SourceOptimizationOutcome {
        source: output,
        notes,
    }
}

struct StandardCleanup {
    source: String,
    comments: usize,
    layout_changed: bool,
}

fn standard_cleanup(source: &str) -> Option<StandardCleanup> {
    // A clean buffer cannot change in this pass. Subsequent syntax and host
    // validation still run, including for invalid inputs that take this path.
    if !source.contains("--") && !source.ends_with([' ', '\t'])
        && !source.contains(" \n") && !source.contains("\t\n") && !source.contains("\n\n\n\n") {
        return None;
    }
    let mut ast = luaris_ast::parse(source).ok()?;
    let mut stripper = CommentStripper::default();
    let mut stripped = Cow::Borrowed(source);
    if source.contains("--") {
        ast = stripper.visit_ast(ast);
        if stripper.count > 0 {
            stripped = Cow::Owned(ast.to_string());
            // Removing comments changes the byte offsets used to protect literals.
            drop(ast);
            ast = luaris_ast::parse(&stripped).ok()?;
        }
    }
    let normalized = normalize_layout(&stripped, &ast);
    drop(ast);

    // Layout work is lexical, but validation is cheap and ensures a future
    // tokenizer change degrades to a no-op instead of emitting broken source.
    if normalized != stripped {
        luaris_ast::parse(&normalized).ok()?;
    }
    Some(StandardCleanup {
        layout_changed: normalized != stripped,
        source: normalized,
        comments: stripper.count,
    })
}

#[derive(Default)]
struct CommentStripper {
    count: usize,
}

impl CommentStripper {
    fn strip_reference(&mut self, reference: TokenReference) -> TokenReference {
        let leading = self.strip_trivia(reference.leading_trivia().cloned());
        let trailing = self.strip_trivia(reference.trailing_trivia().cloned());
        TokenReference::new(leading, reference.token().clone(), trailing)
    }

    fn strip_trivia(&mut self, trivia: impl Iterator<Item = Token>) -> Vec<Token> {
        let mut output = Vec::new();
        for token in trivia {
            if luaris_ast::source_map::is_marker(&token)
                || luaris_ast::provenance::is_kernel_annotation(&token)
            {
                output.push(token);
                continue;
            }
            match token.token_type() {
                TokenType::SingleLineComment { comment } if comment.starts_with('!') => {
                    output.push(token);
                }
                TokenType::SingleLineComment { .. } => self.count += 1,
                TokenType::MultiLineComment { .. } => {
                    self.count += 1;
                    // A block comment is whitespace. Retain that boundary so
                    // source such as `return--[[comment]]value` never fuses.
                    output.push(Token::new(TokenType::spaces(1)));
                }
                _ => output.push(token),
            }
        }
        output
    }
}

impl VisitorMut for CommentStripper {
    fn visit_token_reference(&mut self, reference: TokenReference) -> TokenReference {
        self.strip_reference(reference)
    }

    fn visit_eof(&mut self, reference: TokenReference) -> TokenReference {
        self.strip_reference(reference)
    }
}

fn normalize_layout(source: &str, ast: &Ast) -> String {
    let bytes = source.as_bytes();
    let mut literal = vec![false; bytes.len()];
    for reference in ast.nodes().tokens() {
        if !matches!(
            reference.token_type(),
            TokenType::StringLiteral { .. } | TokenType::InterpolatedString { .. }
        ) {
            continue;
        }
        let start = reference.token().start_position().bytes().min(bytes.len());
        let end = reference.token().end_position().bytes().min(bytes.len());
        literal[start..end].fill(true);
    }

    let mut normalized = String::with_capacity(bytes.len());
    let mut line_start = 0;
    let mut pending_newlines = 0;
    let mut literal_newline = false;
    let newlines = |count: usize, in_literal| {
        std::iter::repeat_n('\n', if in_literal { count } else { count.min(3) })
    };
    for line in source.split_inclusive('\n') {
        let text = line.strip_suffix('\n').unwrap_or(line);
        let mut line_end = line_start + text.len();
        while line_end > line_start
            && matches!(bytes[line_end - 1], b' ' | b'\t')
            && !literal[line_end - 1]
        {
            line_end -= 1;
        }
        if line_end > line_start {
            normalized.extend(newlines(pending_newlines, literal_newline));
            normalized.push_str(&source[line_start..line_end]);
            pending_newlines = 0;
            literal_newline = false;
        }
        line_start += line.len();
        if text.len() != line.len() {
            pending_newlines += 1;
            literal_newline |= literal[line_start - 1];
        }
    }
    normalized.extend(newlines(pending_newlines, literal_newline));
    normalized
}

#[derive(Clone, Debug)]
struct LiteralHelper {
    name: String,
    name_offset: usize,
    declaration: Range<usize>,
    literal: String,
}

#[derive(Default)]
struct LiteralHelperCollector<'a> {
    source: &'a str,
    helpers: Vec<LiteralHelper>,
}

impl Visitor for LiteralHelperCollector<'_> {
    fn visit_local_function(&mut self, function: &LocalFunction) {
        if function.attributes().next().is_some() || !function.body().parameters().is_empty() {
            return;
        }
        if function.body().block().stmts().next().is_some() {
            return;
        }
        let Some(LastStmt::Return(return_statement)) = function.body().block().last_stmt() else {
            return;
        };
        if return_statement.returns().len() != 1 {
            return;
        }
        let Some(expression) = return_statement.returns().iter().next() else {
            return;
        };
        if !is_literal(expression) {
            return;
        }
        let Some(declaration) = byte_range(function) else {
            return;
        };
        let Some(literal_range) = byte_range(expression) else {
            return;
        };
        let Some(literal) = self.source.get(literal_range) else {
            return;
        };
        self.helpers.push(LiteralHelper {
            name: function.name().token().to_string(),
            name_offset: function.name().token().start_position().bytes(),
            declaration,
            literal: literal.to_owned(),
        });
    }
}

fn is_literal(expression: &Expression) -> bool {
    match expression {
        Expression::Number(_) | Expression::String(_) => true,
        Expression::Symbol(token) => {
            matches!(token.token().to_string().as_str(), "true" | "false" | "nil")
        }
        _ => false,
    }
}

#[derive(Clone, Debug)]
struct DirectCall {
    name_offset: usize,
    range: Range<usize>,
}

#[derive(Default)]
struct DirectCallCollector {
    calls: Vec<DirectCall>,
    statements: HashSet<usize>,
}

impl Visitor for DirectCallCollector {
    fn visit_stmt(&mut self, stmt: &Stmt) {
        if let Stmt::FunctionCall(call) = stmt {
            if let Some(start) = call.start_position() {
                self.statements.insert(start.bytes());
            }
        }
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Prefix::Name(name) = call.prefix() else {
            return;
        };
        let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
            arguments,
            parentheses,
        }))) = call.suffixes().next()
        else {
            return;
        };
        if !arguments.is_empty() {
            return;
        }
        let start = name.token().start_position().bytes();
        // Starting a statement with a parenthesized replacement can make
        // Lua attach it to the preceding statement as a call argument.
        if self.statements.contains(&start) {
            return;
        }
        let end = parentheses.tokens().1.token().end_position().bytes();
        if start <= end {
            self.calls.push(DirectCall {
                name_offset: start,
                range: start..end,
            });
        }
    }
}

fn inline_literal_helpers(source: &str) -> (String, usize) {
    let Ok(ast) = luaris_ast::parse(source) else {
        return (source.to_owned(), 0);
    };
    let mut collector = LiteralHelperCollector {
        source,
        helpers: Vec::new(),
    };
    collector.visit_ast(&ast);
    if collector.helpers.is_empty() {
        return (source.to_owned(), 0);
    }
    collector.helpers.sort_unstable_by_key(|helper| helper.declaration.start);
    let bindings = scope::analyze_with_generator(&ast, 0, crate::namegen::NameGenerator::Number);
    let helpers_by_binding: HashMap<_, _> = collector.helpers.iter().enumerate()
        .filter_map(|(index, helper)| bindings.renames.get(&helper.name_offset).map(|binding| (binding, index)))
        .collect();
    let mut calls = DirectCallCollector::default();
    calls.visit_ast(&ast);
    let mut calls_by_helper = vec![Vec::new(); collector.helpers.len()];
    let mut direct = HashSet::new();
    for call in calls.calls {
        let Some(index) = bindings.renames.get(&call.name_offset).and_then(|binding| helpers_by_binding.get(binding)) else {
            continue;
        };
        if call.range.start >= collector.helpers[*index].declaration.end {
            direct.insert(call.name_offset);
            calls_by_helper[*index].push(call.range);
        }
    }

    let helper_names: HashSet<_> = collector.helpers.iter().map(|helper| helper.name.as_str()).collect();
    let mut conflicts: HashMap<&str, Vec<usize>> = HashMap::new();
    for reference in ast.nodes().tokens() {
        if let TokenType::Identifier { identifier } = reference.token_type() {
            let offset = reference.token().start_position().bytes();
            if helper_names.contains(identifier.as_str()) && !direct.contains(&offset) {
                conflicts.entry(identifier.as_str()).or_default().push(offset);
            }
        }
    }

    conflicts.values_mut().for_each(|offsets| offsets.sort_unstable());
    let mut edits = Vec::new();
    let mut count = 0;
    for (helper, calls) in collector.helpers.iter().zip(calls_by_helper).rev() {
        let Some(offsets) = conflicts.get_mut(helper.name.as_str()) else {
            continue;
        };
        if calls.is_empty() || offsets.last().is_some_and(|&offset| offset >= helper.declaration.end) {
            continue;
        }
        // A literal used repeatedly can cost much more to load than the original calls.
        let removed = helper.declaration.len() + calls.iter().map(Range::len).sum::<usize>();
        let inserted = (helper.literal.len() + 2)
            .saturating_mul(calls.len())
            .saturating_add("do end".len());
        if inserted > removed {
            continue;
        }
        // A later independent declaration being removed no longer blocks an
        // earlier helper with the same spelling.
        offsets.truncate(offsets.partition_point(|&offset| offset < helper.declaration.start));
        edits.push((helper.declaration.clone(), None));
        edits.extend(calls.into_iter().map(|range| (range, Some(helper.literal.as_str()))));
        count += 1;
    }
    if count == 0 {
        return (source.to_owned(), 0);
    }
    // Collect against the original AST, then emit monotonic spans in one pass.
    edits.sort_unstable_by_key(|(range, _)| range.start);
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0;
    for (range, literal) in edits {
        let (Some(prefix), Some(_)) = (source.get(cursor..range.start), source.get(range.clone())) else {
            return (source.to_owned(), 0);
        };
        output.push_str(prefix);
        if let Some(literal) = literal {
            output.push('(');
            output.push_str(literal);
            output.push(')');
        } else {
            // Keep a statement boundary between expressions that surrounded
            // the removed declaration.
            output.push_str("do end");
        }
        cursor = range.end;
    }
    output.push_str(&source[cursor..]);
    if luaris_ast::parse(&output).is_err() {
        return (source.to_owned(), 0);
    }
    (output, count)
}

#[derive(Clone, Debug)]
struct JitLocalFunction {
    name: String,
    body: usize,
    header: Range<usize>,
    footer: Range<usize>,
}

#[derive(Default)]
struct LoopOwnershipCollector {
    local_functions: Vec<JitLocalFunction>,
    function_stack: Vec<Option<usize>>,
    loop_owners: HashSet<usize>,
}

impl LoopOwnershipCollector {
    fn mark_loop(&mut self) {
        if let Some(Some(owner)) = self.function_stack.last() {
            self.loop_owners.insert(*owner);
        }
    }
}

impl Visitor for LoopOwnershipCollector {
    fn visit_local_function(&mut self, function: &LocalFunction) {
        if function.attributes().next().is_some()
            || function.body().generics().is_some()
            || function.name().token().to_string() == "WYNF_JIT_MAX"
        {
            return;
        }

        let Some(body) = function.body().start_position() else {
            return;
        };
        let open = function.body().parameters_parentheses().tokens().0;
        let Some(header_start) = function.local_token().start_position() else {
            return;
        };
        let Some(footer) = byte_range(function.body().end_token()) else {
            return;
        };
        let header = header_start.bytes()..open.token().end_position().bytes();
        if header.start > header.end {
            return;
        }
        self.local_functions.push(JitLocalFunction {
            name: function.name().token().to_string(),
            body: body.bytes(),
            header,
            footer,
        });
    }

    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.function_stack.push(body.start_position().map(|pos| pos.bytes()));
    }

    fn visit_function_body_end(&mut self, _: &FunctionBody) {
        self.function_stack.pop();
    }

    fn visit_numeric_for(&mut self, _: &NumericFor) {
        self.mark_loop();
    }

    fn visit_generic_for(&mut self, _: &GenericFor) {
        self.mark_loop();
    }

    fn visit_while(&mut self, _: &While) {
        self.mark_loop();
    }

    fn visit_repeat(&mut self, _: &Repeat) {
        self.mark_loop();
    }
}

fn annotate_loop_functions(source: &str) -> (String, usize) {
    let Ok(ast) = luaris_ast::parse(source) else {
        return (source.to_owned(), 0);
    };
    let mut collector = LoopOwnershipCollector::default();
    collector.visit_ast(&ast);

    let mut edits = Vec::new();
    let mut count = 0;
    for function in &collector.local_functions {
        if !collector.loop_owners.contains(&function.body) {
            continue;
        }

        edits.push((
            function.header.clone(),
            format!(
                "local {}; {} = WYNF_JIT_MAX(function(",
                function.name, function.name
            ),
        ));
        edits.push((function.footer.clone(), "end)".to_owned()));
        count += 1;
    }

    if count == 0 {
        return (source.to_owned(), 0);
    }
    edits.sort_unstable_by_key(|(range, _)| range.start);
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0;
    for (range, replacement) in edits {
        let (Some(prefix), Some(_)) = (source.get(cursor..range.start), source.get(range.clone())) else {
            return (source.to_owned(), 0);
        };
        output.push_str(prefix);
        output.push_str(&replacement);
        cursor = range.end;
    }
    output.push_str(&source[cursor..]);
    if luaris_ast::parse(&output).is_err() {
        return (source.to_owned(), 0);
    }
    (output, count)
}

fn byte_range<N: Node>(node: &N) -> Option<Range<usize>> {
    let (start, end) = node.range()?;
    Some(start.bytes()..end.bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn options() -> SourceOptimizationOptions {
        SourceOptimizationOptions::default()
    }

    fn run_luau(source: &str) -> Option<std::process::Output> {
        static ID: AtomicU64 = AtomicU64::new(0);
        let id = ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-source-optimization-{}-{id}.luau",
            std::process::id()
        ));
        std::fs::write(&path, source).expect("write Luau fixture");
        let output = Command::new(
            std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".to_owned()),
        )
        .arg(&path)
        .output();
        let _ = std::fs::remove_file(path);
        match output {
            Ok(output) => Some(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("failed to run Luau: {error}"),
        }
    }

    fn assert_equivalent(source: &str, transformed: &str, prefix: &str) {
        let Some(expected) = run_luau(&format!("{prefix}{source}")) else {
            eprintln!("skipping Luau runtime assertion: executable not found");
            return;
        };
        let actual = run_luau(&format!("{prefix}{transformed}"))
            .expect("Luau disappeared between test executions");
        assert_eq!(
            actual.status.success(),
            expected.status.success(),
            "{transformed}"
        );
        assert_eq!(actual.stdout, expected.stdout, "{transformed}");
        assert_eq!(actual.stderr, expected.stderr, "{transformed}");
    }

    #[test]
    fn normalizes_bom_crlf_trailing_space_and_blank_lines() {
        let result = optimize_source(
            "\u{feff}local x = 1  \r\n\r\n\r\n\r\nreturn x\t\r\n",
            &SourceOptimizationOptions {
                mode: SourceOptimizationMode::Standard,
                ..options()
            },
        );
        assert_eq!(result.source, "local x = 1\n\n\nreturn x\n");
        assert_eq!(result.notes.len(), 1);
    }

    #[test]
    fn off_mode_only_normalizes_encoding() {
        let result = optimize_source("\u{feff}local x = 1  \r\n", &options());
        assert_eq!(result.source, "local x = 1  \n");
        assert!(result.notes.is_empty());
    }

    #[test]
    fn clean_source_skips_the_layout_walk() {
        assert!(standard_cleanup("local s = 'λ'\n\nreturn s\n").is_none());
        assert!(standard_cleanup("local =").is_none());
        for (source, expected) in [("return 1 ", "return 1"), ("return 1\t\n", "return 1\n"),
            ("return 1\n\n\n\n", "return 1\n\n\n")] {
            assert_eq!(standard_cleanup(source).unwrap().source, expected);
        }
    }

    #[test]
    fn preserves_long_string_layout_and_trims_only_outer_trivia() {
        let source = concat!(
            "local payload = [=[alpha  \n\n\n\nbeta\t\n]=]  \n",
            "\n\n\nprint(#payload, string.byte(payload, 6), string.byte(payload, -2))\t"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                mode: SourceOptimizationMode::Standard,
                ..options()
            },
        );
        assert!(result.source.contains("[=[alpha  \n\n\n\nbeta\t\n]=]"));
        assert!(!result.source.contains("]=]  "));
        assert_equivalent(source, &result.source, "");
    }

    #[test]
    fn strips_comments_without_touching_literals_or_fusing_tokens() {
        let source = concat!(
            "-- a header comment\n",
            "local greeting = \"-- literal dashes --\"\n",
            "local n = 40 --[[inline]] + 2\n",
            "print(greeting, n)\n",
            "-- trailing footer"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                mode: SourceOptimizationMode::Standard,
                ..options()
            },
        );
        assert!(result.source.contains("\"-- literal dashes --\""));
        assert!(!result.source.contains("header"));
        assert!(!result.source.contains("inline"));
        assert!(!result.source.contains("footer"));
        assert!(result.notes.iter().any(|note| note.contains("3 comments")));
        assert_equivalent(source, &result.source, "");
    }

    #[test]
    fn keeps_compiler_directives_and_literal_blank_lines_during_cleanup() {
        let source = "--!native\n--!optimize 2\n-- ordinary\nlocal x = [=[雪  \n\n\n\n\n]=] \t\n \n\n\nreturn x  ";
        let result = optimize_source(source, &SourceOptimizationOptions {
            mode: SourceOptimizationMode::Standard,
            ..options()
        });
        assert_eq!(result.source, "--!native\n--!optimize 2\n\nlocal x = [=[雪  \n\n\n\n\n]=]\n\n\nreturn x");
        assert!(result.notes.iter().any(|note| note.contains("1 comment ")));
    }

    #[test]
    fn preserves_interpolated_string_whitespace() {
        let source = "local value = `alpha  {1}  beta\t`  \n\n\n\nprint(value)\n";
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                mode: SourceOptimizationMode::Standard,
                ..options()
            },
        );
        assert!(result.source.contains("`alpha  {1}  beta\t`"));
        assert!(
            luaris_ast::parse(&result.source).is_ok(),
            "{}",
            result.source
        );
    }

    #[test]
    fn inlines_safe_zero_argument_literal_helpers() {
        let source = "local function answer() return 42 end\nprint(answer())";
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_inline_small_helpers: true,
                ..options()
            },
        );
        assert!(!result.source.contains("function answer"));
        assert!(result.source.contains("print((42))"), "{}", result.source);
        assert_eq!(result.notes, ["Inlined 1 safe literal helper.".to_owned()]);
        assert_equivalent(source, &result.source, "");
    }

    #[test]
    fn only_inlines_helpers_that_fit_the_bytes_they_replace() {
        let source = format!("local function text() return '{}' end\nlocal function answer() return 7 end\nprint(text(), text(), answer())", "雪".repeat(80));
        let (output, count) = inline_literal_helpers(&source);
        assert_eq!(count, 1);
        assert!(output.contains("function text()"));
        assert!(!output.contains("function answer()"));
        assert!(output.len() <= source.len());
        assert_equivalent(&source, &output, "");
    }

    #[test]
    fn helper_rewrite_never_touches_strings_or_comments() {
        let source = concat!(
            "local function answer() return 42 end\n",
            "local payload = \"answer()\"\n",
            "-- answer() must stay documentation\n",
            "print(payload)\n",
            "print(answer())"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_inline_small_helpers: true,
                ..options()
            },
        );
        assert!(result.source.contains("\"answer()\""));
        assert!(result
            .source
            .contains("-- answer() must stay documentation"));
        assert!(!result.source.contains("function answer"));
        assert_equivalent(source, &result.source, "");
    }

    #[test]
    fn batch_inlining_preserves_statement_boundaries_and_independent_helpers() {
        let source = "local function dropped() return 7 end\ndropped()\nlocal function answer() return 42 end\nprint(answer())\nlocal function word() return 'é' end\nprint(word())";
        let (output, count) = inline_literal_helpers(source);
        assert_eq!(count, 2);
        assert!(output.contains("local function dropped() return 7 end"));
        assert_equivalent(source, &output, "");

        let source = "print('left')\nlocal function answer() return 42 end\n(print)(answer())";
        let (output, count) = inline_literal_helpers(source);
        assert_eq!(count, 1);
        assert_equivalent(source, &output, "");

        let source = "do local function value() return 3 end print(value()) end\ndo local function value() return 4 end print(value()) end";
        let (output, count) = inline_literal_helpers(source);
        assert_eq!(count, 2);
        assert_equivalent(source, &output, "");
    }

    #[test]
    fn refuses_conflicting_shadow_or_first_class_reference() {
        for source in [
            concat!(
                "local function answer() return 42 end\n",
                "local function invoke(answer) return answer() end\n",
                "print(invoke(function() return 7 end), answer())"
            ),
            concat!(
                "local function answer() return 42 end\n",
                "local alias = answer\n",
                "print(answer(), alias())"
            ),
        ] {
            let result = optimize_source(
                source,
                &SourceOptimizationOptions {
                    auto_inline_small_helpers: true,
                    ..options()
                },
            );
            assert_eq!(result.source, source);
            assert!(result.notes.is_empty());
        }
    }

    #[test]
    fn refuses_same_spelling_outside_the_helpers_scope() {
        let source = concat!(
            "do local function answer() return 42 end print(answer()) end\n",
            "print(answer())"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_inline_small_helpers: true,
                ..options()
            },
        );
        assert_eq!(result.source, source);
    }

    #[test]
    fn annotates_loop_owning_local_functions() {
        let source = "local function work(n)\n for i=1,n do print(i) end\nend\nwork(3)";
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_jit_macros: true,
                ..options()
            },
        );
        assert!(result.source.contains("work = WYNF_JIT_MAX(function(n)"));
        assert!(result.source.contains("end)"));
        assert_equivalent(
            source,
            &result.source,
            "function WYNF_JIT_MAX(fn) return fn end\n",
        );
    }

    #[test]
    fn attributes_nested_loops_to_the_function_that_owns_them() {
        let source = concat!(
            "local function outer()\n",
            "  local function inner(n)\n",
            "    local total = 0\n",
            "    for i = 1, n do total = total + i end\n",
            "    return total\n",
            "  end\n",
            "  return inner(3)\n",
            "end\n",
            "print(outer())"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_jit_macros: true,
                ..options()
            },
        );
        assert!(result.source.contains("local function outer()"));
        assert!(result.source.contains("inner = WYNF_JIT_MAX(function(n)"));
        assert_eq!(result.source.matches("WYNF_JIT_MAX(function").count(), 1);
    }

    #[test]
    fn nested_jit_edits_do_not_overlap() {
        let source = concat!(
            "local function outer(n)\n",
            "  local total = 0\n",
            "  for i = 1, n do total = total + i end\n",
            "  local function inner(m)\n",
            "    local nested = 0\n",
            "    while m > 0 do nested = nested + m; m = m - 1 end\n",
            "    return nested\n",
            "  end\n",
            "  return total + inner(n)\n",
            "end\n",
            "print(outer(3))"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_jit_macros: true,
                ..options()
            },
        );
        assert_eq!(result.source.matches("WYNF_JIT_MAX(function").count(), 2);
        assert!(
            luaris_ast::parse(&result.source).is_ok(),
            "{}",
            result.source
        );
        assert_equivalent(
            source,
            &result.source,
            "function WYNF_JIT_MAX(fn) return fn end\n",
        );
    }

    #[test]
    fn invalid_parser_input_degrades_to_normalized_no_op() {
        let source = "\u{feff}local function broken(\r\n-- comment";
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                mode: SourceOptimizationMode::Standard,
                auto_jit_macros: true,
                auto_inline_small_helpers: true,
            },
        );
        assert_eq!(result.source, "local function broken(\n-- comment");
        assert!(result.notes.is_empty());
    }

    #[test]
    fn supports_luau_types_without_regex_rewrites() {
        let source = concat!(
            "local function work(n: number): number\n",
            "  local total = 0\n",
            "  for i = 1, n do total += i end\n",
            "  return total\n",
            "end\n",
            "print(work(3))"
        );
        let result = optimize_source(
            source,
            &SourceOptimizationOptions {
                auto_jit_macros: true,
                ..options()
            },
        );
        assert!(result
            .source
            .contains("WYNF_JIT_MAX(function(n: number): number"));
        assert!(
            luaris_ast::parse(&result.source).is_ok(),
            "{}",
            result.source
        );
    }
}
