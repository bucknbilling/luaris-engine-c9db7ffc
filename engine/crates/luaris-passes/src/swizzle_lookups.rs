//! AST-safe field lookup swizzling.
//!
//! Dot indexes (`value.member`) become bracket indexes (`value["member"]`).
//! Unlike the retired source scanner, this operates only on `Index::Dot`
//! nodes. Function declaration names, number literals, comments, strings,
//! concatenation, varargs, and method-call syntax are different AST nodes and
//! therefore cannot be rewritten accidentally.

use luaris_ast::{parse, print};
use full_moon::ast::span::ContainedSpan;
use full_moon::ast::{Expression, Index};
use full_moon::tokenizer::{StringLiteralQuoteType, Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;

fn reference_with_trivia(
    symbol: &str,
    leading: Vec<Token>,
    trailing: Vec<Token>,
) -> TokenReference {
    let token = TokenReference::symbol(symbol)
        .expect("hard-coded bracket is a valid symbol")
        .token()
        .clone();
    TokenReference::new(leading, token, trailing)
}

struct Swizzle {
    changed: usize,
}

impl VisitorMut for Swizzle {
    fn visit_index_end(&mut self, index: Index) -> Index {
        let Index::Dot { dot, name } = index else {
            return index;
        };

        let field = match name.token_type() {
            TokenType::Identifier { identifier } => identifier.clone(),
            _ => return Index::Dot { dot, name },
        };

        // Keep every piece of trivia. In particular, `value. -- note\n key`
        // remains legal and retains its comment after becoming a bracket
        // lookup. Outer trivia stays on the new bracket pair while trivia
        // between the dot and name stays immediately before the string key.
        let open = reference_with_trivia(
            "[",
            dot.leading_trivia().cloned().collect(),
            dot.trailing_trivia().cloned().collect(),
        );
        let string = TokenReference::new(
            name.leading_trivia().cloned().collect(),
            Token::new(TokenType::StringLiteral {
                literal: field,
                multi_line_depth: 0,
                quote_type: StringLiteralQuoteType::Double,
            }),
            Vec::new(),
        );
        let close =
            reference_with_trivia("]", Vec::new(), name.trailing_trivia().cloned().collect());
        self.changed += 1;
        Index::Brackets {
            brackets: ContainedSpan::new(open, close),
            expression: Expression::String(string),
        }
    }
}

/// Rewrite real dot-index AST nodes into string-key bracket indexes.
///
/// Invalid input fails closed so the caller can surface the original parser
/// diagnostics instead of partially rewriting ambiguous source text.
pub fn swizzle_lookups(source: &str) -> Result<String, Vec<full_moon::Error>> {
    let ast = parse(source)?;
    let mut visitor = Swizzle { changed: 0 };
    let output = visitor.visit_ast(ast);
    if visitor.changed == 0 {
        return Ok(source.to_owned());
    }
    let rendered = print(&output);
    parse(&rendered).map(|ast| print(&ast))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn run_luau(source: &str) -> Option<std::process::Output> {
        static ID: AtomicU64 = AtomicU64::new(0);
        let id = ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("luaris-swizzle-{}-{id}.luau", std::process::id()));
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

    fn assert_equivalent(source: &str) {
        let transformed = swizzle_lookups(source).unwrap();
        let Some(expected) = run_luau(source) else {
            eprintln!("skipping Luau runtime assertion: executable not found");
            return;
        };
        let actual = run_luau(&transformed).expect("Luau disappeared between runs");
        assert_eq!(
            actual.status.success(),
            expected.status.success(),
            "{transformed}"
        );
        assert_eq!(actual.stdout, expected.stdout, "{transformed}");
        assert_eq!(actual.stderr, expected.stderr, "{transformed}");
    }

    #[test]
    fn rewrites_only_field_indexes_and_is_idempotent() {
        let source = concat!(
            "local t={a={b=42}}\n",
            "function t.f() return t.a.b end\n",
            "function t:m(...) return self.a.b, ... end\n",
            "local untouched='x.y'..[=[z.q]=] -- c.d\n",
            "return t.f(),t:m(3.14),untouched\n"
        );
        let once = swizzle_lookups(source).unwrap();
        let twice = swizzle_lookups(&once).unwrap();
        assert!(once.contains("function t.f()"), "{once}");
        assert!(once.contains("function t:m(...)"), "{once}");
        assert!(once.contains("t[\"a\"][\"b\"]"), "{once}");
        assert!(once.contains("'x.y'"), "{once}");
        assert!(once.contains("-- c.d"), "{once}");
        assert_eq!(twice, once);
        assert_equivalent(source);
    }

    #[test]
    fn preserves_comments_between_dot_and_name() {
        let source = "local t={x=9}\nprint(t. -- keep me\n x)\n";
        let output = swizzle_lookups(source).unwrap();
        assert!(output.contains("-- keep me"), "{output}");
        assert!(output.contains("["), "{output}");
        assert_equivalent(source);
    }

    #[test]
    fn unchanged_source_is_returned_byte_for_byte() {
        let source = "return 3.14, 'a' .. 'b', ... -- x.y\n";
        assert_eq!(swizzle_lookups(source).unwrap(), source);
    }
}
