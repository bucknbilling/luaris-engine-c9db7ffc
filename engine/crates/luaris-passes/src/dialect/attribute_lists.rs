//! Luau attribute lists: `@[native, deprecated {use = "f"}]` -> `@native @deprecated`.
//!
//! The parser reads `@name` attributes only. List arguments are literal
//! metadata for the type checker and linter, never runtime values, so they are
//! dropped rather than exposed to passes that rewrite literals (Luau rejects
//! non-literal attribute arguments). Removed text keeps its line breaks.

use full_moon::{
    tokenizer::{Lexer, LexerResult, Symbol, TokenType},
    LuaVersion,
};

use super::NormalizedSource;

enum Scan {
    Idle,
    At(usize, usize),
    Name,
    Named,
    Arguments(usize, usize),
}

pub(super) fn lower(source: NormalizedSource) -> NormalizedSource {
    if !source.source.contains("@[") {
        return source;
    }
    let text = source.source.as_str();
    let breaks = |start: usize, end: usize| text[start..end].chars().filter(|c| matches!(c, '\n' | '\r')).collect::<String>();
    let mut lexer = Lexer::borrowed(text, LuaVersion::luau().with_lua53());
    let mut edits = Vec::new();
    let mut pending = Vec::new();
    let mut state = Scan::Idle;
    while let Some(token) = lexer.consume() {
        let LexerResult::Ok(token) = token else { return source };
        let (start, end) = (token.token().start_position().bytes(), token.token().end_position().bytes());
        let symbol = |symbols: &[Symbol]| symbols.iter().any(|symbol| token.is_symbol(*symbol));
        state = match state {
            // Luau lexes `@[` as one token, so nothing may separate them.
            Scan::At(at, at_end) if token.is_symbol(Symbol::LeftBracket) && start == at_end => {
                pending = vec![(at, at_end, String::new()), (start, end, String::new())];
                Scan::Name
            }
            Scan::Name if matches!(token.token_type(), TokenType::Identifier { .. }) => {
                pending.push((start, start, "@".to_owned()));
                Scan::Named
            }
            Scan::Named if matches!(token.token_type(), TokenType::StringLiteral { .. }) => {
                pending.push((start, end, breaks(start, end)));
                Scan::Arguments(start, 0)
            }
            Scan::Named if symbol(&[Symbol::LeftBrace, Symbol::LeftParen]) => Scan::Arguments(start, 1),
            Scan::Arguments(first, depth) if depth > 0 => {
                let depth = if symbol(&[Symbol::LeftBrace, Symbol::LeftParen, Symbol::LeftBracket]) {
                    depth + 1
                } else if symbol(&[Symbol::RightBrace, Symbol::RightParen, Symbol::RightBracket]) {
                    depth - 1
                } else {
                    depth
                };
                if depth == 0 {
                    pending.push((first, end, breaks(first, end)));
                }
                Scan::Arguments(first, depth)
            }
            Scan::Named | Scan::Arguments(..) if token.is_symbol(Symbol::Comma) => {
                pending.push((start, end, " ".to_owned()));
                Scan::Name
            }
            Scan::Named | Scan::Arguments(..) if token.is_symbol(Symbol::RightBracket) => {
                pending.push((start, end, " ".to_owned()));
                edits.append(&mut pending);
                Scan::Idle
            }
            _ => Scan::Idle,
        };
        if matches!(state, Scan::Idle) && token.is_symbol(Symbol::AtSign) {
            state = Scan::At(start, end);
        }
    }
    if edits.is_empty() {
        return source;
    }
    source.edited(edits)
}

#[cfg(test)]
mod tests {
    use super::super::{normalize, Dialect};

    #[test]
    fn attribute_lists_become_plain_attributes_without_arguments() {
        let source = "@[native, checked]function f() return 1 end\n@[deprecated {\n  use = 'g', reason = \"old\",\n}] @native local function g() return 2 end\nlocal h = @[deprecated('x'), native] function() return 3 end\n@[deprecated 'y']\nfunction t() return 4 end\nreturn f() + g() + h() + t(), '@[native]'";
        let output = normalize(source, Dialect::Standard);
        assert_eq!(output.lines().count(), source.lines().count());
        for expected in ["@native  @checked function f", "@deprecated \n\n  @native local", "@deprecated  @native  function()", "@deprecated  \nfunction t", "'@[native]'"] {
            assert!(output.contains(expected), "{expected:?}\n{output}");
        }
        assert!(!output.contains("use") && !output.contains("'x'") && !output.contains("'y'"), "{output}");
        let ast = luaris_ast::parse(&output).unwrap();
        assert_eq!(ast.nodes().stmts().count(), 4);
    }

    #[test]
    fn malformed_attribute_lists_are_left_for_the_parser() {
        for invalid in ["@[] function f() end", "@ [native] function f() end", "@[native function f() end", "@[1] function f() end"] {
            assert!(luaris_ast::parse(&normalize(invalid, Dialect::Standard)).is_err(), "{invalid}");
        }
        let ordinary = "local t = {}\nt[1] = '@[x]' -- @[native]\nreturn t";
        assert_eq!(normalize(ordinary, Dialect::Standard), ordinary);
    }
}
