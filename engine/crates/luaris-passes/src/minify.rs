//! Minify: strip comments, collapse whitespace/newlines/indentation.
//!
//! Behavior-preserving because we re-print the *parsed* AST (its parse is
//! already fixed) and never merge two word-like tokens: any side that held
//! trivia keeps exactly one space, any side with none stays tight. Newlines and
//! `--!` directives are static-only, so dropping them can't change runtime.
//!
//! Keep lexical separators; punctuation that cannot combine needs no trivia.

use luaris_ast::Transform;
use full_moon::ast::Ast;
use full_moon::tokenizer::{Symbol, Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;

pub struct Minify;

impl Transform for Minify {
    fn name(&self) -> &'static str {
        "minify"
    }
    fn apply(&self, ast: Ast) -> Ast {
        MinifyVisitor.visit_ast(ast)
    }
}

struct MinifyVisitor;

/// Collapse a trivia run: one space if it held anything, else nothing.
fn collapse<'a>(trivia: impl Iterator<Item = &'a Token>) -> Vec<Token> {
    let mut result=Vec::new();
    let mut present=false;
    for token in trivia {
        present=true;
        if luaris_ast::source_map::is_marker(token) || luaris_ast::provenance::is_kernel_annotation(token) {result.push(token.clone());}
    }
    if present {
        result.push(Token::new(TokenType::spaces(1)));
    }
    result
}

impl VisitorMut for MinifyVisitor {
    fn visit_token_reference(&mut self, node: TokenReference) -> TokenReference {
        if node.leading_trivia().next().is_none() && node.trailing_trivia().next().is_none() {return node;}
        let mut leading = collapse(node.leading_trivia());
        let mut trailing = collapse(node.trailing_trivia());
        if [Symbol::LeftParen,Symbol::RightParen,Symbol::LeftBrace,Symbol::RightBrace,Symbol::Comma,Symbol::Semicolon].iter().any(|&symbol|node.is_symbol(symbol)) {
            for trivia in [&mut leading,&mut trailing] {
                if !trivia.iter().any(luaris_ast::source_map::is_marker) {
                    trivia.retain(|token|!matches!(token.token_type(),TokenType::Whitespace { .. }));
                }
            }
        }
        // A source marker immediately after minus would start a line comment
        // (`---[[...]]`) and swallow the rest of a minified chunk. Keep the
        // separator before the marker; source_map::strip removes it later.
        if node.is_symbol(Symbol::Minus)
            && trailing.first().is_some_and(luaris_ast::source_map::is_marker)
        {
            trailing.insert(0, Token::new(TokenType::spaces(1)));
        }
        node.with_trivia(leading,trailing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};
    use full_moon::node::Node;

    fn minify(src: &str) -> String {
        print(&Minify.apply(parse(src).unwrap()))
    }

    #[test]
    fn strips_comments_and_blank_lines() {
        let out = minify("-- header\nlocal x = 1 -- inline\n\n\nprint(x)\n");
        assert!(!out.contains("header"), "comments must be gone: {out:?}");
        assert!(!out.contains("inline"), "comments must be gone: {out:?}");
        assert!(!out.contains("\n\n"), "blank lines must be gone: {out:?}");
        // re-parses to valid Luau
        assert!(
            parse(&out).is_ok(),
            "minified output must re-parse: {out:?}"
        );
    }

    #[test]
    fn tighter_punctuation_preserves_tokens_literals_and_marked_boundaries() {
        for source in ["local function f ( a , b ) return { a , b } end return f ( 1 , 2 )", "return 4 - -1, 'a , ( b )', [=[ { text } ]=]", "local t = { [ [=[x]=] ] = 3 }; return t [ 'x' ]", "local function f(x) return x end return f --[[comment]] ( 7 )"] {
            let tokens=|s:&str|parse(s).unwrap().nodes().tokens().map(|token|token.token().to_string()).collect::<Vec<_>>();
            let output=minify(source);
            assert!(output.len()<source.len());assert_eq!(tokens(source),tokens(&output));
            let _scope=luaris_ast::source_map::Scope::enter(source);
            let marked=luaris_ast::source_map::mark_original(parse(source).unwrap());
            let output=print(&luaris_ast::source_map::strip(Minify.apply(marked)));
            assert_eq!(tokens(source),tokens(&output));
        }
    }

    #[test]
    fn never_merges_word_tokens() {
        // comment is the only separator between `local` and `x`
        let out = minify("local--[[c]]x = 5\nreturn x\n");
        assert!(parse(&out).is_ok(), "must not fuse local+x: {out:?}");
        assert!(!out.contains("localx"), "fused keyword+ident: {out:?}");
    }

    #[test]
    fn preserves_luau_interpolation() {
        let out = minify("local n = 2\nreturn `v={n}`\n");
        assert!(out.contains("`v={n}`"), "interp literal changed: {out:?}");
        assert!(parse(&out).is_ok());
    }

    #[test]
    fn encrypted_literals_keep_keyword_boundaries_after_source_markers_are_stripped() {
        for source in ["return'fallback'", "return false or'fallback'", "return true and'fallback'", "return not'fallback'"] {
            let _scope = luaris_ast::source_map::Scope::enter(source);
            let marked = luaris_ast::source_map::mark_original(parse(source).unwrap());
            let encrypted = crate::string_encrypt::StringEncrypt { seed: 1 }.apply(marked);
            let output = print(&luaris_ast::source_map::strip(Minify.apply(encrypted)));
            assert!(parse(&output).is_ok(), "encrypted literal must stay separate from keywords in {source}");
        }
    }

    #[test]
    fn source_markers_after_minus_survive_minification_and_reparse() {
        for source in ["return -1", "return 4 - 1", "return 4 - -1"] {
            let _scope = luaris_ast::source_map::Scope::enter(source);
            let marked = luaris_ast::source_map::mark_original(parse(source).unwrap());
            let once = print(&Minify.apply(marked));
            let twice = Minify.apply(parse(&once).expect("marked minified source parses"));
            let stripped = print(&luaris_ast::source_map::strip(twice));
            let tokens = |text: &str| parse(text).unwrap().nodes().tokens()
                .map(|token| token.token().to_string()).collect::<Vec<_>>();
            assert_eq!(tokens(source), tokens(&stripped));
        }
    }
}
