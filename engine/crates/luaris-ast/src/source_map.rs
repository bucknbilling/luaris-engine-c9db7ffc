//! Build-local source locations carried through print/parse boundaries.
//!
//! Only markers issued by this scope are locations. Customer comments cannot
//! select an arbitrary line, and generated nodes without a location stay
//! unknown instead of borrowing positions in an intermediate source file.
use std::{cell::RefCell, collections::{HashMap,HashSet}};

use full_moon::{
    ast::Ast,
    node::Node,
    tokenizer::{Token, TokenReference, TokenType},
    visitors::VisitorMut,
};

#[derive(Default)]
struct Map {
    prefix: String,
    lines: HashMap<String, usize>,
    markers: HashMap<usize, full_moon::ShortString>,
}

thread_local! {
    static ACTIVE: RefCell<Option<Map>> = const { RefCell::new(None) };
}

pub struct Scope(Option<Map>);

impl Scope {
    pub fn enter(input: &str) -> Self {
        let used:HashSet<usize>=input.split('\u{1}').skip(1).filter_map(|part| {
            let (serial,_)=part.split_once(':')?;
            if serial.is_empty()||serial.len()>std::mem::size_of::<usize>()*2{return None;}
            usize::from_str_radix(serial,16).ok()
        }).collect();
        // Select an absent prefix in one input scan, including hostile collisions.
        let serial=(0..).find(|serial|!used.contains(serial)).expect("finite input prefixes");
        let prefix=format!("\u{1}{serial:x}:");
        Self(ACTIVE.with(|active| {
            active.replace(Some(Map {
                prefix,
                ..Map::default()
            }))
        }))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|active| active.replace(self.0.take()));
    }
}

/// Annotate the original parsed input once, before optimization or macros.
/// Markers contain no newline, preserving source-position macro semantics.
pub fn mark_original(ast: Ast) -> Ast {
    mark_with(ast, |token| Some(token.token().start_position().line()))
}

/// Annotate normalized source using a build-owned map, never positions in the
/// generated text. Missing entries deliberately leave generated nodes unmapped.
pub fn mark_mapped(ast: Ast, line_at: impl Fn(usize) -> Option<usize>) -> Ast {
    mark_with(ast, |token| line_at(token.token().start_position().bytes()))
}

/// Keep locations only for tokens that need them during source rewriting.
pub fn mark_selected(
    ast: Ast,
    line_at: impl Fn(usize) -> Option<usize>,
    selected: impl Fn(&TokenReference) -> bool,
) -> Ast {
    mark_with(ast, |token| selected(token).then(|| line_at(token.token().start_position().bytes())).flatten())
}

fn mark_with(ast: Ast, line_at: impl Fn(&TokenReference) -> Option<usize>) -> Ast {
    struct Mark<F>(F);
    impl<F: Fn(&TokenReference) -> Option<usize>> VisitorMut for Mark<F> {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            // Luau lexes `@name` and `@[` as single tokens: no trivia may follow `@`.
            if matches!(token.token_type(), TokenType::Eof) || token.is_symbol(full_moon::tokenizer::Symbol::AtSign) {
                return token;
            }
            let Some(line) = (self.0)(&token).filter(|line| *line > 0) else {
                return token;
            };
            let marker = ACTIVE.with(|active| {
                let mut active = active.borrow_mut();
                let map = active.as_mut()?;
                if let Some(marker) = map.markers.get(&line) { return Some(marker.clone()); }
                let marker = format!("{}{line:x}", map.prefix);
                map.lines.insert(marker.clone(), line);
                let marker: full_moon::ShortString = marker.into();
                map.markers.insert(line, marker.clone());
                Some(marker)
            });
            let Some(marker) = marker else { return token };
            // A separator avoids turning a minus followed by our comment
            // into a line comment (`---[[...]]`). Strip removes this separator.
            let mut trailing = Vec::new();
            if token.token().to_string() == "-" {
                trailing.push(Token::new(TokenType::spaces(1)));
            }
            trailing.push(Token::new(TokenType::MultiLineComment {
                blocks: 0,
                comment: marker,
            }));
            trailing.extend(token.trailing_trivia().cloned());
            TokenReference::new(
                token.leading_trivia().cloned().collect(),
                token.token().clone(),
                trailing,
            )
        }
    }
    Mark(line_at).visit_ast(ast)
}

fn token_line(token: &Token) -> Option<usize> {
    let TokenType::MultiLineComment { comment, .. } = token.token_type() else {
        return None;
    };
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()?
            .lines
            .get(comment.as_str())
            .copied()
    })
}

pub fn is_marker(token: &Token) -> bool {
    token_line(token).is_some()
}

/// The first surviving original token in a node. Never use transformed parser
/// positions as a fallback: those positions describe generated code.
pub fn line(node: &impl Node) -> Option<usize> {
    node.tokens()
        .find_map(|token| token.trailing_trivia().find_map(token_line))
}

/// Remove internal metadata before returning any artifact to a customer.
pub fn strip(ast: Ast) -> Ast {
    struct Strip;
    impl VisitorMut for Strip {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            if !token.leading_trivia().chain(token.trailing_trivia()).any(is_marker) {return token;}
            let trailing = token.trailing_trivia().collect::<Vec<_>>();
            let added_separator = token.is_symbol(full_moon::tokenizer::Symbol::Minus)
                && trailing.len() >= 2
                && trailing[0].to_string() == " "
                && is_marker(trailing[1]);
            let leading=token
                    .leading_trivia()
                    .filter(|t| !is_marker(t))
                    .cloned()
                    .collect();
            let trailing=trailing
                    .into_iter()
                    .skip(usize::from(added_separator))
                    .filter(|t| !is_marker(t))
                    .cloned()
                    .collect();
            token.with_trivia(leading,trailing)
        }
    }
    Strip.visit_ast(ast)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_markers_remain_unforgeable_and_share_line_storage() {
        let source="--[[\u{1}0:999]]\nlocal value=1+2+3+4; return value\n";
        let _scope=Scope::enter(source);
        let marked=mark_original(crate::parse(source).unwrap());
        ACTIVE.with(|active| {
            let active=active.borrow();let map=active.as_ref().unwrap();
            assert_ne!(map.prefix,"\u{1}0:");
            assert_eq!(map.markers.len(),1);
            assert!(map.markers.values().all(|marker|marker.len()<16));
        });
        let reparsed=crate::parse(&crate::print(&marked)).unwrap();
        assert_eq!(line(reparsed.nodes().last_stmt().unwrap()),Some(2));
        assert_eq!(crate::print(&strip(reparsed)),source);
    }

    #[test]
    fn locations_survive_reparse_and_do_not_trust_customer_markers() {
        let source = "--[[!luaris:origin:0:900]]\nlocal value = 1\n\nreturn value + missing()\n";
        let _scope = Scope::enter(source);
        let ast = mark_original(crate::parse(source).unwrap());
        assert_eq!(line(ast.nodes().stmts().next().unwrap()), Some(2));
        assert_eq!(line(ast.nodes().last_stmt().unwrap()), Some(4));
        let parsed = crate::parse(&crate::print(&ast)).unwrap();
        assert_eq!(line(parsed.nodes().last_stmt().unwrap()), Some(4));
        assert_eq!(crate::print(&strip(parsed)), source);
        let forged = crate::parse("return --[[!luaris:origin:0:900]] 1").unwrap();
        assert_eq!(line(forged.nodes().last_stmt().unwrap()), None);
    }

    #[test]
    fn external_line_maps_remain_build_scoped_and_strip_cleanly() {
        let source = "--[[!luaris:origin:0:900]]\nreturn value";
        let _scope = Scope::enter(source);
        let mapped = mark_mapped(crate::parse(source).unwrap(), |_| Some(17));
        let parsed = crate::parse(&crate::print(&mapped)).unwrap();
        assert_eq!(line(parsed.nodes().last_stmt().unwrap()), Some(17));
        assert_eq!(crate::print(&strip(parsed)), source);
        let unmapped = mark_mapped(crate::parse("return 1").unwrap(), |_| None);
        assert_eq!(line(unmapped.nodes().last_stmt().unwrap()), None);
    }

    #[test]
    fn attribute_at_signs_stay_attached_to_their_names() {
        let source = "@native function f() end\nlocal g = @checked function() end\n";
        let _scope = Scope::enter(source);
        let marked = crate::print(&mark_original(crate::parse(source).unwrap()));
        assert!(marked.contains("@native") && marked.contains("@checked"), "{marked}");
        let parsed = crate::parse(&marked).unwrap();
        assert_eq!(line(parsed.nodes().stmts().nth(1).unwrap()), Some(2));
        assert_eq!(crate::print(&strip(parsed)), source);
    }

    #[test]
    fn interpolation_and_nested_scopes_preserve_input() {
        let source = "local x=3\nreturn `hi {-x - 1} tail {x}`\n";
        let _scope = Scope::enter(source);
        let marked = mark_original(crate::parse(source).unwrap());
        let parsed = crate::parse(&crate::print(&marked)).unwrap();
        assert_eq!(line(parsed.nodes().last_stmt().unwrap()), Some(2));
        {
            let _inner = Scope::enter(&crate::print(&parsed));
            assert_eq!(line(parsed.nodes().last_stmt().unwrap()), None);
        }
        assert_eq!(crate::print(&strip(parsed)), source);
    }
}
