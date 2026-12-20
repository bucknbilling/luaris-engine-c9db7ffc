//! The extended Luau expression grammar is needed for
//! REWRITE's portable bitwise operators. Lua 5.2 also reserves `goto`, which is
//! a legal Luau identifier; the vendored parser handles it contextually.
use full_moon::{
    ast::Ast,
    tokenizer::{Lexer, LexerResult, Symbol, Token, TokenType},
    visitors::VisitorMut,
    LuaVersion,
};
use std::collections::HashSet;

fn symbol(token: &Token, wanted: Symbol) -> bool {
    matches!(token.token_type(), TokenType::Symbol { symbol } if *symbol == wanted)
}

// Lua's shift lexer and Luau's explicit generic calls spell << and >> the
// same way. Separate generic delimiters before the mixed parser sees them.
// Added trivia is removed after parsing, preserving the caller's source bytes.
fn generic_delimiters(tokens: &[&Token]) -> HashSet<usize> {
    let mut split = HashSet::new();
    let mut parentheses = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let inside = parentheses.last().copied().unwrap_or(false);
        if symbol(token, Symbol::LeftParen) {
            let rewrite = index > 0
                && matches!(tokens[index-1].token_type(), TokenType::Identifier { identifier } if matches!(identifier.as_str(), "LUARIS_REWRITE" | "LPH_REWRITE" | "CIPHER_REWRITE" | "LRH_REWRITE"));
            parentheses.push(inside || rewrite);
        } else if symbol(token, Symbol::RightParen) {
            parentheses.pop();
        }
        let double_angle =
            symbol(token, Symbol::DoubleLessThan) || symbol(token, Symbol::DoubleGreaterThan);
        if !double_angle {
            continue;
        }
        if !inside {
            split.insert(token.start_position().bytes() + 1);
            continue;
        }
        if !symbol(token, Symbol::DoubleLessThan)
            || index == 0
            || !(matches!(tokens[index - 1].token_type(), TokenType::Identifier { .. })
                || symbol(tokens[index - 1], Symbol::RightParen)
                || symbol(tokens[index - 1], Symbol::RightBracket))
        {
            continue;
        }
        // Within REWRITE, a valid explicit generic call takes precedence. To
        // spell the ambiguous shift chain a<<b>>(c), parenthesize (a<<b)>>(c).
        let mut depth = 0isize;
        let mut parens = 0isize;
        let mut end = None;
        for (offset, part) in tokens[index..].iter().enumerate() {
            if symbol(part, Symbol::LeftParen) {
                parens += 1;
            }
            if symbol(part, Symbol::RightParen) {
                parens -= 1;
            }
            if parens < 0 || symbol(part, Symbol::Semicolon) {
                break;
            }
            if symbol(part, Symbol::DoubleLessThan) {
                depth += 2;
            }
            if symbol(part, Symbol::LessThan) {
                depth += 1;
            }
            if symbol(part, Symbol::DoubleGreaterThan) {
                depth -= 2;
            }
            if symbol(part, Symbol::GreaterThan) {
                depth -= 1;
            }
            if depth <= 0 {
                end = Some(index + offset);
                break;
            }
        }
        let Some(end) = end.filter(|end| {
            tokens
                .get(end + 1)
                .is_some_and(|next| symbol(next, Symbol::LeftParen))
        }) else {
            continue;
        };
        let mut probe = "return f".to_owned();
        for part in &tokens[index..=end] {
            if symbol(part, Symbol::DoubleLessThan) {
                probe.push_str("< < ");
            } else if symbol(part, Symbol::DoubleGreaterThan) {
                probe.push_str("> > ");
            } else {
                probe.push_str(&part.to_string());
                probe.push(' ');
            }
        }
        probe.push_str("(x)");
        if full_moon::parse_fallible(&probe, LuaVersion::luau().with_lua53())
            .into_result()
            .is_ok()
        {
            split.extend(
                tokens[index..=end]
                    .iter()
                    .filter(|part| {
                        symbol(part, Symbol::DoubleLessThan)
                            || symbol(part, Symbol::DoubleGreaterThan)
                    })
                    .map(|part| part.start_position().bytes() + 1),
            );
        }
    }
    split
}

pub(super) fn parse(source: &str) -> Result<Ast, Vec<full_moon::Error>> {
    let version = LuaVersion::luau().with_lua53();
    if !source.contains("<<") && !source.contains(">>") {
        return full_moon::parse_fallible(source, version).into_result();
    }
    let LexerResult::Ok(tokens) = Lexer::borrowed(source, version).collect() else {
        return full_moon::parse_fallible(source, version).into_result();
    };
    let significant = tokens
        .iter()
        .filter(|t| !t.token_type().is_trivia())
        .collect::<Vec<_>>();
    let split = generic_delimiters(&significant);
    if split.is_empty() {
        return full_moon::parse_fallible(source, version).into_result();
    }
    let mut output = String::with_capacity(source.len() + split.len());
    let mut inserted = HashSet::new();
    let mut copied = 0;
    for token in significant {
        let middle = token.start_position().bytes() + 1;
        if split.contains(&middle) {
            output.push_str(&source[copied..middle]);
            inserted.insert(output.len());
            output.push(' ');
            copied = middle;
        }
    }
    output.push_str(&source[copied..]);
    let ast = full_moon::parse_fallible(&output, version).into_result()?;
    struct Restore(HashSet<usize>);
    impl VisitorMut for Restore {
        fn visit_token(&mut self, token: Token) -> Token {
            if matches!(token.token_type(), TokenType::Whitespace { .. })
                && self.0.contains(&token.start_position().bytes())
            {
                Token::new(TokenType::Whitespace {
                    characters: "".into(),
                })
            } else {
                token
            }
        }
    }
    Ok(Restore(inserted)
        .visit_ast(ast)
        .update_positions())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borrowed_and_owned_lexers_preserve_unicode_spans_and_recovery() {
        let source = "#!luau 🌙\r\n--[==[π ]=] \n🙂]==]\r\nlocal value = [=[中\r\n🙂]=]\nreturn \"é\"\n";
        let version = LuaVersion::luau();
        let owned = Lexer::new(&source.to_owned(), version).collect().unwrap();
        let borrowed = Lexer::borrowed(source, version).collect().unwrap();
        assert_eq!(owned, borrowed);
        assert_eq!(crate::print(&parse(source).unwrap()), source);
        let literal = owned.iter().find(|token| matches!(token.token_type(),
            TokenType::StringLiteral { multi_line_depth: 1, .. })).unwrap();
        let start = source.find("[=[中").unwrap();
        let end = source.find("🙂]=]").unwrap() + "🙂]=]".len();
        assert_eq!((literal.start_position().bytes(), literal.end_position().bytes()), (start, end));
        assert_eq!((literal.end_position().line(), literal.end_position().character()), (5, 5));
        for invalid in ["'unterminated 🌙", "--[==[π]=]", "\"α\nlocal x=0"] {
            assert!(full_moon::parse_fallible(invalid, version).into_result().is_err());
        }
    }

    #[test]
    fn extended_operators_preserve_luau_identifiers_comments_and_strings() {
        for source in [
            "local goto=7 return LUARIS_REWRITE(goto & 3)",
            "local t={goto=7} return LUARIS_REWRITE(t.goto | 2)",
            "local function goto(x) return x end return LUARIS_REWRITE(goto(3) << 2)",
            "-- goto is not a jump\nlocal text='goto & 3' return LUARIS_REWRITE(7 ~ 3)",
            "local __goto_identifier=1 local goto=2 return LUARIS_REWRITE(goto & __goto_identifier)",
            "local goto=7 return goto",
            "local goto=7 local x=goto print(x)",
            "type goto = number | string\nlocal v: goto=7 return LUARIS_REWRITE((v :: number) & 3)",
            "type Both = {x:number} & {y:number}\nlocal goto: Both={x=1,y=2} return goto.x",
            "local goto=7 return `value {goto}`",
            "local function id<T>(x:T):T return x end return id<<number>>(7)",
            "local function id<T>(x:T):T return x end return LUARIS_REWRITE(id<<number>>(7) & 3)",
            "return f<<Box<Box<number>>, number>>(x)",
            "return LUARIS_REWRITE(f<<Box<Box<number>>, number>>(x) & 3)",
            "return LUARIS_REWRITE((f)<<number>>(x) & 3)",
            "return LUARIS_REWRITE(t[1]<<number>>(x) & 3)",
            "return LUARIS_REWRITE((a<<b)>>(c))",
        ] {
            assert_eq!(crate::print(&parse(source).unwrap()), source);
        }
    }

    #[test]
    fn exponent_digit_separators_follow_luau() {
        let source = "return 1e_1, 1e+_1, 1E-_1_0, 1_000e1_0, 1.5e_2_";
        let ast = parse(source).unwrap();
        assert_eq!(crate::print(&ast), source);
        let Some(full_moon::ast::LastStmt::Return(returned)) = ast.nodes().last_stmt() else { unreachable!() };
        assert_eq!(returned.returns().iter().filter(|value| matches!(value, full_moon::ast::Expression::Number(_))).count(), 5);
        for invalid in ["return 1e_", "return 1e+_ + 1", "return 1e"] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn casts_to_type_names_can_precede_labels() {
        use full_moon::ast::{Expression, Stmt};
        for (source, labels) in [
            ("local n = 0\n::top::\nlocal v = n :: number\n::mid::\nif v < 1 then goto top end", 2),
            ("local t = {x = 1}\nlocal z = t.x :: any\n::done::\n::again::\nreturn z", 2),
            ("local v = n::after::\nprint(v)", 1),
            ("local v = (n :: number)::after::\nreturn v", 1),
        ] {
            let ast = parse(source).unwrap();
            assert_eq!(crate::print(&ast), source);
            assert_eq!(ast.nodes().stmts().filter(|s| matches!(s, Stmt::Label(_))).count(), labels, "{source}");
        }
        let ast = parse("local v = n :: number\n::mid::").unwrap();
        let Some(Stmt::LocalAssignment(local)) = ast.nodes().stmts().next() else { unreachable!() };
        assert!(matches!(local.expressions().iter().next(), Some(Expression::TypeAssertion { .. })));
    }

    #[test]
    fn contextual_goto_is_lossless_without_stealing_identifier_uses() {
        for source in [
            "goto done ::done:: return 1",
            "local goto=7 local x=goto print(x) goto done ::done:: return x",
            "local function goto(x) return x end goto(3) goto done ::done::",
            "goto = 3 local t={goto=4} t.goto=5 goto done ::done::",
        ] {
            let ast=parse(source).unwrap();
            assert_eq!(crate::print(&ast),source);
            assert!(ast.nodes().stmts().any(|s| matches!(s,full_moon::ast::Stmt::Goto(_))));
        }
        assert!(parse("goto").is_err());
    }
}
