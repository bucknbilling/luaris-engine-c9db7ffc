//! Normalize non-standard Lua dialects to standard Lua before parsing.
//!
//! GMod's GLua and FiveM's Cfx Lua accept syntax that full_moon (standard Lua)
//! rejects, so a script written for those hosts cannot be parsed, let alone
//! protected. This pass rewrites the dialect extensions into equivalent standard
//! Lua while leaving string and comment contents untouched:
//!
//! GLua: `//` line comments -> `--`, `/* */` block comments -> `--[[ ]]`,
//!       `!=` -> `~=`, `&&` -> `and`, `||` -> `or`, unary `!` -> `not`.
//! Cfx:  backtick hash strings `` `name` `` -> the uint32 joaat hash integer.
//! Luau: `if local`/`while local` conditional bindings -> scoped locals,
//!       `@[a, b args]` attribute lists -> `@a @b`.
//!
//! The scanner is string/comment aware: replacements only happen in code, never
//! inside `'...'`, `"..."`, `[[...]]`/`[=[...]=]` long strings, or comments. The
//! output is standard Lua that the normal pipeline parses and protects.

mod attribute_lists;
mod cfx_optional;
mod conditional_bindings;
mod locations;
pub use locations::NormalizedSource;
use locations::SourceLines;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    Standard,
    Glua,
    Cfx,
}

impl Dialect {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "standard" | "lua" => Some(Self::Standard),
            "glua" | "gmod" => Some(Self::Glua),
            "cfx" | "fivem" => Some(Self::Cfx),
            _ => None,
        }
    }
}

/// FiveM's joaat hash: Jenkins one-at-a-time over the lowercased bytes, kept in
/// 32 bits. A backtick string compiles to this value.
fn joaat(text: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for &byte in text {
        let byte = byte.to_ascii_lowercase();
        hash = hash.wrapping_add(u32::from(byte));
        hash = hash.wrapping_add(hash << 10);
        hash ^= hash >> 6;
    }
    hash = hash.wrapping_add(hash << 3);
    hash ^= hash >> 11;
    hash = hash.wrapping_add(hash << 15);
    hash
}

/// The opening long-bracket level at `bytes[i..]` (`[[` -> 0, `[=[` -> 1, ...),
/// or None if it is not a long-bracket opener.
fn long_open(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'[') {
        return None;
    }
    let mut j = i + 1;
    while bytes.get(j) == Some(&b'=') {
        j += 1;
    }
    (bytes.get(j) == Some(&b'[')).then_some(j - i - 1)
}

/// Locate a long string/comment's end without decoding or rewriting its bytes.
fn long_end(bytes: &[u8], i: usize, level: usize) -> usize {
    let open_len = level + 2;
    let mut j = i + open_len;
    while j < bytes.len() {
        if bytes[j] == b']' {
            let mut k = j + 1;
            let mut eq = 0;
            while bytes.get(k) == Some(&b'=') {
                eq += 1;
                k += 1;
            }
            if eq == level && bytes.get(k) == Some(&b']') {
                return k + 1;
            }
        }
        j += 1;
    }
    j
}

/// Copies a quoted string `'...'`/`"..."` verbatim (respecting `\` escapes) from
/// the opening quote at `i`, returning the index past the closing quote.
fn quoted_end(bytes: &[u8], i: usize, quote: u8) -> usize {
    let mut j = i + 1;
    while j < bytes.len() {
        let c = bytes[j];
        if c == b'\\' {
            j = (j + 2).min(bytes.len());
            continue;
        }
        j += 1;
        if c == quote {
            break;
        }
    }
    j
}

// Luaris accepts multiline hash literals as a compatibility extension.
fn cfx_hash_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut index = start + 1;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'`' => return Some(index + 1),
            b'\\' => {
                let escaped = *bytes.get(index + 1)?;
                index += 2;
                if escaped == b'z' {
                    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
                        index += 1;
                    }
                } else if escaped == b'\r' && bytes.get(index) == Some(&b'\n') {
                    index += 1;
                }
            }
            _ => index += 1,
        }
    }
    None
}

fn line_end(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .position(|byte| matches!(byte, b'\n' | b'\r'))
        .map_or(bytes.len(), |offset| start + offset)
}

pub fn normalize(source: &str, dialect: Dialect) -> String {
    normalize_with_locations(source, dialect).source
}

pub fn normalize_with_locations(source: &str, dialect: Dialect) -> NormalizedSource {
    let hash_prefix = (dialect == Dialect::Cfx && source.contains('`'))
        .then(|| fresh_temp(source, "__cfxhash_", &mut 0));
    let normalized = attribute_lists::lower(normalize_at(source, dialect, 1, hash_prefix.as_deref()));
    if dialect != Dialect::Cfx {
        return conditional_bindings::lower(normalized);
    }
    let normalized = cfx_optional::lower(normalized);
    conditional_bindings::lower(match hash_prefix {
        Some(prefix) => cfx_optional::lower_hashes(normalized, &prefix),
        None => normalized,
    })
}

/// Standard Lua treats both orders of a mixed newline pair as one line.
pub fn normalize_line_endings(source: &str, lua51: bool) -> Cow<'_, str> {
    if !source.contains('\r') {
        return Cow::Borrowed(source);
    }
    let mut output = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    while let Some(character) = chars.next() {
        if !matches!(character, '\r' | '\n') {
            output.push(character);
            continue;
        }
        if (character == '\r' && chars.peek() == Some(&'\n'))
            || (lua51 && character == '\n' && chars.peek() == Some(&'\r'))
        {
            chars.next();
        }
        output.push('\n');
    }
    Cow::Owned(output)
}

/// Canonicalize Lua 5.1 short-string escapes before the portable passes read them.
pub fn normalize_lua51_short_strings(ast: luaris_ast::Ast) -> Result<luaris_ast::Ast, &'static str> {
    use full_moon::{
        tokenizer::{StringLiteralQuoteType, Token, TokenReference, TokenType},
        visitors::VisitorMut,
    };

    #[derive(Default)]
    struct Escapes {
        invalid: bool,
    }

    impl VisitorMut for Escapes {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            let TokenType::StringLiteral { literal, quote_type, .. } = token.token_type() else {
                return token;
            };
            if !matches!(quote_type, StringLiteralQuoteType::Single | StringLiteralQuoteType::Double)
                || !literal.contains(['\\', '\n', '\r'])
            {
                return token;
            }

            let mut chars = literal.chars();
            let mut body = String::with_capacity(literal.len());
            while let Some(character) = chars.next() {
                match character {
                    '\\' => {
                        let Some(escaped) = chars.next() else {
                            self.invalid = true;
                            return token;
                        };
                        if let Some(first) = escaped.to_digit(10) {
                            let value = chars.clone().take(2)
                                .map_while(|digit| digit.to_digit(10))
                                .fold(first, |value, digit| value * 10 + digit);
                            if value > 255 {
                                self.invalid = true;
                                return token;
                            }
                        }
                        if matches!(escaped, 'a' | 'b' | 'f' | 'n' | 'r' | 't' | 'v' | '\\' | '"' | '\'' | '0'..='9' | '\n' | '\r') {
                            body.push('\\');
                        }
                        body.push(escaped);
                    }
                    '\n' | '\r' => {
                        self.invalid = true;
                        return token;
                    }
                    _ => body.push(character),
                }
            }
            if body.len() == literal.len() {
                return token;
            }
            token.with_token(Token::new(TokenType::StringLiteral {
                literal: body.into(),
                multi_line_depth: 0,
                quote_type: *quote_type,
            }))
        }
    }

    let mut visitor = Escapes::default();
    let ast = visitor.visit_ast(ast);
    if visitor.invalid {
        Err("Invalid Lua 5.1 short-string escape or line break")
    } else {
        Ok(ast)
    }
}

/// Lua 5.1 folds `-0.0` into a constant keyed by value, so it merges with any
/// other zero constant in its function and loses the sign (5.2+ key by bits).
/// Protection adds such zeros, so negative zero becomes arithmetic 5.1 never folds.
/// `integer_zero` also rewrites `-0`, which is -0.0 only on a real Lua 5.1 host.
pub fn preserve_lua51_negative_zero(ast: luaris_ast::Ast, integer_zero: bool) -> luaris_ast::Ast {
    use full_moon::{ast::{Expression, UnOp}, visitors::VisitorMut};

    struct NegativeZero { integer_zero: bool }
    impl VisitorMut for NegativeZero {
        fn visit_expression_end(&mut self, expression: Expression) -> Expression {
            let Expression::UnaryOperator { unop: UnOp::Minus(minus), expression: operand } = &expression else {
                return expression;
            };
            let mut inner = operand.as_ref();
            while let Expression::Parentheses { expression, .. } = inner {
                inner = expression;
            }
            let Expression::Number(number) = inner else { return expression };
            let text = number.token().to_string();
            let hex = text.starts_with("0x") || text.starts_with("0X");
            let float = text.contains(['.', 'p', 'P']) || (!hex && text.contains(['e', 'E']));
            if crate::numbers::parse_number(&text) != Some(0.0) || !(float || self.integer_zero) {
                return expression;
            }
            // Division by a literal zero is never folded, so this stays a runtime -0.
            let Some(runtime) = crate::util::parse_expr("(-1/(1/0))") else { return expression };
            let leading = minus.leading_trivia().cloned().collect();
            let trailing = number.trailing_trivia().cloned().collect();
            crate::util::graft_trivia(runtime, leading, trailing)
        }
    }
    NegativeZero { integer_zero }.visit_ast(ast)
}

/// Luau keeps standalone CR bytes inside long strings. Escape them before
/// source cleanup normalizes the surrounding file's physical newlines.
pub fn preserve_luau_long_string_newlines(ast: luaris_ast::Ast) -> luaris_ast::Ast {
    use full_moon::{
        tokenizer::{StringLiteralQuoteType, Token, TokenReference, TokenType},
        visitors::VisitorMut,
    };

    struct EscapeCarriageReturns;
    impl VisitorMut for EscapeCarriageReturns {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            let TokenType::StringLiteral { literal, quote_type: StringLiteralQuoteType::Brackets, .. } = token.token_type() else {
                return token;
            };
            if !literal.match_indices('\r').any(|(index, _)| literal.as_bytes().get(index + 1) != Some(&b'\n')) {
                return token;
            }
            let cooked = literal.replace("\r\n", "\n");
            let cooked = cooked.strip_prefix('\n').unwrap_or(&cooked);
            let mut escaped = String::with_capacity(cooked.len());
            for character in cooked.chars() {
                match character {
                    '\r' => escaped.push_str("\\r"),
                    '\n' => escaped.push_str("\\n"),
                    '\\' => escaped.push_str("\\\\"),
                    '"' => escaped.push_str("\\\""),
                    '\0' => escaped.push_str("\\000"),
                    _ => escaped.push(character),
                }
            }
            token.with_token(Token::new(TokenType::StringLiteral {
                literal: escaped.into(),
                multi_line_depth: 0,
                quote_type: StringLiteralQuoteType::Double,
            }))
        }
    }
    EscapeCarriageReturns.visit_ast(ast)
}

/// The byte offset of the first string with a `\u{...}` escape Luau rejects.
/// Luau reads at most 16 digits into a wrapping 32-bit code below U+110000.
pub fn invalid_luau_unicode_escape(ast: &luaris_ast::Ast) -> Option<usize> {
    use full_moon::tokenizer::{StringLiteralQuoteType, TokenType};
    fn valid(literal: &str) -> bool {
        let mut bytes = literal.bytes();
        while let Some(byte) = bytes.next() {
            if byte != b'\\' || bytes.next() != Some(b'u') {
                continue;
            }
            if bytes.next() != Some(b'{') {
                return false;
            }
            let (mut code, mut digits) = (0u32, 0);
            loop {
                match bytes.next() {
                    Some(b'}') if digits > 0 => break,
                    Some(digit) if digits < 16 && digit.is_ascii_hexdigit() => {
                        code = code.wrapping_mul(16).wrapping_add(char::from(digit).to_digit(16).unwrap_or(0));
                        digits += 1;
                    }
                    _ => return false,
                }
            }
            if code >= 0x11_0000 {
                return false;
            }
        }
        true
    }
    let mut invalid = None;
    crate::scope::for_each_token(ast, |token| {
        let literal = match token.token_type() {
            TokenType::StringLiteral { literal, quote_type: StringLiteralQuoteType::Single | StringLiteralQuoteType::Double, .. } => literal,
            TokenType::InterpolatedString { literal, .. } => literal,
            _ => return,
        };
        if invalid.is_none() && literal.contains("\\u") && !valid(literal) {
            invalid = Some(token.start_position().bytes());
        }
    });
    invalid
}

/// Luau saturates hexadecimal and binary literals beyond 64 bits; the VMs
/// read constants with `tonumber`, which keeps the exact value instead.
/// Spell such literals as the value Luau compiles them to.
pub fn saturate_luau_integer_literals(ast: luaris_ast::Ast) -> luaris_ast::Ast {
    use full_moon::{
        tokenizer::{Token, TokenReference, TokenType},
        visitors::VisitorMut,
    };
    struct Saturate;
    impl VisitorMut for Saturate {
        fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
            let TokenType::Number { text } = token.token_type() else { return token };
            let digits = text.replace('_', "");
            let radix = match digits.get(..2) {
                Some("0x" | "0X") => 16,
                Some("0b" | "0B") => 2,
                _ => return token,
            };
            if !u64::from_str_radix(&digits[2..], radix)
                .is_err_and(|error| *error.kind() == std::num::IntErrorKind::PosOverflow)
            {
                return token;
            }
            token.with_token(Token::new(TokenType::Number { text: "0xFFFFFFFFFFFFFFFF".into() }))
        }
    }
    Saturate.visit_ast(ast)
}

/// Type functions run only in the type checker and may not reference runtime
/// locals, which literal and VM passes introduce. Protected output omits them.
pub fn strip_type_functions(ast: luaris_ast::Ast) -> luaris_ast::Ast {
    use full_moon::{
        ast::{Block, Stmt},
        tokenizer::TokenReference,
        visitors::VisitorMut,
    };
    fn type_function(statement: &Stmt) -> bool {
        matches!(statement, Stmt::TypeFunction(_) | Stmt::ExportedTypeFunction(_))
    }
    struct Strip;
    impl VisitorMut for Strip {
        fn visit_block(&mut self, block: Block) -> Block {
            if !block.stmts().any(type_function) {
                return block;
            }
            let mut statements: Vec<(Stmt, Option<TokenReference>)> = Vec::new();
            for (statement, semicolon) in block.stmts_with_semicolon().cloned() {
                if type_function(&statement) {
                    // Keep statements apart: `f\n(g)()` must not become a call.
                    if let Some(previous) = statements.last_mut() {
                        previous.1.get_or_insert_with(|| TokenReference::symbol(";").expect("semicolon token"));
                    }
                } else {
                    statements.push((statement, semicolon));
                }
            }
            block.with_stmts(statements)
        }
    }
    Strip.visit_ast(ast)
}

fn normalize_at(source: &str, dialect: Dialect, first_line: usize, hash_prefix: Option<&str>) -> NormalizedSource {
    let mut out = NormalizedSource::default();
    if dialect == Dialect::Standard {
        out.copied(source, first_line);
        return out;
    }
    let glua = dialect == Dialect::Glua;
    let cfx = dialect == Dialect::Cfx;
    let bytes = source.as_bytes();
    let lines = SourceLines::new(source, first_line);
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        let line = lines.at(i);
        // Standard line comment: copy to end of line untouched.
        if c == b'-' && bytes.get(i + 1) == Some(&b'-') {
            if let Some(level) = long_open(bytes, i + 2) {
                let end = long_end(bytes, i + 2, level);
                out.copied(&source[i..end], line);
                i = end;
                continue;
            }
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.copied(&source[start..i], line);
            continue;
        }
        // Long string.
        if let Some(level) = long_open(bytes, i) {
            let end = long_end(bytes, i, level);
            out.copied(&source[i..end], line);
            i = end;
            continue;
        }
        // Quoted strings.
        if c == b'\'' || c == b'"' {
            let end = quoted_end(bytes, i, c);
            out.copied(&source[i..end], line);
            i = end;
            continue;
        }
        if glua || cfx {
            // `//` line comment -> `--`.
            if glua && c == b'/' && bytes.get(i + 1) == Some(&b'/') {
                out.generated("--", line);
                i += 2;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.copied(&source[start..i], line);
                continue;
            }
            // `/* ... */` block comment -> `--[[ ... ]]`.
            if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                let start = i;
                while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                let body = &source[start..i];
                let mut equals = String::new();
                while body.contains(&format!("]{equals}]"))
                    || (equals.is_empty() && body.ends_with(']'))
                {
                    equals.push('=');
                }
                out.generated(&format!("--[{equals}["), line);
                out.copied(body, line);
                if i < bytes.len() {
                    out.generated(&format!("]{equals}]"), lines.at(i));
                }
                i += 2.min(bytes.len().saturating_sub(i));
                continue;
            }
            if glua && c == b'!' {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.generated("~=", line);
                    i += 2;
                } else {
                    out.generated(" not ", line);
                    i += 1;
                }
                continue;
            }
            if glua && c == b'&' && bytes.get(i + 1) == Some(&b'&') {
                out.generated(" and ", line);
                i += 2;
                continue;
            }
            if glua && c == b'|' && bytes.get(i + 1) == Some(&b'|') {
                out.generated(" or ", line);
                i += 2;
                continue;
            }
        }
        if cfx && c == b'`' {
            let Some(end) = cfx_hash_end(bytes, i) else {
                out.copied(&source[i..], line);
                break;
            };
            let body = &bytes[i + 1..end - 1];
            let value = if !body.contains(&b'\\') {
                Some(joaat(body))
            } else {
                crate::string_encrypt::decode_interpolated_string(body).map(|decoded| joaat(&decoded))
            };
            if let (Some(value), Some(prefix)) = (value, hash_prefix) {
                out.generated(&format!("'{prefix}_{}'", value as i32), line);
            } else {
                out.copied(&source[i..end], line);
            }
            i = end;
            continue;
        }
        // Copy ordinary code in runs. UTF-8 continuation bytes cannot equal
        // these ASCII dispatch characters, so every stopping point is a valid
        // character boundary and line-map work stays proportional to edits.
        let mut end = i + source[i..].chars().next().unwrap().len_utf8();
        while end < bytes.len()
            && !matches!(bytes[end], b'-' | b'[' | b'\'' | b'"')
            && !(glua && matches!(bytes[end], b'/' | b'!' | b'&' | b'|'))
            && !(cfx && (bytes[end] == b'`' || bytes[end..].starts_with(b"/*")))
        {
            end += 1;
        }
        out.copied(&source[i..end], line);
        i = end;
    }
    out
}

fn fresh_temp(source: &str, prefix: &str, serial: &mut usize) -> String {
    loop {
        let name = format!("{prefix}{serial}");
        *serial += 1;
        if !source.contains(&name) {
            return name;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glua(s: &str) -> String {
        normalize(s, Dialect::Glua)
    }

    #[test]
    fn lua51_negative_zero_survives_other_zero_constants() {
        let portable = luaris_ast::print(&preserve_lua51_negative_zero(luaris_ast::parse("return -0, -0e0, -0x0\n").unwrap(), false));
        assert!(portable.starts_with("return -0, (-1/(1/0)), -0x0"), "5.3 integer zeros keep their subtype: {portable}");
        let source = "local z=0 return 1/-0.0, 1/(-(0)), -0.5, -1, - -0.0\n";
        let out = luaris_ast::print(&preserve_lua51_negative_zero(luaris_ast::parse(source).unwrap(), true));
        assert!(!out.contains("-0.0") && out.contains("-0.5") && out.contains("-1,"), "{out}");
        let Ok(lua51) = std::env::var("LUARIS_LUA51") else { return };
        let path = std::env::temp_dir().join(format!("luaris-negzero-{}.lua", std::process::id()));
        std::fs::write(&path, format!("local function f() {out} end print(f())")).unwrap();
        let ran = std::process::Command::new(lua51).arg(&path).output().unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "-inf\t-inf\t-0.5\t-1\t0", "{out}");
    }

    #[test]
    fn rewrites_glua_operators_and_comments_outside_strings() {
        let out = glua("if a != b && c || !d then end // trailing\n");
        assert!(out.contains("a ~= b"), "{out}");
        assert!(out.contains(" and "), "{out}");
        assert!(out.contains(" or "), "{out}");
        assert!(out.contains(" not d"), "{out}");
        assert!(out.contains("-- trailing"), "{out}");
        assert!(!out.contains("//"), "{out}");
    }

    #[test]
    fn leaves_dialect_tokens_inside_strings_and_comments_alone() {
        let out =
            glua("local s = \"a && b // c != d\"\n-- raw // != && text\nlocal t = [[x || y]]\n");
        assert!(out.contains("\"a && b // c != d\""), "{out}");
        assert!(out.contains("-- raw // != && text"), "{out}");
        assert!(out.contains("[[x || y]]"), "{out}");
    }

    #[test]
    fn glua_block_comment_becomes_long_comment() {
        let out = glua("local a = 1 /* block\ncomment */ local b = 2\n");
        assert!(out.contains("--[[ block\ncomment ]]"), "{out}");
        assert!(out.contains("local a = 1"), "{out}");
        assert!(out.contains("local b = 2"), "{out}");
    }

    #[test]
    fn cfx_backtick_hashes_lowercased_joaat() {
        // joaat("prop_barrier_work05a") is a known GTA hash: 0x8C7E5D9F? compute live.
        let out = normalize("local h = `Test`\n", Dialect::Cfx);
        let expected = (joaat(b"test") as i32).to_string();
        assert_eq!(cfx("return `T\\x65st`"), format!("return {expected}"));
        assert!(luaris_ast::parse(&cfx("return `Test")).is_err());
        assert!(
            out.contains(&format!("local h = {expected}")),
            "{out}: expected {expected}"
        );
        assert!(!out.contains('`'), "{out}");
    }

    #[test]
    fn standard_dialect_is_identity() {
        let s = "local a = b // c\nif x != y then end\n";
        assert_eq!(normalize(s, Dialect::Standard), s);
    }

    fn cfx(s: &str) -> String {
        normalize(s, Dialect::Cfx)
    }

    #[test]
    fn cfx_local_in_unpacks_by_field_once() {
        let out = cfx("local a, b in t\nprint(a, b)\n");
        assert!(out.contains("local a, b ="), "{out}");
        assert_eq!(out.matches("((t").count(), 1, "{out}");
        assert!(!out.contains(" in "), "{out}");
        // Parses as standard Lua.
        luaris_ast::parse(&out).unwrap();
    }

    #[test]
    fn cfx_safe_nav_field_and_index() {
        let out = cfx("local x = a?.b\nlocal y = a?[k]\n");
        assert!(
            out.contains("if not __cfxq_0 then return __cfxq_0 end;return (__cfxq_0.b"),
            "{out}"
        );
        assert!(
            out.contains("if not __cfxq_1 then return __cfxq_1 end;return (__cfxq_1[k]"),
            "{out}"
        );
        assert!(!out.contains("?."), "{out}");
        luaris_ast::parse(&out).unwrap();
    }

    #[test]
    fn cfx_quoted_optional_keys_and_unpack_expressions_parse() {
        let source = r#"local t = {x=3, ["]"]=17}
local x in ({x="a;b"}) -- keep the trailing comment
local quoted = t?["]"]
local long = t?[ [=[x]=] ]
local with_comment = t?["x" -- leave this newline
]
return x, quoted, long, with_comment
"#;
        let output = cfx(source);
        assert!(!output.contains("?.") && !output.contains("?["), "{output}");
        luaris_ast::parse(&output).unwrap();
    }

    #[test]
    fn cfx_safe_nav_chains() {
        let out = cfx("return a?.b?.c\n");
        // One short circuit protects the complete chain.
        assert_eq!(out.matches("function(__cfxq").count(), 1, "{out}");
        luaris_ast::parse(&out).unwrap();
    }

    #[test]
    fn cfx_safe_nav_preserves_luau_optional_types() {
        for source in [
            "local value: {x:number}? = nil\nreturn value?.x",
            "local value: {x:number}?\n(print)('first')\nprint(value?.x)",
        ] {
            let output = normalize(source, Dialect::Cfx);
            assert!(output.contains("{x:number}?"));
            assert!(!output.contains("?."));
            assert!(luaris_ast::parse(&output).is_ok(), "{output}");
        }
    }

    #[test]
    fn cfx_safe_nav_left_untouched_inside_strings() {
        let out = cfx("local s = \"a?.b\"\n");
        assert!(out.contains("\"a?.b\""), "{out}");
    }

    #[test]
    fn unicode_and_comment_delimiters_remain_data() {
        let source = "-- commentaire café\nlocal text='こんにちは🔥'\nlocal long=[=[é 🧩]=]\nreturn text,long";
        for dialect in [Dialect::Standard, Dialect::Glua, Dialect::Cfx] {
            assert_eq!(normalize(source, dialect), source);
        }
        let out = glua("/* ]=] ]] café\n🧩 */ return 'safe'");
        let ast = luaris_ast::parse(&out).unwrap();
        assert_eq!(ast.nodes().stmts().count(), 0);
        assert!(ast
            .nodes()
            .last_stmt()
            .unwrap()
            .to_string()
            .contains("'safe'"));
        assert!(luaris_ast::parse(&glua("/* missing close")).is_err());
    }

    #[test]
    fn unicode_escapes_follow_luau_limits() {
        let check = |source: &str| invalid_luau_unicode_escape(&luaris_ast::parse(source).unwrap());
        for valid in [
            r#"return "\u{10FFFF}\u{0}\u{000000000041}\u{100000041}", '\u{D800}', [[\u{110000}]], "\\u{110000}""#,
            r#"return `a{1}\u{10FFFF}`"#,
        ] {
            assert_eq!(check(valid), None, "{valid}");
        }
        for invalid in [r#""\u{110000}""#, r#""\u{}""#, r#""\u{41""#, r#"'\u41'"#, r#""\u{FFFFFFFFF}""#, r#""\u{00000000000000041}""#, r#"`\u{110000}{1}`"#] {
            assert_eq!(check(&format!("local x = 1\nreturn {invalid}")), Some(19), "{invalid}");
        }
    }

    #[test]
    fn overflowing_integer_literals_take_luau_values() {
        let source = "return 0xFFFFFFFFFFFFFFFFFF, 0b11111111111111111111111111111111111111111111111111111111111111111, 0x1_0000_0000_0000_0000, 0xFFFF_FFFF_FFFF_FFFF, 0x10, 1e400, 0x1p4";
        let output = luaris_ast::print(&saturate_luau_integer_literals(luaris_ast::parse(source).unwrap()));
        assert_eq!(output, "return 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFF_FFFF_FFFF_FFFF, 0x10, 1e400, 0x1p4");
    }

    #[test]
    fn type_functions_are_removed_without_joining_statements() {
        let source = "local f = g\ntype function F(t) return t end\n(f)()\nexport type function G(t)\n  return t\nend\ntype T = F<number>\ndo type function H(t) return t end end\nreturn f";
        let output = luaris_ast::print(&strip_type_functions(luaris_ast::parse(source).unwrap()));
        assert_eq!(output, "local f = g\n;(f)()\n;type T = F<number>\ndo end\nreturn f");
    }

    #[test]
    fn mappings_follow_moved_expressions_and_avoid_user_temp_names() {
        let source = "local __cfxu_0,__cfxq_1=7,9\nlocal first,\nsecond in\ngetter()\nlocal result = (\nmake()\n)?[\nkey()\n]\nreturn result";
        let out = normalize_with_locations(source, Dialect::Cfx);
        luaris_ast::parse(&out.source).unwrap();
        for word in ["getter", "make", "key", "return result"] {
            let original = source[..source.find(word).unwrap()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            assert_eq!(
                out.original_line(out.source.find(word).unwrap()),
                Some(original),
                "{word}: {}",
                out.source
            );
        }
        assert_eq!(out.source.matches("getter()").count(), 1);
        assert!(!out.source.contains("function(__cfxq_1)"));
        assert!(luaris_ast::parse(&normalize("return ?[x]", Dialect::Cfx)).is_err());
    }
}
