//! Token-aware outer-shell compaction and optional mixed-base number spelling.
//!
//! Unlike the former hand-written TypeScript scanner, this consumes
//! full_moon's Luau lexer stream.  Quoted/long/interpolated strings are
//! therefore indivisible tokens and comment removal cannot rewrite their
//! contents.

use std::collections::BTreeSet;

use full_moon::ast::LuaVersion;
use full_moon::tokenizer::{Lexer, LexerResult, TokenType};

#[derive(Clone, Copy, Debug)]
pub struct AntiBeautifyOptions {
    pub obfuscate_numbers: bool,
    pub allow_underscores: bool,
    /// Anti-format: prepend an inert long-bracket string whose contents carry
    /// lower-level close sequences and code-like fragments. Real Luau lexes it
    /// as one dead string, but hand-rolled lexers/beautifiers (and lexer-based
    /// dumpers such as the Aspect env-logger's `lex()`) that mismatch bracket
    /// levels desync and mis-tokenize the rest of the program. Zero runtime cost.
    pub lexer_trap: bool,
    pub seed: u32,
}

impl Default for AntiBeautifyOptions {
    fn default() -> Self {
        Self {
            obfuscate_numbers: false,
            allow_underscores: false,
            lexer_trap: false,
            seed: 0xC1FE_7CA7,
        }
    }
}

/// Build one inert, scoped lexer-desync trap: `do local _x=[==[...]==] end;`
/// The bracket level and fragment order vary by seed for polymorphism. Content
/// never contains the level-matching close, so real Luau lexes it as a single
/// string token; naive first-`]]` (or fixed-level) lexers desync on it.
fn build_lexer_trap(seed: u32) -> String {
    let mut rng = NumericRng::new(seed ^ 0x5EED_F0A7);
    let name: String = (0..1 + (rng.next_f64() * 5.0) as usize)
        .map(|_| (b'a' + (rng.next_f64() * 26.0) as u8) as char)
        .collect();
    // Level 2..=4. All lower-level closers ("]]", "]=]", ...) are safe to embed.
    let level = 2 + (rng.next_f64() * 3.0) as usize;
    let eq = "=".repeat(level);
    let mut fragments: Vec<String> = vec![
        "]]".into(),
        "]=]".into(),
        "end end))".into(),
        "\"'\"'".into(),
        "){} then".into(),
        "--[[ do ]]".into(),
    ];
    // Embed every strictly-lower-level closer so fixed-level scanners also break.
    for k in 0..level {
        fragments.push(format!("]{}]", "=".repeat(k)));
    }
    // Seeded shuffle (Fisher-Yates).
    for i in (1..fragments.len()).rev() {
        let j = (rng.next_f64() * (i as f64 + 1.0)) as usize;
        fragments.swap(i, j);
    }
    format!("do local _{name}=[{eq}[ {} ]{eq}] end;", fragments.join(" "))
}

pub fn anti_beautify_lua(source: &str, options: AntiBeautifyOptions) -> Result<String, String> {
    let tokens = match Lexer::new(source, LuaVersion::new()).collect() {
        LexerResult::Ok(tokens) => tokens,
        LexerResult::Recovered(_, errors) | LexerResult::Fatal(errors) => {
            return Err(format!("cannot compact invalid Lua/Luau: {errors:#?}"));
        }
    };

    let mut random = NumericRng::new(options.seed);
    let mut output = String::with_capacity(source.len());
    let mut previous = String::new();
    let mut pending_space = false;

    if options.lexer_trap {
        // Leading dead statement; the trailing `;` and space keep the following
        // chunk unambiguous regardless of what statement starts it.
        output.push_str(&build_lexer_trap(options.seed));
        output.push(' ');
    }

    for token in tokens {
        if token.token_type().is_trivia() {
            pending_space = true;
            continue;
        }
        if matches!(token.token_type(), TokenType::Eof) {
            continue;
        }
        let rendered = match token.token_type() {
            TokenType::Number { text } if options.obfuscate_numbers => {
                obfuscate_numeric_literal(text.as_str(), &mut random, options.allow_underscores)
            }
            _ => token.to_string(),
        };
        if needs_space(&previous, &rendered, pending_space) {
            output.push(' ');
        }
        output.push_str(&rendered);
        previous = rendered;
        pending_space = false;
    }

    // The output must remain valid under the same lexer. This catches future
    // token-spacing regressions before a malformed customer build escapes.
    match Lexer::new(&output, LuaVersion::new()).collect() {
        LexerResult::Ok(_) => Ok(output),
        LexerResult::Recovered(_, errors) | LexerResult::Fatal(errors) => Err(format!(
            "anti-beautify produced invalid Lua/Luau: {errors:#?}"
        )),
    }
}

fn obfuscate_numeric_literal(
    token: &str,
    random: &mut NumericRng,
    allow_underscores: bool,
) -> String {
    let canonical = token.replace('_', "");
    if canonical
        .bytes()
        .any(|byte| matches!(byte, b'.' | b'e' | b'E' | b'p' | b'P'))
    {
        return token.to_owned();
    }

    let (digits, radix) = if canonical.starts_with("0x") || canonical.starts_with("0X") {
        (&canonical[2..], 16)
    } else if canonical.starts_with("0b") || canonical.starts_with("0B") {
        (&canonical[2..], 2)
    } else {
        (canonical.as_str(), 10)
    };
    let Ok(value) = u32::from_str_radix(digits, radix) else {
        return token.to_owned();
    };
    if value > i32::MAX as u32 {
        return token.to_owned();
    }

    let roll = random.next_f64();
    let (prefix, mut body) = if allow_underscores {
        if roll < 0.4 {
            (
                if random.next_f64() < 0.5 { "0x" } else { "0X" },
                format!("{value:X}"),
            )
        } else if roll < 0.6 {
            (
                if random.next_f64() < 0.5 { "0b" } else { "0B" },
                format!("{value:b}"),
            )
        } else {
            ("", value.to_string())
        }
    } else if roll < 0.5 {
        (
            if random.next_f64() < 0.5 { "0x" } else { "0X" },
            format!("{value:X}"),
        )
    } else {
        ("", value.to_string())
    };

    if allow_underscores && body.len() >= 3 {
        let insertion_count = 1 + (random.next_f64() * 2.0).floor() as usize;
        let valid_positions = body.len() - 1;
        let mut positions = BTreeSet::new();
        for _ in 0..insertion_count {
            let position = 1 + (random.next_f64() * valid_positions as f64).floor() as usize;
            if position < body.len() {
                positions.insert(position);
            }
        }
        for position in positions.into_iter().rev() {
            body.insert(position, '_');
        }
    }
    format!("{prefix}{body}")
}

fn is_identifier_like(token: &str) -> bool {
    let mut bytes = token.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn is_number_like(token: &str) -> bool {
    token.as_bytes().first().is_some_and(u8::is_ascii_digit)
        || (token.starts_with('.') && token.as_bytes().get(1).is_some_and(u8::is_ascii_digit))
}

fn is_word_like(token: &str) -> bool {
    is_identifier_like(token) || is_number_like(token)
}

fn starts_word_like(token: &str) -> bool {
    token
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn needs_space(previous: &str, next: &str, had_whitespace: bool) -> bool {
    if previous.is_empty() || next.is_empty() {
        return false;
    }
    if is_word_like(previous) && starts_word_like(next) {
        return true;
    }
    if is_number_like(previous) && next.starts_with('.') {
        return true;
    }
    if !had_whitespace {
        return false;
    }
    let a = previous.as_bytes()[previous.len() - 1];
    let b = next.as_bytes()[0];
    (a == b'-' && b == b'-')
        || (a == b'[' && b == b'[')
        || (a == b'.' && b == b'.')
        || (matches!(a, b'<' | b'>' | b'=' | b'~') && b == b'=')
        || (a == b':' && b == b':')
}

struct NumericRng {
    state: u32,
}

impl NumericRng {
    fn new(seed: u32) -> Self {
        Self {
            state: if seed == 0 { 0x9E37_79B9 } else { seed },
        }
    }

    fn next_f64(&mut self) -> f64 {
        self.state = self.state.wrapping_add(0x6D2B_79F5);
        let mut value = self.state;
        value = (value ^ (value >> 15)).wrapping_mul(value | 1);
        value ^= value.wrapping_add((value ^ (value >> 7)).wrapping_mul(value | 61));
        let sample = (value ^ (value >> 14)) & 0x7FFF_FFFF;
        sample as f64 / 2_147_483_648.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compact(source: &str) -> String {
        anti_beautify_lua(source, AntiBeautifyOptions::default()).unwrap()
    }

    #[test]
    fn strips_comments_without_touching_strings() {
        let output = compact(
            r#"
            -- remove this
            local text = "a -- not comment"
            return text
            "#,
        );
        assert!(!output.contains("remove this"));
        assert!(output.contains("\"a -- not comment\""));
        assert!(!output.contains('\n'));
        assert!(luaris_ast::parse(&output).is_ok());
    }

    #[test]
    fn preserves_long_and_interpolated_string_segments() {
        let output =
            compact("local a=[=[hello\n-- not a comment\n]=] local n=2 return a,`v={n + 1}`");
        assert!(output.contains("[=[hello\n-- not a comment\n]=]"));
        assert!(output.contains("`v={n+1}`"));
        assert!(luaris_ast::parse(&output).is_ok());
    }

    #[test]
    fn protects_ambiguous_token_boundaries() {
        let output = compact("local x=123 .. 'abc' local b=1 local c=2 return x,b - -c");
        assert!(output.contains("123 ..'abc'"));
        assert!(output.contains("b- -c"));
        assert!(!output.contains("b--c"));
        assert!(luaris_ast::parse(&output).is_ok());
    }

    #[test]
    fn preserves_indexing_with_long_string_keys() {
        for key in ["[[x]]", "[=[x]=]"] {
            for separator in [" ", "--[=[ separator ]=]"] {
                let source = format!("local t={{[{separator}{key} ]=3}} return t[{separator}{key} ]");
                let output = compact(&source);
                assert_eq!(output, format!("local t={{[ {key}]=3}}return t[ {key}]"));
                assert!(luaris_ast::parse(&output).is_ok());
            }
        }
    }

    #[test]
    fn numeric_reencoding_is_seeded_and_value_preserving() {
        let options = AntiBeautifyOptions {
            obfuscate_numbers: true,
            allow_underscores: true,
            lexer_trap: false,
            seed: 552,
        };
        let source = "return 1000+0b1010+0xF_F";
        let first = anti_beautify_lua(source, options).unwrap();
        let second = anti_beautify_lua(source, options).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, compact(source));
        assert!(luaris_ast::parse(&first).is_ok());
    }

    #[test]
    fn lexer_trap_prepends_inert_valid_string() {
        let options = AntiBeautifyOptions {
            lexer_trap: true,
            seed: 4242,
            ..Default::default()
        };
        let a = anti_beautify_lua("return 1", options).unwrap();
        let b = anti_beautify_lua("return 1", options).unwrap();
        assert_eq!(a, b, "trap must be seed-deterministic");
        assert!(a.starts_with("do local _"), "trap must lead: {a}");
        assert!(a.contains("]]"), "trap must embed lower-level closers");
        assert!(a.trim_end().ends_with("return 1"), "customer chunk preserved: {a}");
        assert!(luaris_ast::parse(&a).is_ok(), "trapped output must parse: {a}");
        // Different seed -> different trap surface (polymorphic).
        let c = anti_beautify_lua(
            "return 1",
            AntiBeautifyOptions { seed: 99, ..options },
        )
        .unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn lexer_trap_cannot_shadow_customer_globals_or_use_their_local_budget() {
        for seed in 0..64 {
            let trap = build_lexer_trap(seed);
            let name = trap.split("local ").nth(1).unwrap().split('=').next().unwrap();
            let source = format!("return {name}");
            let output = anti_beautify_lua(&source, AntiBeautifyOptions {
                lexer_trap: true, seed, ..Default::default()
            }).unwrap();
            let ast = luaris_ast::parse(&output).unwrap();
            let bindings = crate::scope::analyze(&ast, 1);
            assert!(bindings.global_reads.values().any(|global| global == name),
                "trap shadowed the customer global: {output}");
        }
        // All 200 locals stay live through the return. The dead trap belongs to
        // an earlier, closed scope rather than becoming binding number 201.
        let names = (0..200).map(|i| format!("v{i}")).collect::<Vec<_>>().join(",");
        let source = format!("local {names}=...; return {names}");
        let output = anti_beautify_lua(&source, AntiBeautifyOptions {
            lexer_trap: true, ..Default::default()
        }).unwrap();
        assert!(crate::native_budget::check(&luaris_ast::parse(&output).unwrap(), false).is_none());
    }

    #[test]
    fn invalid_input_fails_closed() {
        let error = anti_beautify_lua("local value=\"unterminated", AntiBeautifyOptions::default())
            .unwrap_err();
        assert!(error.contains("invalid"));
    }
}
