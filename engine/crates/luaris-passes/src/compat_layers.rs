//! Pre-core compatibility transforms implemented on full_moon's AST.
//!
//! `fragment_long_strings` splits large short-string literals without decoding
//! or re-encoding their escapes. `hardcode_globals` caches repeated, immutable
//! Roblox/Lua global reads in collision-free locals. Scope resolution is exact:
//! a shadow in one scope no longer disables safe caching in every other scope.

use std::collections::{BTreeMap, HashMap, HashSet};

use luaris_ast::{parse, print};
use full_moon::ast::{Call, Expression, FunctionArgs, Stmt, Suffix};
use full_moon::tokenizer::{StringLiteralQuoteType, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;

use crate::scope::{all_identifier_texts, analyze, rewrite_offsets};
use crate::util::{graft_trivia, parse_expr};

pub const COMPAT_SENTINEL: &str = "--!luaris:compat:v2";

const FRAGMENT_MIN_LENGTH: usize = 48;
const FRAGMENT_CHUNK_SIZE: usize = 22;
const HARDCODE_MIN_USES: usize = 2;

const ROBLOX_GLOBALS: &[&str] = &[
    // Lua standard library and libraries. Executor-hook surfaces such as
    // getgenv/hookfunction/checkcaller are intentionally absent.
    "assert",
    "collectgarbage",
    "error",
    "getmetatable",
    "ipairs",
    "next",
    "pairs",
    "pcall",
    "print",
    "rawequal",
    "rawget",
    "rawlen",
    "rawset",
    "select",
    "setmetatable",
    "tonumber",
    "tostring",
    "type",
    "xpcall",
    "string",
    "table",
    "math",
    "os",
    "debug",
    "bit32",
    "utf8",
    "coroutine",
    // Roblox globals.
    "game",
    "workspace",
    "script",
    "shared",
    "task",
    "warn",
    "Players",
    "Enum",
    "Instance",
    "Vector2",
    "Vector3",
    "CFrame",
    "Color3",
    "UDim",
    "UDim2",
    "BrickColor",
    "NumberRange",
    "NumberSequence",
    "Ray",
    "Region3",
    "TweenInfo",
];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CompatLayersConfig {
    pub hardcode_globals: bool,
    pub fragment_long_strings: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatLayersResult {
    pub source: String,
    pub applied_hardcode_globals: Vec<String>,
    pub applied_flags: Vec<&'static str>,
}

/// Source-spelling units that can be separated without changing the value of
/// a short Lua/Luau string. Escape sequences stay opaque, including decimal
/// and Unicode escapes; raw Unicode is split only at scalar boundaries.
fn string_units(body: &str) -> Option<Vec<&str>> {
    let bytes = body.as_bytes();
    let mut units = Vec::new();
    let mut index = 0;
    while index < body.len() {
        if bytes[index] != b'\\' {
            let width = body[index..].chars().next()?.len_utf8();
            units.push(&body[index..index + width]);
            index += width;
            continue;
        }

        let start = index;
        index += 1;
        let next = *bytes.get(index)?;
        match next {
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' | b'\'' | b'"' => {
                index += 1;
            }
            b'\n' => index += 1,
            b'\r' => {
                index += 1;
                if bytes.get(index) == Some(&b'\n') {
                    index += 1;
                }
            }
            b'x' => {
                let digits = body.get(index + 1..index + 3)?;
                if digits.len() != 2 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return None;
                }
                index += 3;
            }
            b'u' => {
                index += 1;
                if bytes.get(index) != Some(&b'{') {
                    return None;
                }
                index += 1;
                let digits_start = index;
                while bytes.get(index).is_some_and(u8::is_ascii_hexdigit) {
                    index += 1;
                }
                if index == digits_start || bytes.get(index) != Some(&b'}') {
                    return None;
                }
                index += 1;
            }
            b'z' => {
                // `\z` itself can safely end a fragment. The whitespace it
                // consumes remains inside the next literal and has no value.
                index += 1;
                while let Some(byte) = bytes.get(index) {
                    if !byte.is_ascii_whitespace() {
                        break;
                    }
                    index += 1;
                }
            }
            b'0'..=b'9' => {
                let mut digits = 0;
                let mut value = 0u16;
                while digits < 3 {
                    let Some(byte @ b'0'..=b'9') = bytes.get(index).copied() else {
                        break;
                    };
                    value = value * 10 + u16::from(byte - b'0');
                    index += 1;
                    digits += 1;
                }
                if value > 255 {
                    return None;
                }
            }
            _ => return None,
        }
        units.push(&body[start..index]);
    }
    Some(units)
}

fn fragmented_source(token: &TokenReference) -> Option<String> {
    let TokenType::StringLiteral {
        literal,
        quote_type,
        ..
    } = token.token_type()
    else {
        return None;
    };
    let quote = match quote_type {
        StringLiteralQuoteType::Double => '"',
        StringLiteralQuoteType::Single => '\'',
        StringLiteralQuoteType::Brackets => return None,
        _ => return None,
    };
    let units = string_units(literal.as_str())?;
    if units.len() < FRAGMENT_MIN_LENGTH {
        return None;
    }
    let fragments = units
        .chunks(FRAGMENT_CHUNK_SIZE)
        .map(|chunk| {
            let body = chunk.concat();
            format!("{quote}{body}{quote}")
        })
        .collect::<Vec<_>>();
    Some(format!("({})", fragments.join("..")))
}

fn parsed_function_args(expression: &str) -> Option<FunctionArgs> {
    let ast = parse(&format!("__luaris_fragment{expression}")).ok()?;
    let Stmt::FunctionCall(call) = ast.nodes().stmts().next()? else {
        return None;
    };
    let result = call.suffixes().find_map(|suffix| match suffix {
        Suffix::Call(Call::AnonymousCall(arguments)) => Some(arguments.clone()),
        _ => None,
    });
    result
}

struct StringFragmenter {
    changed: usize,
}

impl VisitorMut for StringFragmenter {
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let Expression::String(token) = &expression else {
            return expression;
        };
        let Some(source) = fragmented_source(token) else {
            return expression;
        };
        let Some(replacement) = parse_expr(&source) else {
            return expression;
        };
        self.changed += 1;
        graft_trivia(
            replacement,
            token.leading_trivia().cloned().collect(),
            token.trailing_trivia().cloned().collect(),
        )
    }

    fn visit_function_args_end(&mut self, arguments: FunctionArgs) -> FunctionArgs {
        let FunctionArgs::String(token) = &arguments else {
            return arguments;
        };
        let Some(source) = fragmented_source(token) else {
            return arguments;
        };
        let Some(replacement) = parsed_function_args(&source) else {
            return arguments;
        };
        self.changed += 1;
        graft_trivia(
            replacement,
            token.leading_trivia().cloned().collect(),
            token.trailing_trivia().cloned().collect(),
        )
    }
}

fn collision_free_alias(name: &str, reserved: &mut HashSet<String>) -> String {
    let base = format!("_cg_{name}");
    let mut candidate = base.clone();
    let mut suffix = 1usize;
    while reserved.contains(&candidate) {
        candidate = format!("{base}_{suffix}");
        suffix += 1;
    }
    reserved.insert(candidate.clone());
    candidate
}

fn hardcode_globals(ast: full_moon::ast::Ast) -> (full_moon::ast::Ast, Vec<(String, String)>) {
    let allowlist: HashSet<&str> = ROBLOX_GLOBALS.iter().copied().collect();
    let scope = analyze(&ast, 0xC047_A11A5);
    let mut reads = BTreeMap::<String, Vec<usize>>::new();
    for (offset, name) in &scope.global_reads {
        if allowlist.contains(name.as_str()) && !scope.globals_written.contains(name) {
            reads.entry(name.clone()).or_default().push(*offset);
        }
    }
    reads.retain(|_, offsets| offsets.len() >= HARDCODE_MIN_USES);
    if reads.is_empty() {
        return (ast, Vec::new());
    }

    let mut reserved = all_identifier_texts(&ast);
    let mut replacements = HashMap::new();
    let mut aliases = Vec::with_capacity(reads.len());
    for (name, offsets) in reads {
        let alias = collision_free_alias(&name, &mut reserved);
        for offset in offsets {
            replacements.insert(offset, alias.clone());
        }
        aliases.push((name, alias));
    }
    (rewrite_offsets(ast, &replacements), aliases)
}

pub fn apply_compat_layers(
    source: &str,
    config: &CompatLayersConfig,
) -> Result<CompatLayersResult, Vec<full_moon::Error>> {
    let mut ast = parse(source)?;
    let mut applied_flags = Vec::new();
    let mut body = source.to_owned();
    if config.fragment_long_strings {
        let mut fragmenter = StringFragmenter { changed: 0 };
        ast = fragmenter.visit_ast(ast);
        if fragmenter.changed > 0 {
            body = print(&ast);
            applied_flags.push("fragmentLongStrings");
            // Validate before performing scope analysis on generated syntax.
            ast = parse(&body)?;
        }
    }

    let aliases = if config.hardcode_globals {
        let (rewritten, aliases) = hardcode_globals(ast);
        ast = rewritten;
        aliases
    } else {
        Vec::new()
    };

    if !aliases.is_empty() {
        applied_flags.push("hardcodeGlobals");
        let mut output = String::from(COMPAT_SENTINEL);
        output.push('\n');
        for (name, alias) in &aliases {
            output.push_str("local ");
            output.push_str(alias);
            output.push('=');
            output.push_str(name);
            output.push('\n');
        }
        output.push_str(&print(&ast));
        body = parse(&output).map(|parsed| print(&parsed))?;
    }

    Ok(CompatLayersResult {
        source: body,
        applied_hardcode_globals: aliases.into_iter().map(|(name, _)| name).collect(),
        applied_flags,
    })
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
            std::env::temp_dir().join(format!("luaris-compat-{}-{id}.luau", std::process::id()));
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

    fn assert_equivalent(source: &str, transformed: &str) {
        let Some(expected) = run_luau(source) else {
            eprintln!("skipping Luau runtime assertion: executable not found");
            return;
        };
        let actual = run_luau(transformed).expect("Luau disappeared between runs");
        assert_eq!(
            actual.status.success(),
            expected.status.success(),
            "{transformed}"
        );
        assert_eq!(actual.stdout, expected.stdout, "{transformed}");
        assert_eq!(actual.stderr, expected.stderr, "{transformed}");
    }

    #[test]
    fn caches_only_repeated_global_reads_and_avoids_alias_collisions() {
        let source = concat!(
            "local _cg_print='occupied'\n",
            "do local print=function() end print('shadow') end\n",
            "print('a');print('b')\n"
        );
        let result = apply_compat_layers(
            source,
            &CompatLayersConfig {
                hardcode_globals: true,
                fragment_long_strings: false,
            },
        )
        .unwrap();
        assert_eq!(result.applied_hardcode_globals, ["print"]);
        assert!(
            result.source.contains("local _cg_print_1=print"),
            "{}",
            result.source
        );
        assert!(
            result.source.contains("local print=function()"),
            "{}",
            result.source
        );
        assert_equivalent(source, &result.source);
    }

    #[test]
    fn never_caches_hookable_or_written_globals() {
        let source = concat!(
            "hookfunction(a,b);hookfunction(c,d);getgenv();getgenv()\n",
            "print=function()end;print();print()\n"
        );
        let result = apply_compat_layers(
            source,
            &CompatLayersConfig {
                hardcode_globals: true,
                fragment_long_strings: false,
            },
        )
        .unwrap();
        assert!(result.applied_hardcode_globals.is_empty());
        assert_eq!(result.source, source);
    }

    #[test]
    fn fragments_escaped_binary_unicode_and_sugar_arguments_without_reencoding() {
        let long = format!(
            "{}\\0012\\xFF\\255\\u{{1F338}}{}",
            "A".repeat(52),
            "B".repeat(55)
        );
        let source = format!("print \"{long}\"\nprint('{long}')\n");
        let result = apply_compat_layers(
            &source,
            &CompatLayersConfig {
                hardcode_globals: false,
                fragment_long_strings: true,
            },
        )
        .unwrap();
        assert_eq!(result.applied_flags, ["fragmentLongStrings"]);
        assert!(!result.source.contains(&format!("\"{long}\"")));
        assert!(result.source.contains("\\xFF"), "{}", result.source);
        assert!(result.source.contains("\\255"), "{}", result.source);
        assert!(result.source.contains("\\u{1F338}"), "{}", result.source);
        assert!(parse(&result.source).is_ok());
        assert_equivalent(&source, &result.source);
    }

    #[test]
    fn leaves_long_brackets_and_short_strings_byte_identical() {
        let source = format!("local a='short';local b=[=[{}]=]\n", "z".repeat(100));
        let result = apply_compat_layers(
            &source,
            &CompatLayersConfig {
                hardcode_globals: false,
                fragment_long_strings: true,
            },
        )
        .unwrap();
        assert_eq!(result.source, source);
    }

    #[test]
    fn is_deterministic_and_sentinel_is_an_exact_comment() {
        let config = CompatLayersConfig {
            hardcode_globals: true,
            fragment_long_strings: true,
        };
        let source = format!("local marker=\"{COMPAT_SENTINEL}\";print(marker);print(marker)");
        let first = apply_compat_layers(&source, &config).unwrap();
        let second = apply_compat_layers(&source, &config).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.applied_hardcode_globals, ["print"]);
        let reapplied = apply_compat_layers(&first.source, &config).unwrap();
        assert_eq!(reapplied.source, first.source);
        assert!(reapplied.applied_flags.is_empty());
    }

    #[test]
    fn source_comments_cannot_disable_requested_compatibility_transforms() {
        let source=format!("{COMPAT_SENTINEL}\nprint('{}');print('done')", "x".repeat(100));
        let result=apply_compat_layers(&source,&CompatLayersConfig {hardcode_globals:true,fragment_long_strings:true}).unwrap();
        assert_eq!(result.applied_hardcode_globals,["print"]);
        assert!(result.applied_flags.contains(&"fragmentLongStrings"));
    }
}
