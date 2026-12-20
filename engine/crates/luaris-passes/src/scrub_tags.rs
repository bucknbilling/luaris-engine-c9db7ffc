//! Replace internal failure tags with per-build numeric codes.
//!
//! Emitters raise tags such as `"LUARIS_VM_CONSTANT"` or `"QUARTZ_DECOY"`. Left
//! as text they label every reader, dispatcher and decoy in the shipped output.
//! The tags are only ever raised, never compared, so a number is equivalent at
//! runtime. A tag's code is [`tag_code`] of the `minify` step seed.
//!
//! A customer string must never be rewritten, and by the final pass a customer
//! literal looks the same as an emitted one. A tag family is therefore scrubbed
//! only when the customer's source never mentions it, and nothing is scrubbed
//! when that source is not visible.
//! shortcut: a build whose source uses the word "quartz" keeps its `QUARTZ_*`
//! tags as text; have emitters register their tags per build to lift that.

use full_moon::ast::{Ast, Expression, FunctionArgs};
use full_moon::visitors::VisitorMut;
use luaris_ast::Transform;

use crate::string_encrypt::expression_string_bytes;
use crate::util::{graft_trailing, parse_expr};

/// Prefixes of the tags the runtimes raise. A family is the prefix without its
/// trailing underscore; `families_cover_every_runtime_failure_tag` keeps this
/// list in step with the emitters.
const FAMILIES: [&str; 10] = [
    "LUARIS_VM_",
    "LUARIS_CFF_",
    "LUARIS_CONSTANT_RECORD",
    "LUARIS_FRAGMENT_CHAIN",
    "ONYX_",
    "QUARTZ_",
    "BERYL_",
    "GARNET_",
    "MICA_",
    "SPINEL_",
];

/// Raised to the customer on purpose, so it stays readable.
const CUSTOMER_FACING: [&str; 1] = ["LUARIS_VM_COMPRESSION_REQUIRES_COMPILER"];

pub struct ScrubTags {
    pub seed: u64,
}

/// Five-digit code for `tag` under `seed` (FNV-1a).
pub fn tag_code(seed: u64, tag: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ seed;
    for byte in tag.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    10_000 + (hash >> 20) % 90_000
}

/// Whether `source` uses `word` on its own, in any letter case. The bare word
/// counts so that a name assembled from pieces (`"QUARTZ_"..kind`) is seen, and
/// it must not sit inside a longer word: "dynamically" is not a use of "mica".
fn mentions(source: &str, word: &str) -> bool {
    let (source, word) = (source.as_bytes(), word.as_bytes());
    let letter = |index: Option<usize>| {
        index
            .and_then(|index| source.get(index))
            .is_some_and(u8::is_ascii_alphabetic)
    };
    (0..source.len().saturating_sub(word.len() - 1)).any(|start| {
        source[start..start + word.len()].eq_ignore_ascii_case(word)
            && !letter(start.checked_sub(1))
            && !letter(Some(start + word.len()))
    })
}

/// Tag prefixes that cannot belong to the customer in the active build.
fn scrubbable() -> Vec<&'static str> {
    luaris_ast::provenance::inspect_input(|source| {
        FAMILIES
            .into_iter()
            .filter(|prefix| !mentions(source, prefix.trim_end_matches('_')))
            .collect()
    })
    .unwrap_or_default()
}

struct Scrub {
    seed: u64,
    prefixes: Vec<&'static str>,
}

impl Scrub {
    fn tag(&self, expression: &Expression) -> Option<String> {
        let Expression::String(token) = expression else {
            return None;
        };
        let text = String::from_utf8(expression_string_bytes(expression)?).ok()?;
        let shaped = text
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
        // Emitters spell tags as a plain quoted word; an escaped or long-bracket
        // spelling was written by someone else.
        let raw = token.token().to_string();
        let plain = raw.len() == text.len() + 2 && raw.get(1..raw.len() - 1) == Some(text.as_str());
        (shaped
            && plain
            && !CUSTOMER_FACING.contains(&text.as_str())
            && self.prefixes.iter().any(|prefix| text.starts_with(prefix)))
        .then_some(text)
    }

    fn scrub(&self, expression: Expression) -> Expression {
        let Some(text) = self.tag(&expression) else {
            return expression;
        };
        let Expression::String(token) = &expression else {
            return expression;
        };
        let trailing = token.trailing_trivia().cloned().collect();
        graft_trailing(
            parse_expr(&tag_code(self.seed, &text).to_string()).expect("a decimal code parses"),
            trailing,
        )
    }
}

impl VisitorMut for Scrub {
    fn visit_function_args(&mut self, args: FunctionArgs) -> FunctionArgs {
        // Only the first argument of a call: every emitter raises tags through
        // `fail("TAG"[,0])`, so table fields and comparisons are never touched.
        let FunctionArgs::Parentheses {
            parentheses,
            arguments,
        } = args
        else {
            return args;
        };
        let mut first = true;
        let arguments = arguments
            .into_pairs()
            .map(|pair| {
                let leading = std::mem::replace(&mut first, false);
                pair.map(|expression| if leading { self.scrub(expression) } else { expression })
            })
            .collect();
        FunctionArgs::Parentheses {
            parentheses,
            arguments,
        }
    }
}

impl Transform for ScrubTags {
    fn name(&self) -> &'static str {
        "scrub_tags"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let prefixes = scrubbable();
        if prefixes.is_empty() {
            return ast;
        }
        Scrub {
            seed: self.seed,
            prefixes,
        }
        .visit_ast(ast)
    }
}

/// The final `minify` step with the scrub folded in, so the emitted pass list
/// stays one-to-one with the steps TypeScript requested.
pub struct ScrubbedMinify {
    pub seed: u64,
}

impl Transform for ScrubbedMinify {
    fn name(&self) -> &'static str {
        "minify"
    }

    fn apply(&self, ast: Ast) -> Ast {
        crate::minify::Minify.apply(ScrubTags { seed: self.seed }.apply(ast))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    const EMITTED: &str = "fail(\"LUARIS_VM_DECOY_3\",0) fail(\"QUARTZ_DECOY\") error(\"ONYX_OP\")\n\
        cell('MICA_RECORD',0)\n\
        local t={\"ONYX_OP\"} print(\"hello\", \"ONYX_OP\") print(\"LUARIS_VM_lower\")\n\
        error(\"LUARIS_VM_COMPRESSION_REQUIRES_COMPILER\",0) fail(\"ONYX\\95OP\") fail([[ONYX_OP]])\n";

    fn scrubbed(customer_source: &str, seed: u64) -> String {
        let _scope = luaris_ast::provenance::build_scope(customer_source);
        print(&ScrubTags { seed }.apply(parse(EMITTED).unwrap()))
    }

    #[test]
    fn tags_become_seeded_codes_and_other_strings_survive() {
        let out = scrubbed("print(1)", 1);
        assert!(!out.contains("DECOY"), "{out}");
        assert!(!out.contains("MICA_RECORD"), "{out}");
        assert!(out.contains(&format!("error({})", tag_code(1, "ONYX_OP"))), "{out}");
        // Not a first call argument, not tag-shaped, customer-facing, or not
        // spelled the way emitters spell tags: untouched.
        assert!(out.contains("{\"ONYX_OP\"}"), "{out}");
        assert!(out.contains("\"hello\", \"ONYX_OP\""), "{out}");
        assert!(out.contains("\"LUARIS_VM_lower\""), "{out}");
        assert!(out.contains("\"LUARIS_VM_COMPRESSION_REQUIRES_COMPILER\""), "{out}");
        assert!(out.contains("fail(\"ONYX\\95OP\")"), "{out}");
        assert!(out.contains("fail([[ONYX_OP]])"), "{out}");
        assert_ne!(out, scrubbed("print(1)", 2));
    }

    #[test]
    fn a_family_the_customer_mentions_is_left_alone() {
        let out = scrubbed("give(\"Quartz_\" .. kind) print(\"dynamically\")", 1);
        assert!(out.contains("fail(\"QUARTZ_DECOY\")"), "{out}");
        assert!(!out.contains("LUARIS_VM_DECOY_3"), "{out}");
        assert!(!out.contains("error(\"ONYX_OP\")"), "{out}");
        // "dynamically" contains "mica" but is not a use of the word.
        assert!(!out.contains("MICA_RECORD"), "{out}");
        assert!(scrubbed("local mica = 1", 1).contains("cell('MICA_RECORD',0)"));
    }

    /// Every tag a runtime failure function raises belongs to a listed family.
    #[test]
    fn families_cover_every_runtime_failure_tag() {
        fn sources(directory: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, found);
                } else if path
                    .extension()
                    .is_some_and(|kind| kind == "rs" || kind == "lua" || kind == "luau")
                {
                    found.push(std::fs::read_to_string(path).unwrap());
                }
            }
        }
        let mut texts = Vec::new();
        sources(std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src")), &mut texts);
        let mut tags = 0;
        for text in &texts {
            for caller in ["__onyx_fail(", "__cv_F(", "{failure}("] {
                for (start, _) in text.match_indices(caller) {
                    let quoted = text[start + caller.len()..].trim_start_matches('\\');
                    let Some(body) = quoted.strip_prefix(['"', '\'']) else {
                        continue;
                    };
                    // Templates splice numbers in, e.g. `LUARIS_VM_DECOY_{}`.
                    let tag: String = body
                        .chars()
                        .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                        .collect();
                    if !tag.contains('_') {
                        continue;
                    }
                    tags += 1;
                    assert!(
                        FAMILIES.iter().any(|prefix| tag.starts_with(prefix)),
                        "no family lists the runtime tag {tag}"
                    );
                }
            }
        }
        assert!(tags > 50, "only {tags} tags found; were the failure functions renamed?");
    }

    #[test]
    fn nothing_is_scrubbed_without_a_visible_customer_source() {
        let untouched = print(&parse(EMITTED).unwrap());
        assert_eq!(print(&ScrubTags { seed: 1 }.apply(parse(EMITTED).unwrap())), untouched);
    }
}
