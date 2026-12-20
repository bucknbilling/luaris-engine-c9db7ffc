//! Deterministic implementations of every public Luaris/Luaris name generator.
//!
//! The legacy engine exposed five generators. Keeping those names meaningful is
//! important: accepting an option and silently emitting another style changes a
//! customer's output contract. Each generator below is seeded, collision-safe,
//! and stable for a fixed `(seed, source, style)` tuple.

use std::collections::HashSet;
use std::rc::Rc;

const MANGLED_START: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
const MANGLED_REST: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
const IL_START: &[u8] = b"Il";
const IL_REST: &[u8] = b"Il1";

const CONFUSE_WORDS: &[&str] = &[
    "index",
    "iterator",
    "length",
    "size",
    "key",
    "value",
    "data",
    "count",
    "increment",
    "include",
    "string",
    "number",
    "type",
    "void",
    "int",
    "float",
    "bool",
    "char",
    "double",
    "long",
    "short",
    "unsigned",
    "signed",
    "program",
    "factory",
    "Factory",
    "new",
    "delete",
    "table",
    "array",
    "object",
    "class",
    "arr",
    "obj",
    "cls",
    "dir",
    "directory",
    "isWindows",
    "isLinux",
    "game",
    "roblox",
    "gmod",
    "gsub",
    "gmatch",
    "gfind",
    "onload",
    "load",
    "loadstring",
    "loadfile",
    "dofile",
    "require",
    "parse",
    "byte",
    "code",
    "bytecode",
    "idx",
    "const",
    "loader",
    "loaders",
    "module",
    "export",
    "exports",
    "import",
    "imports",
    "package",
    "packages",
    "_G",
    "math",
    "os",
    "io",
    "write",
    "print",
    "read",
    "readline",
    "readlines",
    "close",
    "flush",
    "open",
    "popen",
    "tmpfile",
    "tmpname",
    "rename",
    "remove",
    "seek",
    "setvbuf",
    "lines",
    "call",
    "apply",
    "raise",
    "pcall",
    "xpcall",
    "coroutine",
    "create",
    "resume",
    "status",
    "wrap",
    "yield",
    "debug",
    "traceback",
    "getinfo",
    "getlocal",
    "setlocal",
    "getupvalue",
    "setupvalue",
    "getuservalue",
    "setuservalue",
    "upvalueid",
    "upvaluejoin",
    "sethook",
    "gethook",
    "hookfunction",
    "hooks",
    "error",
    "setmetatable",
    "getmetatable",
    "rand",
    "randomseed",
    "next",
    "ipairs",
    "hasnext",
    "loadlib",
    "searchpath",
    "oldpath",
    "newpath",
    "path",
    "rawequal",
    "rawset",
    "rawget",
    "rawnew",
    "rawlen",
    "select",
    "tonumber",
    "tostring",
    "assert",
    "collectgarbage",
    "a",
    "b",
    "c",
    "i",
    "j",
    "m",
];

const LUAU_KEYWORDS: &[&str] = &[
    "and", "break", "continue", "do", "else", "elseif", "end", "export", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or", "repeat", "return", "then", "true",
    "type", "until", "while",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NameGenerator {
    #[default]
    MangledShuffled,
    Mangled,
    Confuse,
    Number,
    Il,
}

pub struct NameGen {
    state: u64,
    next_id: u64,
    style: NameGenerator,
    used: HashSet<String>,
    reserved: Rc<HashSet<String>>,
    mangled_start: Vec<u8>,
    mangled_rest: Vec<u8>,
    il_start: Vec<u8>,
    il_rest: Vec<u8>,
    confuse_words: Vec<&'static str>,
    il_offset: u64,
}

impl NameGen {
    pub fn new(seed: u64, reserved: HashSet<String>) -> Self {
        Self::with_style(seed, reserved, NameGenerator::MangledShuffled)
    }

    pub fn with_style(seed: u64, mut reserved: HashSet<String>, style: NameGenerator) -> Self {
        reserved.extend(LUAU_KEYWORDS.iter().map(|word| (*word).to_owned()));
        Self::from_shared(seed, Rc::new(reserved), style)
    }

    /// Build over a pre-computed, keyword-inclusive reserved set shared behind an
    /// `Rc`. Callers that spin up thousands of short-lived generators against the
    /// same whole-program identifier set (the statement-VM fallback flattens a
    /// dispatch loop per function) avoid deep-cloning that set every time — the
    /// single dominant cost of large-script fallback. The caller MUST have added
    /// `LUAU_KEYWORDS`, so generated names match `with_style` exactly.
    pub fn with_shared(seed: u64, reserved: Rc<HashSet<String>>, style: NameGenerator) -> Self {
        Self::from_shared(seed, reserved, style)
    }

    /// Reserved set already contains keywords; every keyword-inclusive shape.
    pub fn keyword_inclusive_reserved(mut reserved: HashSet<String>) -> Rc<HashSet<String>> {
        reserved.extend(LUAU_KEYWORDS.iter().map(|word| (*word).to_owned()));
        Rc::new(reserved)
    }

    fn from_shared(seed: u64, reserved: Rc<HashSet<String>>, style: NameGenerator) -> Self {
        let mut generator = Self {
            state: seed ^ 0x9e37_79b9_7f4a_7c15,
            next_id: 0,
            style,
            used: HashSet::new(),
            reserved,
            mangled_start: MANGLED_START.to_vec(),
            mangled_rest: MANGLED_REST.to_vec(),
            il_start: IL_START.to_vec(),
            il_rest: IL_REST.to_vec(),
            confuse_words: CONFUSE_WORDS.to_vec(),
            il_offset: 0,
        };
        match style {
            NameGenerator::MangledShuffled => {
                generator.shuffle_mangled_start();
                generator.shuffle_mangled_rest();
            }
            NameGenerator::Confuse => generator.shuffle_confuse_words(),
            NameGenerator::Il => {
                generator.shuffle_il_start();
                generator.shuffle_il_rest();
                generator.il_offset = 243 + generator.next_u64() % (59_049 - 243 + 1);
            }
            NameGenerator::Mangled | NameGenerator::Number => {}
        }
        generator
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, values: &mut [T]) {
        for index in (1..values.len()).rev() {
            let swap = (self.next_u64() % (index as u64 + 1)) as usize;
            values.swap(index, swap);
        }
    }

    fn shuffle_mangled_start(&mut self) {
        let mut values = std::mem::take(&mut self.mangled_start);
        self.shuffle(&mut values);
        self.mangled_start = values;
    }

    fn shuffle_mangled_rest(&mut self) {
        let mut values = std::mem::take(&mut self.mangled_rest);
        self.shuffle(&mut values);
        self.mangled_rest = values;
    }

    fn shuffle_il_start(&mut self) {
        let mut values = std::mem::take(&mut self.il_start);
        self.shuffle(&mut values);
        self.il_start = values;
    }

    fn shuffle_il_rest(&mut self) {
        let mut values = std::mem::take(&mut self.il_rest);
        self.shuffle(&mut values);
        self.il_rest = values;
    }

    fn shuffle_confuse_words(&mut self) {
        let mut values = std::mem::take(&mut self.confuse_words);
        self.shuffle(&mut values);
        self.confuse_words = values;
    }

    fn encode_id(mut id: u64, first: &[u8], rest: &[u8]) -> String {
        let mut name = String::new();
        let digit = (id % first.len() as u64) as usize;
        id /= first.len() as u64;
        name.push(first[digit] as char);
        while id > 0 {
            // Continuations are bijective: zero ends the name, one selects
            // the first continuation. Ordinary base conversion skips names.
            id -= 1;
            let digit = (id % rest.len() as u64) as usize;
            id /= rest.len() as u64;
            name.push(rest[digit] as char);
        }
        name
    }

    fn confuse_name(mut id: u64, words: &[&str]) -> String {
        let mut parts = Vec::new();
        loop {
            let digit = (id % words.len() as u64) as usize;
            id /= words.len() as u64;
            parts.push(words[digit]);
            if id == 0 {
                break;
            }
        }
        parts.join("_")
    }

    pub fn fresh(&mut self) -> String {
        loop {
            let id = self.next_id;
            self.next_id = self
                .next_id
                .checked_add(1)
                .expect("identifier space exhausted");
            let candidate = match self.style {
                NameGenerator::MangledShuffled | NameGenerator::Mangled => {
                    Self::encode_id(id, &self.mangled_start, &self.mangled_rest)
                }
                NameGenerator::Confuse => Self::confuse_name(id, &self.confuse_words),
                NameGenerator::Number => format!("_{id}"),
                NameGenerator::Il => Self::encode_id(
                    id.checked_add(self.il_offset)
                        .expect("identifier space exhausted"),
                    &self.il_start,
                    &self.il_rest,
                ),
            };
            if !self.reserved.contains(&candidate) && self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_names_exhaust_each_length_before_growing() {
        let mut expected = HashSet::new();
        for first in MANGLED_START {
            expected.insert(String::from(*first as char));
            for rest in MANGLED_REST {
                expected.insert(format!("{}{}", *first as char, *rest as char));
            }
        }
        for style in [NameGenerator::Mangled, NameGenerator::MangledShuffled] {
            let mut generator = NameGen::with_style(42, HashSet::new(), style);
            let available: HashSet<_> = expected
                .iter()
                .filter(|name| !LUAU_KEYWORDS.contains(&name.as_str()))
                .cloned()
                .collect();
            let actual: HashSet<_> = (0..available.len()).map(|_| generator.fresh()).collect();
            assert_eq!(actual, available);
            assert_eq!(generator.fresh().len(), 3);
        }
    }

    fn collect(seed: u64, style: NameGenerator) -> Vec<String> {
        let mut generator = NameGen::with_style(seed, HashSet::new(), style);
        (0..100).map(|_| generator.fresh()).collect()
    }

    #[test]
    fn every_style_is_deterministic_unique_and_valid() {
        for style in [
            NameGenerator::MangledShuffled,
            NameGenerator::Mangled,
            NameGenerator::Confuse,
            NameGenerator::Number,
            NameGenerator::Il,
        ] {
            let names = collect(42, style);
            assert_eq!(names, collect(42, style));
            let unique: HashSet<_> = names.iter().collect();
            assert_eq!(unique.len(), names.len(), "duplicates for {style:?}");
            for name in names {
                assert!(
                    name.bytes()
                        .next()
                        .is_some_and(|byte| byte == b'_' || byte.is_ascii_alphabetic()),
                    "invalid start for {style:?}: {name}"
                );
                assert!(name
                    .bytes()
                    .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric()));
                assert!(!LUAU_KEYWORDS.contains(&name.as_str()));
            }
        }
    }

    #[test]
    fn seeded_styles_are_polymorphic_but_plain_styles_match_contract() {
        assert_ne!(
            collect(1, NameGenerator::MangledShuffled),
            collect(2, NameGenerator::MangledShuffled)
        );
        assert_ne!(
            collect(1, NameGenerator::Confuse),
            collect(2, NameGenerator::Confuse)
        );
        assert_ne!(collect(1, NameGenerator::Il), collect(2, NameGenerator::Il));
        assert_eq!(
            collect(1, NameGenerator::Mangled),
            collect(2, NameGenerator::Mangled)
        );
        assert_eq!(
            collect(1, NameGenerator::Number),
            collect(2, NameGenerator::Number)
        );
    }

    #[test]
    fn reserved_names_and_keywords_are_skipped() {
        let mut reserved = HashSet::from(["a".to_owned(), "b".to_owned(), "_0".to_owned()]);
        reserved.insert("index".to_owned());
        for style in [
            NameGenerator::Mangled,
            NameGenerator::Number,
            NameGenerator::Confuse,
        ] {
            let mut generator = NameGen::with_style(7, reserved.clone(), style);
            for _ in 0..300 {
                let name = generator.fresh();
                assert!(!reserved.contains(&name));
                assert!(!LUAU_KEYWORDS.contains(&name.as_str()));
            }
        }
    }
}
