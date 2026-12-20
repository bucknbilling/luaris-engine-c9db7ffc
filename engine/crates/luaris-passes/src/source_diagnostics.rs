//! Bounded, static diagnostics. Embedded strings are parsed, never executed.
use full_moon::{
    ast::{Call, Expression, FunctionArgs, FunctionCall, Prefix, Suffix},
    tokenizer::TokenType,
    visitors::Visitor,
};

pub fn literal_load_warnings(source: &str) -> Vec<String> {
    // Lua identifiers use ASCII letters, digits, and underscores. A substring
    // in "payload" or "download" cannot name either global.
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let maybe_load = source.match_indices("load").any(|(at, _)| {
        let tail = &source[at + 4..];
        let tail = tail.strip_prefix("string").unwrap_or(tail);
        !source.as_bytes()[..at].last().is_some_and(|&b| ident(b))
            && !tail.as_bytes().first().is_some_and(|&b| ident(b))
    });
    if !maybe_load {
        return Vec::new();
    }
    let Ok(ast) = luaris_ast::parse(source) else {
        return Vec::new();
    };
    struct Check<'a> {
        ast: &'a full_moon::ast::Ast,
        scope: Option<crate::scope::ScopeInfo>,
        inspected: usize,
        invalid: bool,
    }
    impl Visitor for Check<'_> {
        fn visit_function_call(&mut self, call: &FunctionCall) {
            if self.inspected >= 8 || self.invalid {
                return;
            }
            let Prefix::Name(name) = call.prefix() else {
                return;
            };
            if !matches!(name.token_type(), TokenType::Identifier { identifier }
                if matches!(identifier.as_str(), "loadstring" | "load")) {
                return;
            }
            let Some(Suffix::Call(Call::AnonymousCall(arguments))) = call.suffixes().next() else {
                return;
            };
            let token = match arguments {
                FunctionArgs::String(token) => token,
                FunctionArgs::Parentheses { arguments, .. } => {
                    let Some(mut expression) = arguments.iter().next() else { return; };
                    while let Expression::Parentheses { expression: inner, .. } = expression {
                        expression = inner;
                    }
                    let Expression::String(token) = expression else { return; };
                    token
                }
                _ => return,
            };
            const MAX_EMBEDDED_BYTES: usize = 256 * 1024;
            if !matches!(token.token_type(), TokenType::StringLiteral { literal, .. }
                if literal.len() <= 4 * MAX_EMBEDDED_BYTES) {
                return;
            }
            let scope = self.scope.get_or_insert_with(|| crate::scope::analyze_with_generator(
                self.ast, 0, crate::namegen::NameGenerator::Number,
            ));
            let Some(global) = scope.global_reads.get(&name.token().start_position().bytes()) else {
                return;
            };
            if scope.globals_written.contains(global) {
                return;
            }
            let Some(bytes) = crate::string_encrypt::token_string_bytes(token) else {
                return;
            };
            if bytes.len() > MAX_EMBEDDED_BYTES {
                return;
            }
            self.inspected += 1;
            if let Ok(text) = std::str::from_utf8(&bytes) {
                self.invalid = luaris_ast::parse(text).is_err();
            }
        }
    }
    let mut check = Check {
        ast: &ast,
        scope: None,
        inspected: 0,
        invalid: false,
    };
    check.visit_ast(&ast);
    if check.invalid {
        vec!["A literal passed to load/loadstring has invalid Lua/Luau syntax. Runtime compilation can return nil; immediately calling it then causes 'attempt to call a nil value'. Check the compilation error before calling the result.".into()]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifier_boundaries_and_shadowing_keep_diagnostics_precise() {
        assert!(literal_load_warnings("local payload=7; return download(loaded, _load, loadstring2)").is_empty());
        assert!(literal_load_warnings("local loadstring=function(x) return x end; return loadstring('local = 1')").is_empty());
        assert_eq!(literal_load_warnings("local payload=7; return (loadstring 'local = 1')").len(), 1);
    }

    #[test]
    fn diagnoses_invalid_embedded_code_without_running_it() {
        assert_eq!(literal_load_warnings("loadstring('local = 1')()").len(), 1);
        assert!(literal_load_warnings("loadstring('return 42')()").is_empty());
        assert!(literal_load_warnings("loadstring(source)()").is_empty());
        assert!(literal_load_warnings("loadstring('error(\"must not execute\")')()").is_empty());
        assert_eq!(literal_load_warnings("loadstring [[local = 1]]").len(), 1);
        assert_eq!(literal_load_warnings("loadstring(('local = 1'))").len(), 1);
        assert!(literal_load_warnings("local load=function(text) return text end;return load('local = 1')").is_empty());
        assert!(literal_load_warnings("load=function(text) return text end;return load('local = 1')").is_empty());
    }
}
