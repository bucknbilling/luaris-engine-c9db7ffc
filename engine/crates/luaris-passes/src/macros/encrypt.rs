//! Per-function `ENCRYPT(key, expr)`: runtime-keyed sealing of a function's
//! constants — every string and numeric literal in its body.
//!
//! Every string in a function marked `LUARIS_ATTRIBUTES(ENCRYPT(<key>, <expr>))`
//! is rewritten to `LUARIS_ENCSTR(<string>, <key>, <expr>)`, and every numeric
//! literal to `tonumber(LUARIS_ENCSTR("<number>", <key>, <expr>))`, so the
//! existing keyed-encryption pass seals both: the plaintext only reconstructs
//! when `<expr>` evaluates to `<key>` at runtime. A wrong runtime value yields
//! garbage (a wrong string, or `nil` for a number), tying the function's data to
//! a runtime whitelist. Sealing numbers through the always-sealing string codec
//! keeps the literal out of the artifact even when the keyed number codec would
//! not fit (no plaintext leak), matching the constant-dump-resistance guarantee.
//!
//! The key accepts every form the keyed codecs do: an integer literal, a
//! 64-character hex string, a `"{hex}"` table-string, or a 32-entry byte table.
//! An unrecognized key warns and leaves the body. This pass runs before
//! `KeyedEncryption` so the injected calls are processed like hand-written ones.
//! The marker is kept for any co-listed attribute.
//!
//! NOTE: this seals the function's *constants* under the runtime key. Encrypting
//! the whole function *body/bytecode* (so the logic itself is absent without the
//! key, Luraph's `LPH_ENCFUNC` model) is deeper VM/codec work tracked separately.
use full_moon::ast::{Ast, Expression, FunctionBody};
use full_moon::node::Node;
use full_moon::visitors::VisitorMut;

/// The `(key, expr)` source text from an `ENCRYPT` marker, if the key is a form
/// the keyed codecs accept (integer, 64-hex string, `"{hex}"`, or byte table).
fn spec(body: &FunctionBody) -> Option<Result<(String, String), &'static str>> {
    let first = body.block().stmts().next()?;
    let arguments = super::profiles::arguments(first)?;
    for argument in arguments {
        if let Some(values) = super::profiles::constructor(argument, "ENCRYPT") {
            return Some(match values.as_slice() {
                [key, expr] if super::parse_key_spec(key).is_some() => {
                    Ok((key.to_string().trim().to_owned(), expr.to_string().trim().to_owned()))
                }
                [_, _] => Err(
                    "ENCRYPT expects (key, runtimeExpr) where key is an integer, a 64-character hex string, a \"{hex}\" string, or a 32-byte table",
                ),
                _ => Err("ENCRYPT expects exactly (key, runtimeExpr)"),
            });
        }
    }
    None
}

/// Wraps every string literal in `LUARIS_ENCSTR(<string>, key, expr)` and every
/// numeric literal in `tonumber(LUARIS_ENCSTR("<number>", key, expr))`.
struct WrapConstants {
    key: String,
    expr: String,
}
impl VisitorMut for WrapConstants {
    // Post-order: a replaced node's children are already visited, and the nodes
    // we build here are never re-descended, so nothing is wrapped twice.
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        match &expression {
            Expression::String(_) => {
                if let Some(wrapped) = crate::util::parse_expr(&format!(
                    "LUARIS_ENCSTR({expression}, {}, {})",
                    self.key, self.expr
                )) {
                    return wrapped;
                }
            }
            Expression::Number(token) => {
                // Seal the literal's exact source text as a string; `tonumber`
                // rebuilds the value at runtime only when the key matches. The
                // number text is digits/`.`/`x`/`e`/sign only, so it is safe to
                // embed inside a double-quoted string with no escaping.
                let text = token.token().to_string();
                if let Some(wrapped) = crate::util::parse_expr(&format!(
                    "tonumber(LUARIS_ENCSTR(\"{text}\", {}, {}))",
                    self.key, self.expr
                )) {
                    return wrapped;
                }
            }
            _ => {}
        }
        expression
    }
}

fn encrypt_body(body: FunctionBody, warnings: &mut Vec<String>) -> FunctionBody {
    let spec = match spec(&body) {
        Some(spec) => spec,
        None => return body,
    };
    let line = body
        .block()
        .stmts()
        .next()
        .and_then(|s| s.start_position())
        .map(|p| p.line())
        .unwrap_or(0);
    let (key, expr) = match spec {
        Ok(spec) => spec,
        Err(reason) => {
            if warnings.len() < 100 {
                warnings.push(format!("attribute warning at line {line}: {reason}; not applied"));
            }
            return body;
        }
    };
    let first = body.block().stmts_with_semicolon().next().cloned();
    let Some(marker) = first else {
        return body;
    };
    let rest = body
        .block()
        .clone()
        .with_stmts(body.block().stmts_with_semicolon().skip(1).cloned().collect());
    let Ok(mini) = luaris_ast::parse(&rest.to_string()) else {
        return body;
    };
    let mini = WrapConstants { key, expr }.visit_ast(mini);
    let block = mini.nodes().clone();
    let statements = std::iter::once(marker)
        .chain(block.stmts_with_semicolon().cloned())
        .collect();
    body.with_block(block.with_stmts(statements))
}

struct Rewriter {
    warnings: Vec<String>,
}
impl VisitorMut for Rewriter {
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        encrypt_body(body, &mut self.warnings)
    }
}

pub(super) fn rewrite(ast: Ast) -> (Ast, Vec<String>) {
    let reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("ENCRYPT") {
        return (ast, Vec::new());
    }
    let mut rewriter = Rewriter { warnings: Vec::new() };
    let ast = rewriter.visit_ast(ast);
    (ast, rewriter.warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn apply(source: &str) -> (String, Vec<String>) {
        let (ast, warnings) = rewrite(luaris_ast::parse(source).unwrap());
        let output = luaris_ast::print(&ast);
        luaris_ast::parse(&output).unwrap();
        (output, warnings)
    }

    #[test]
    fn wraps_string_literals_in_keyed_encryption() {
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(ENCRYPT(42, key)) return \"secret\"..\"more\" end\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(output.matches("LUARIS_ENCSTR(").count(), 2, "{output}");
        assert!(output.contains("42") && output.contains("key"), "{output}");
        assert!(!output.contains("\"secret\"") || output.contains("LUARIS_ENCSTR(\"secret\""), "{output}");
    }

    #[test]
    fn seals_numbers_through_the_string_codec() {
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(ENCRYPT(7, k)) return 42 + 8 end\n",
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        // Each numeric literal is sealed as a string and rebuilt with tonumber.
        assert_eq!(output.matches("tonumber(LUARIS_ENCSTR(").count(), 2, "{output}");
        assert!(output.contains("\"42\"") && output.contains("\"8\""), "{output}");
        // The bare literals are gone from arithmetic position.
        assert!(!output.contains("return 42") && !output.contains("+ 8"), "{output}");
    }

    #[test]
    fn accepts_a_256_bit_hex_string_key() {
        let key = "\"6c7561000000000000000000000000000000000000000000000000000000abcd\"";
        let (output, warnings) = apply(&format!(
            "local function f() LUARIS_ATTRIBUTES(ENCRYPT({key}, k)) return \"s\" end\n"
        ));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(output.contains("LUARIS_ENCSTR(\"s\""), "{output}");
        assert!(output.contains("6c7561"), "{output}");
    }

    #[test]
    fn unrecognized_key_warns_and_leaves_body() {
        let (output, warnings) = apply(
            "local function f() LUARIS_ATTRIBUTES(ENCRYPT(key, cond)) return \"x\" end\n",
        );
        assert_eq!(warnings.len(), 1, "{output}");
        assert!(!output.contains("LUARIS_ENCSTR"), "{output}");
    }

    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let source = "local function f() return \"x\"..\"y\" end\n";
        let (output, warnings) = apply(source);
        assert!(warnings.is_empty());
        assert_eq!(output, source);
    }


}
