//! Diagnose requests that the compatibility marker stripper cannot implement.
use full_moon::ast::{
    Ast, Block, Call, Expression, FunctionArgs, FunctionBody, NumericFor, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;
use full_moon::visitors::Visitor;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy)]
enum Site {
    Chunk,
    Function,
    Loop,
}
#[derive(Default)]
struct Sites(HashMap<usize, Site>);
impl Sites {
    fn add(&mut self, block: &Block, site: Site) {
        if let Some(stmt) = block
            .stmts()
            .next()
            .filter(|stmt| super::is_attributes_call(stmt))
        {
            if let Some(position) = stmt.start_position() {
                self.0.insert(position.bytes(), site);
            }
        }
    }
}
impl Visitor for Sites {
    fn visit_function_body(&mut self, body: &FunctionBody) {
        self.add(body.block(), Site::Function);
    }
    fn visit_numeric_for(&mut self, loop_: &NumericFor) {
        self.add(loop_.block(), Site::Loop);
    }
}

fn name(expression: &Expression) -> Option<String> {
    match expression {
        Expression::Var(Var::Name(name)) => Some(name.token().to_string()),
        Expression::FunctionCall(call) => match call.prefix() {
            Prefix::Name(name) => Some(name.token().to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Checked expansion is mandatory by default; false permits a diagnosed
/// fallback. Validate this before any transform can erase the marker.
pub(super) fn checked(stmt: &Stmt, wanted: &str) -> Option<bool> {
    let arguments = super::profiles::arguments(stmt)?;
    let selected = arguments
        .into_iter()
        .filter(|argument| name(argument).as_deref() == Some(wanted))
        .collect::<Vec<_>>();
    if selected.is_empty() {
        return None;
    }
    let invalid = || {
        super::reject_macro(if wanted == "INLINE" {
            "INLINE requires one attribute with no argument or one literal boolean checked argument"
        } else {
            "UNROLL requires one attribute with no argument or one literal boolean checked argument"
        })
    };
    if selected.len() != 1 {
        invalid();
    }
    let Expression::FunctionCall(call) = selected[0] else {
        invalid()
    };
    let suffixes = call.suffixes().collect::<Vec<_>>();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        invalid()
    };
    match arguments.iter().collect::<Vec<_>>().as_slice() {
        [] => Some(true),
        [Expression::Symbol(token)] if token.token().to_string() == "true" => Some(true),
        [Expression::Symbol(token)] if token.token().to_string() == "false" => Some(false),
        _ => invalid(),
    }
}
struct Diagnostics {
    sites: Sites,
    warnings: Vec<String>,
}
impl Diagnostics {
    fn warn(&mut self, stmt: &Stmt, reason: &str) {
        if self.warnings.len() < 100 {
            self.warnings.push(format!(
                "attribute warning at line {}: {reason}",
                stmt.start_position().map(|p| p.line()).unwrap_or(0)
            ));
        }
    }
}
impl Visitor for Diagnostics {
    fn visit_stmt(&mut self, stmt: &Stmt) {
        if !super::is_attributes_call(stmt) {
            return;
        }
        let site = stmt
            .start_position()
            .and_then(|position| self.sites.0.get(&position.bytes()).copied());
        for attribute in ["INLINE", "UNROLL"] {
            let correct_site = matches!(
                (attribute, site),
                ("INLINE", Some(Site::Function)) | ("UNROLL", Some(Site::Loop))
            );
            if checked(stmt, attribute) == Some(true) && !correct_site {
                super::reject_macro(if attribute == "INLINE" {
                    "INLINE must be first inside a function; a checked expansion cannot be ignored"
                } else {
                    "UNROLL must be first inside a numeric loop; a checked expansion cannot be ignored"
                });
            }
        }
        let Some(site) = site else {
            self.warn(stmt, "LUARIS_ATTRIBUTES must be first in a function, numeric loop or chunk; this marker is removed without applying its attributes");
            return;
        };
        let Some(arguments) = super::profiles::arguments(stmt) else {
            self.warn(
                stmt,
                "LUARIS_ATTRIBUTES requires parenthesized attribute arguments",
            );
            return;
        };
        let mut seen = HashSet::new();
        for argument in arguments {
            let Some(attribute) = name(argument) else {
                self.warn(
                    stmt,
                    "unsupported attribute expression is removed without applying behavior",
                );
                continue;
            };
            if !seen.insert(attribute.clone()) && attribute != "PRESET" && attribute != "UNROLL" {
                self.warn(stmt, &format!("{attribute} is specified more than once"));
            }
            if matches!(site, Site::Loop) && attribute != "UNROLL" {
                self.warn(
                    stmt,
                    &format!("{attribute} is not a numeric-loop attribute and is not applied"),
                );
                continue;
            }
            match attribute.as_str() {
                "UNROLL" if !matches!(site, Site::Loop) => self.warn(
                    stmt,
                    "UNROLL belongs first inside a numeric for loop and is not applied here",
                ),
                "UNROLL" | "PRESET" => {} // Detailed diagnostics belong to their implementing transforms.
                "NO_UPVALUES" if !matches!(site, Site::Function) => self.warn(
                    stmt,
                    "NO_UPVALUES requires a function and is not applied to the chunk",
                ),
                "NO_UPVALUES" if !matches!(argument, Expression::Var(Var::Name(_))) => self.warn(
                    stmt,
                    "NO_UPVALUES is a bare attribute, not a constructor; this form is not applied",
                ),
                "NO_UPVALUES" => self.warn(
                    stmt,
                    "NO_UPVALUES is deprecated and will be removed in a future update",
                ),
                "VM" => {
                    let value =
                        super::profiles::constructor(argument, "VM").and_then(
                            |values| match values.as_slice() {
                                [Expression::Var(Var::Name(name))] => {
                                    Some(name.token().to_string())
                                }
                                _ => None,
                            },
                        );
                    match value.as_deref() {
                        Some("NONE" | "OPAL" | "ONYX" | "QUARTZ" | "MICA" | "GARNET" | "SPINEL" | "IOLITE" | "BERYL") => {}
                        _ => self.warn(
                            stmt,
                            "VM requires NONE, OPAL, ONYX, QUARTZ, MICA, GARNET, SPINEL, IOLITE or BERYL; the invalid selection is not applied",
                        ),
                    }
                }
                "ENCRYPT" if !matches!(site, Site::Function) => self.warn(
                    stmt,
                    "ENCRYPT belongs first inside a function and is not applied here",
                ),
                "ENCRYPT" => {} // Detailed diagnostics belong to the encrypt pass.
                "INLINE" if !matches!(site, Site::Function) => self.warn(
                    stmt,
                    "INLINE belongs first inside a function and is not applied here",
                ),
                "INLINE" => {} // Detailed diagnostics belong to the inline transform.
                "TRANSFORM" if !matches!(site, Site::Function) => self.warn(
                    stmt,
                    "TRANSFORM belongs first inside a function and is not applied here",
                ),
                "TRANSFORM" => {} // Detailed diagnostics belong to the transform pass.
                "OPTIMIZE" if matches!(site, Site::Chunk) => {
                    if super::profiles::constructor(argument, "OPTIMIZE")
                        .and_then(|values| super::optimize::parse_level(&values)).is_none()
                    {
                        self.warn(stmt, "OPTIMIZE takes a single integer level 0 to 3; ignored");
                    }
                }
                "OPTIMIZE" => {} // Function-level diagnostics belong to the optimize pass.
                "ERROR_HANDLING" => {} // The profile pass validates and inherits this setting.
                "UNSAFE_ENVIRONMENT" | "STATIC_ENVIRONMENT" if !matches!(argument, Expression::Var(Var::Name(_))) => self.warn(
                    stmt,
                    &format!("{attribute} is a bare attribute, not a constructor; this form is not applied"),
                ),
                "UNSAFE_ENVIRONMENT" => {} // Valid at a function or the chunk; handled by the optimize pass.
                "STATIC_ENVIRONMENT" => self.warn(
                    stmt,
                    "STATIC_ENVIRONMENT is deprecated and will be removed in a future update; use UNSAFE_ENVIRONMENT",
                ),
                _ => self.warn(
                    stmt,
                    &format!("unknown attribute {attribute} is removed without applying behavior"),
                ),
            }
        }
    }
}

pub(super) fn warnings(ast: &Ast) -> Vec<String> {
    let mut sites = Sites::default();
    sites.add(ast.nodes(), Site::Chunk);
    sites.visit_ast(ast);
    let mut diagnostics = Diagnostics {
        sites,
        warnings: Vec::new(),
    };
    diagnostics.visit_ast(ast);
    diagnostics.warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_implemented_security_and_optimization_requests() {
        let ast = luaris_ast::parse("local function f() LUARIS_ATTRIBUTES(ENCRYPT(42,key),INLINE(),OPTIMIZE(3),TRANSFORM(CONTROL_FLOW),ERROR_HANDLING(true),VM(ONYX)) return 1 end\n").unwrap();
        let messages = warnings(&ast);
        assert!(messages.is_empty(), "{messages:?}");
    }
    #[test]
    fn accepts_quartz_function_and_chunk_selection() {
        let ast=luaris_ast::parse("LUARIS_ATTRIBUTES(VM(QUARTZ)) local function f() LUARIS_ATTRIBUTES(VM(QUARTZ)) return 1 end return f()").unwrap();
        assert!(warnings(&ast).is_empty());
    }
    #[test]
    fn checks_placement_enum_duplicates_and_unknown_attributes() {
        let ast = luaris_ast::parse("local function f() print(1) LUARIS_ATTRIBUTES(VM(NONE)) end\nlocal function g() LUARIS_ATTRIBUTES(VM(BOGUS),NO_UPVALUES,NO_UPVALUES,SURPRISE) end\nfor i=1,2 do LUARIS_ATTRIBUTES(PRESET(FAST)) end\n").unwrap();
        let messages = warnings(&ast);
        // Each applied NO_UPVALUES also carries its deprecation notice.
        assert_eq!(messages.len(), 7, "{messages:?}");
        assert!(messages[0].contains("must be first"));
    }
    #[test]
    fn accepts_implemented_forms_without_duplicate_warnings() {
        let ast = luaris_ast::parse("LUARIS_ATTRIBUTES(PRESET(SECURE))\nlocal function f() LUARIS_ATTRIBUTES(VM(NONE),NO_UPVALUES) for i=1,2 do LUARIS_ATTRIBUTES(UNROLL()) print(i) end end\n").unwrap();
        let messages = warnings(&ast);
        assert_eq!(messages, ["attribute warning at line 2: NO_UPVALUES is deprecated and will be removed in a future update"]);
    }
    #[test]
    fn unsafe_environment_replaces_the_deprecated_static_environment_spelling() {
        let ast = luaris_ast::parse("LUARIS_ATTRIBUTES(UNSAFE_ENVIRONMENT)\nlocal function f() LUARIS_ATTRIBUTES(OPTIMIZE(3),UNSAFE_ENVIRONMENT) return 1 end\n").unwrap();
        assert!(warnings(&ast).is_empty());
        let ast = luaris_ast::parse("LUARIS_ATTRIBUTES(STATIC_ENVIRONMENT)\nlocal function f() LUARIS_ATTRIBUTES(STATIC_ENVIRONMENT) return 1 end\nlocal function g() LUARIS_ATTRIBUTES(UNSAFE_ENVIRONMENT()) return 1 end\n").unwrap();
        let messages = warnings(&ast);
        assert_eq!(messages.len(), 3, "{messages:?}");
        assert!(messages[..2].iter().all(|m| m.ends_with("STATIC_ENVIRONMENT is deprecated and will be removed in a future update; use UNSAFE_ENVIRONMENT")), "{messages:?}");
        assert!(messages[2].contains("UNSAFE_ENVIRONMENT is a bare attribute"), "{messages:?}");
    }
    #[test]
    fn rejects_function_only_forms_at_chunk_and_loop_sites() {
        let ast = luaris_ast::parse("LUARIS_ATTRIBUTES(VM(NONE),NO_UPVALUES,UNROLL(false))\nfor i=1,2 do LUARIS_ATTRIBUTES(NO_UPVALUES) end\n").unwrap();
        assert_eq!(warnings(&ast).len(), 3);
    }
}
