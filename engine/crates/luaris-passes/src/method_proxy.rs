//! MethodProxy parity port.
//!
//! Every method-call name and dotted function-declaration segment becomes a
//! string expression for SharedStringPool. Helpers evaluate receivers once
//! and preserve the selected language's method-lookup/argument ordering.

use luaris_ast::{parse, print, Transform};
use full_moon::ast::punctuated::{Pair, Punctuated};
use full_moon::ast::{
    Ast, Call, Expression, FunctionArgs, FunctionBody, FunctionCall, Parameter, Stmt,
    Suffix,
};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;
use full_moon::ShortString;

use crate::namegen::{NameGen, NameGenerator};
use crate::scope::all_identifier_texts;
use crate::util::{graft_trailing, graft_trivia, parse_expr, parse_stmt};

pub struct MethodProxy {
    pub seed: u64,
}
pub struct MethodProxyConfigured {
    pub seed: u64,
    pub lua51: bool,
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

fn argument_sources(arguments: &FunctionArgs) -> Vec<String> {
    match arguments {
        FunctionArgs::Parentheses { arguments, .. } => arguments
            .iter()
            .map(|argument| argument.to_string().trim().to_owned())
            .collect(),
        FunctionArgs::String(string) => vec![string.to_string().trim().to_owned()],
        FunctionArgs::TableConstructor(table) => vec![table.to_string().trim().to_owned()],
        _ => Vec::new(),
    }
}

fn append_arguments(mut source: String, arguments: &[String]) -> String {
    for argument in arguments {
        // Newline boundaries prevent an argument's trailing line comment from
        // swallowing the generated comma/closing parenthesis.
        source.push_str("\n,");
        source.push_str(argument);
    }
    source.push_str("\n)");
    source
}

pub(crate) fn explicit_self(body: &FunctionBody) -> FunctionBody {
    let self_token = TokenReference::new(
        Vec::new(),
        Token::new(TokenType::Identifier {
            identifier: ShortString::from("self"),
        }),
        Vec::new(),
    );
    let mut pairs = Vec::new();
    if body.parameters().is_empty() {
        pairs.push(Pair::End(Parameter::Name(self_token)));
    } else {
        pairs.push(Pair::Punctuated(
            Parameter::Name(self_token),
            TokenReference::symbol(",").expect("comma is a symbol"),
        ));
        pairs.extend(body.parameters().pairs().cloned());
    }
    let parameters: Punctuated<Parameter> = pairs.into_iter().collect();
    let mut type_specifiers = body
        .type_specifiers()
        .map(|specifier| specifier.cloned())
        .collect::<Vec<_>>();
    type_specifiers.insert(0, None);
    body.clone()
        .with_parameters(parameters)
        .with_type_specifiers(type_specifiers)
}

impl Transform for MethodProxy {
    fn name(&self) -> &'static str {
        "method_proxy"
    }

    fn apply(&self, ast: Ast) -> Ast {
        MethodProxyConfigured {
            seed: self.seed,
            lua51: false,
        }
        .apply(ast)
    }
}
impl Transform for MethodProxyConfigured {
    fn name(&self) -> &'static str {
        "method_proxy"
    }
    fn apply(&self, ast: Ast) -> Ast {
        let mut names = NameGen::with_style(
            self.seed ^ 0x11e7,
            all_identifier_texts(&ast),
            NameGenerator::MangledShuffled,
        );
        let helper = names.fresh();
        let declaration_temp = names.fresh();
        let mut rewriter = Rewriter {
            helper: helper.clone(),
            declaration_temp,
            used_helper: false,
            lua51: self.lua51,
        };
        let rewritten = VisitorMut::visit_ast(&mut rewriter, ast);
        if !rewriter.used_helper {
            return rewritten;
        }
        let declaration = if self.lua51 {
            format!("local {helper}=function(object,name) local method=object[name] return function(...) return method(object,...) end end")
        } else {
            format!("local {helper}=function(object,name,...) return object[name](object,...) end")
        };
        parse(&format!("{declaration}\n{}", print(&rewritten)))
            .expect("generated method proxy must parse; refusing to omit protection")
    }
}

struct Rewriter {
    helper: String,
    declaration_temp: String,
    used_helper: bool,
    lua51: bool,
}

impl Rewriter {
    fn build_call(&mut self, call: &FunctionCall) -> Option<String> {
        let mut current = call.prefix().to_string().trim().to_owned();
        if current.is_empty() {
            return None;
        }
        let mut changed = false;

        for suffix in call.suffixes() {
            match suffix {
                Suffix::Call(Call::MethodCall(method)) => {
                    changed = true;
                    let arguments = argument_sources(method.args());
                    let name = quote_identifier(&method.name().token().to_string());
                    self.used_helper = true;
                    let source = format!("{}(\n{}\n,{name}", self.helper, current);
                    current = if self.lua51 {
                        // Capture the receiver before lookup can rebind it.
                        format!("{source}\n)(\n{}\n)", arguments.join("\n,"))
                    } else {
                        append_arguments(source, &arguments)
                    };
                }
                other => current.push_str(&other.to_string()),
            }
        }
        changed.then_some(current)
    }

    fn lower_declaration(&self, statement: Stmt) -> Stmt {
        let Stmt::FunctionDeclaration(function) = &statement else {
            return statement;
        };
        let segments: Vec<String> = function
            .name()
            .names()
            .iter()
            .map(|name| name.token().to_string())
            .collect();
        if segments.is_empty() || (segments.len() == 1 && function.name().method_name().is_none()) {
            return statement;
        }

        let mut target = segments[0].clone();
        for segment in segments.iter().skip(1) {
            target.push('[');
            target.push_str(&quote_identifier(segment));
            target.push(']');
        }
        let body = if let Some(method) = function.name().method_name() {
            target.push('[');
            target.push_str(&quote_identifier(&method.token().to_string()));
            target.push(']');
            explicit_self(function.body())
        } else {
            function.body().clone()
        };
        let attributes = function
            .attributes()
            .map(ToString::to_string)
            .collect::<String>();
        let source = if attributes.is_empty() {
            format!("{target}=function{body}")
        } else {
            format!(
                "do {attributes}local function {}{} {target}={} end",
                self.declaration_temp, body, self.declaration_temp
            )
        };
        let replacement = parse_stmt(&source).expect("generated method declaration must parse");
        let leading: Vec<Token> = statement
            .tokens()
            .next()
            .map(|token| token.leading_trivia().cloned().collect())
            .unwrap_or_default();
        let trailing: Vec<Token> = statement
            .tokens()
            .last()
            .map(|token| token.trailing_trivia().cloned().collect())
            .unwrap_or_default();
        graft_trivia(replacement, leading, trailing)
    }
}

impl VisitorMut for Rewriter {
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let Expression::FunctionCall(call) = &expression else {
            return expression;
        };
        let Some(source) = self.build_call(call) else {
            return expression;
        };
        let trailing = expression
            .tokens()
            .last()
            .map(|token| token.trailing_trivia().cloned().collect())
            .unwrap_or_default();
        graft_trailing(
            parse_expr(&source).expect("generated method expression must parse"),
            trailing,
        )
    }

    fn visit_stmt_end(&mut self, statement: Stmt) -> Stmt {
        if let Stmt::FunctionCall(call) = &statement {
            if let Some(source) = self.build_call(call) {
                let trailing = statement
                    .tokens()
                    .last()
                    .map(|token| token.trailing_trivia().cloned().collect())
                    .unwrap_or_default();
                return graft_trailing(
                    parse_stmt(&source).expect("generated method call must parse"),
                    trailing,
                );
            }
        }
        self.lower_declaration(statement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(source: &str) -> String {
        print(&MethodProxy { seed: 2 }.apply(parse(source).unwrap()))
    }

    #[test]
    fn bare_receiver_uses_a_poolable_key_without_moving_lookup_before_arguments() {
        let output = proxy("local object = {}\nreturn object:run(1)\n");
        assert!(
            output.contains("\"run\""),
            "method key was not poolable: {output}"
        );
        assert!(
            output.contains("function(object,name"),
            "Luau lookup must wait for arguments: {output}"
        );
        assert!(
            !output.contains(":run"),
            "plaintext method survived: {output}"
        );
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn complex_and_chained_receivers_are_evaluated_once() {
        let output = proxy("return factory():first():second { value = 1 }\n");
        assert!(
            output.contains("function(object,name"),
            "complex receiver needs helper: {output}"
        );
        assert_eq!(
            output.matches("factory()").count(),
            1,
            "receiver duplicated: {output}"
        );
        assert!(!output.contains(":first"));
        assert!(!output.contains(":second"));
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn handles_string_and_table_argument_sugar() {
        let output = proxy("object:send 'hello'\nobject:send { answer = 42 }\n");
        assert_eq!(output.matches("\"send\"").count(), 2, "{output}");
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn lowers_dotted_and_colon_declarations_with_explicit_self() {
        let output = proxy(
            "local api = { nested = {} }\nfunction api.nested:hello(value: number) return self, value end\n",
        );
        assert!(
            !output.contains(":hello"),
            "method declaration leaked: {output}"
        );
        assert!(
            !output.contains(".nested"),
            "dotted declaration leaked: {output}"
        );
        assert!(output.contains("[\"nested\"]"), "{output}");
        assert!(output.contains("[\"hello\"]"), "{output}");
        assert!(
            output.contains("function(self,value: number)"),
            "implicit self not preserved: {output}"
        );
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn no_helper_or_rewrite_when_no_methods_or_dotted_declarations() {
        let source = "local function plain() return 1 end\nreturn plain()\n";
        assert_eq!(proxy(source), source);
    }
}
