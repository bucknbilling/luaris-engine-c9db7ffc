//! Foreign-code handoff: run a chunk's final `loadstring(...)(...)` call from
//! the outermost chunk frame instead of inside the VM.
//!
//! Luau has no tail-call elimination, so a payload invoked from bytecode runs
//! beneath the wrapper and every interpreter frame. Payloads with stack-level
//! startup probes (`debug.info(level, "f")`, `error(msg, level)`) then see a
//! different stack than the unprotected loader gave them.
//!
//! Two cooperating passes share a per-build marker:
//! * [`HandoffRewrite`] runs before the VM. When the chunk's last statement is
//!   `loadstring(...)(args)` (or `return loadstring(...)(args)`), it evaluates
//!   the callee and arguments in place and returns them behind the marker.
//! * [`HandoffShell`] runs after the final wrapper. It captures the chunk's
//!   return tuple at top level; a marked tuple retires the AntiExecutor
//!   monitors and makes the call from the chunk frame, so the payload sees the
//!   same depth as under the plain loader. Every other tuple, including nil
//!   holes, is returned unchanged.
//!
//! Only foreign code is handed off. Customer code ending in an ordinary call
//! keeps running inside the VM with its monitors.

use full_moon::ast::{
    Ast, Call, Expression, FunctionArgs, FunctionCall, LastStmt, Prefix, Stmt, Suffix,
};
use full_moon::visitors::{VisitMut, VisitorMut};
use luaris_ast::{parse, Transform};

use crate::util::take_block_statements;

/// Marker and helper names shared by one build's rewrite and shell passes.
#[derive(Clone, Debug)]
pub struct Handoff {
    pub marker: String,
    /// Chunk-level local holding the AntiExecutor retire function, if any.
    pub retire_local: Option<String>,
    names: [String; 3],
}

impl Handoff {
    /// `retire`: also name a chunk-level slot for the AntiExecutor retire hook.
    pub fn new(seed: u64, retire: bool) -> Self {
        let mut rng = crate::rng::Rng::new(seed ^ 0x4A4D_0FF0_7A11_CA11);
        let mut name = || format!("_{:016x}", rng.next());
        let marker = name();
        let names = [name(), name(), name()];
        let retire_local = retire.then(name);
        Self { marker, retire_local, names }
    }

    pub fn rewrite(&self) -> HandoffRewrite {
        HandoffRewrite { marker: self.marker.clone() }
    }

    pub fn shell(&self) -> HandoffShell {
        HandoffShell { handoff: self.clone() }
    }
}

pub struct HandoffRewrite {
    marker: String,
}

pub struct HandoffShell {
    handoff: Handoff,
}

/// `loadstring(...)(args)` / `load(...)(args)`: callee source and argument source.
fn foreign_call(call: &FunctionCall) -> Option<(String, String)> {
    let Prefix::Name(name) = call.prefix() else { return None };
    let name = name.token().to_string();
    if name != "loadstring" && name != "load" {
        return None;
    }
    let suffixes: Vec<&Suffix> = call.suffixes().collect();
    let [Suffix::Call(Call::AnonymousCall(load_args)), Suffix::Call(Call::AnonymousCall(args))] =
        suffixes.as_slice()
    else {
        return None;
    };
    let args = match args {
        FunctionArgs::Parentheses { arguments, .. } => arguments.to_string(),
        FunctionArgs::String(token) => token.to_string(),
        FunctionArgs::TableConstructor(table) => table.to_string(),
        _ => return None,
    };
    Some((format!("{name}{load_args}"), args))
}

impl Transform for HandoffRewrite {
    fn name(&self) -> &'static str {
        "handoff_rewrite"
    }

    fn apply(&self, mut ast: Ast) -> Ast {
        let (mut statements, last) = take_block_statements(std::mem::take(ast.nodes_mut()));
        let found = match &last {
            None => match statements.last() {
                Some((Stmt::FunctionCall(call), _)) => foreign_call(call).map(|c| (c, false)),
                _ => None,
            },
            Some((LastStmt::Return(ret), _)) if ret.returns().len() == 1 => {
                match ret.returns().iter().next() {
                    Some(Expression::FunctionCall(call)) => foreign_call(call).map(|c| (c, true)),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some(((callee, args), returns)) = found else {
            return ast.with_nodes(full_moon::ast::Block::new().with_stmts(statements).with_last_stmt(last));
        };
        if !returns {
            statements.pop();
        }
        // Newlines keep a trailing `--` comment in either piece from swallowing
        // the separators that follow it.
        let args = if args.trim().is_empty() { String::new() } else { format!(",\n{args}\n") };
        let source = format!("return \"{}\",{returns},(\n{callee}\n){args}\n", self.marker);
        let template = parse(&source).expect("handoff return must parse");
        let (_, new_last) = take_block_statements(template.nodes().clone());
        ast.with_nodes(full_moon::ast::Block::new().with_stmts(statements).with_last_stmt(new_last))
    }
}

const PLACEHOLDER: &str = "__luaris_handoff_tuple";

/// Swap the template's placeholder argument for the chunk's original return
/// list after the (tiny) template subtree is visited, so the visitor never
/// descends into the multi-megabyte VM expression.
struct Splice {
    returns: Option<full_moon::ast::punctuated::Punctuated<Expression>>,
}

impl VisitorMut for Splice {
    fn visit_function_args_end(&mut self, args: FunctionArgs) -> FunctionArgs {
        match args {
            FunctionArgs::Parentheses { parentheses, arguments }
                if arguments.len() == 1 && arguments.to_string().trim() == PLACEHOLDER =>
            {
                FunctionArgs::Parentheses {
                    parentheses,
                    arguments: self.returns.take().expect("placeholder appears once"),
                }
            }
            other => other,
        }
    }
}

impl Transform for HandoffShell {
    fn name(&self) -> &'static str {
        "handoff_shell"
    }

    fn apply(&self, mut ast: Ast) -> Ast {
        let (mut statements, last) = take_block_statements(std::mem::take(ast.nodes_mut()));
        let Some((LastStmt::Return(ret), _)) = &last else {
            return ast.with_nodes(full_moon::ast::Block::new().with_stmts(statements).with_last_stmt(last));
        };
        let returns = ret.returns().clone();
        let [select, unpack, tuple] = &self.handoff.names;
        let retire = self
            .handoff
            .retire_local
            .as_ref()
            .map(|name| format!("if {name} then {name}() end\n"))
            .unwrap_or_default();
        let marker = &self.handoff.marker;
        // The payload call sits directly in the chunk frame; `return f(...)`
        // keeps the same depth because Luau never eliminates tail calls.
        let source = format!(
            "local {select},{unpack}=select,(table and table.unpack) or unpack\n\
             local {tuple}=(function(...) return {{n={select}(\"#\",...),...}} end)({PLACEHOLDER})\n\
             if {tuple}[1]==\"{marker}\" then\n\
             {retire}\
             if {tuple}[2] then return {tuple}[3]({unpack}({tuple},4,{tuple}.n)) end\n\
             {tuple}[3]({unpack}({tuple},4,{tuple}.n))\n\
             return\n\
             end\n\
             return {unpack}({tuple},1,{tuple}.n)\n"
        );
        let template = parse(&source).expect("handoff shell must parse");
        let (shell, shell_last) = take_block_statements(template.nodes().clone());
        let mut splice = Splice { returns: Some(returns) };
        for (statement, semicolon) in shell {
            statements.push((statement.visit_mut(&mut splice), semicolon));
        }
        assert!(splice.returns.is_none(), "handoff shell placeholder was not spliced");
        ast.with_nodes(full_moon::ast::Block::new().with_stmts(statements).with_last_stmt(shell_last))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::print;

    fn run(pass: &dyn Transform, source: &str) -> String {
        print(&pass.apply(parse(source).unwrap()))
    }

    #[test]
    fn rewrites_only_trailing_foreign_calls() {
        let handoff = Handoff::new(1, false);
        let out = run(&handoff.rewrite(), "local x = 1\nloadstring(src)(x, 2)\n");
        assert!(out.contains(&handoff.marker), "{out}");
        assert!(!out.contains("loadstring(src)(x"), "{out}");
        for unchanged in [
            "main()\n",
            "loadstring(src)()\nprint(1)\n",
            "loadstring(src):run()\n",
            "return (loadstring(src)())\n",
        ] {
            assert_eq!(run(&handoff.rewrite(), unchanged), unchanged);
        }
    }

    #[test]
    fn shell_passes_plain_tuples_through() {
        let handoff = Handoff::new(2, false);
        let out = run(&handoff.shell(), "return 1, nil, 3\n");
        assert!(out.contains("(1, nil, 3"), "{out}");
    }
}
