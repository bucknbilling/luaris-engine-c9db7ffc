//! Compile-time hints. `LUARIS_ASSUME(condition)` statements are removed
//! before any other pass reads them, so the condition never runs and never
//! counts as a use. `LUARIS_OPAQUE(value)` stays a call to its identity shim:
//! no build pass folds, propagates or inlines through a call, and the call
//! yields exactly one value.
use full_moon::ast::{Ast, Block, Call, FunctionArgs, FunctionCall, Prefix, Stmt, Suffix};
use full_moon::tokenizer::TokenReference;
use full_moon::visitors::{Visitor, VisitorMut};

const ASSUME: [&str; 2] = ["LUARIS_ASSUME", "LPH_ASSUME"];
const OPAQUE: [&str; 2] = ["LUARIS_OPAQUE", "LPH_OPAQUE"];

fn named(call: &FunctionCall, names: &[&str]) -> bool {
    matches!(call.prefix(), Prefix::Name(name) if names.contains(&name.token().to_string().as_str()))
}

fn assumption(statement: &Stmt) -> bool {
    let Stmt::FunctionCall(call) = statement else {
        return false;
    };
    let mut suffixes = call.suffixes();
    named(call, &ASSUME)
        && matches!((suffixes.next(), suffixes.next()), (Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))), None) if arguments.len() == 1)
}

struct Strip;
impl VisitorMut for Strip {
    fn visit_block(&mut self, block: Block) -> Block {
        if !block.stmts().any(assumption) {
            return block;
        }
        let mut statements: Vec<(Stmt, Option<TokenReference>)> = Vec::new();
        for (statement, semicolon) in block.stmts_with_semicolon().cloned() {
            if !assumption(&statement) {
                statements.push((statement, semicolon));
            } else if let (Some(semicolon), Some((_, previous @ None))) = (semicolon, statements.last_mut()) {
                // Keep `;` so `x=f LUARIS_ASSUME(c);(g)()` cannot become `x=f(g)()`.
                *previous = Some(semicolon);
            }
        }
        block.with_stmts(statements)
    }
}

struct Check;
impl Visitor for Check {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if named(call, &ASSUME) {
            super::reject_macro("LUARIS_ASSUME takes one parenthesized condition and must be written as a statement; it produces no value");
        }
        if named(call, &OPAQUE)
            && matches!(call.suffixes().next(), Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))) if arguments.len() != 1)
        {
            super::reject_macro("LUARIS_OPAQUE takes exactly one value");
        }
    }
}

pub(super) fn rewrite(ast: Ast) -> Ast {
    let names = crate::scope::all_identifier_texts(&ast);
    if !ASSUME.iter().chain(&OPAQUE).any(|name| names.contains(*name)) {
        return ast;
    }
    let ast = Strip.visit_ast(ast);
    Check.visit_ast(&ast);
    ast
}

#[cfg(test)]
mod tests {
    use crate::macros::{apply_macros, MacroError, MacroOptions};
    use crate::onyx_vm::language::tests::execute;
    use luaris_ast::Transform;

    fn rejected(source: &str) -> bool {
        std::panic::catch_unwind(|| apply_macros(source, &MacroOptions::default()))
            .is_err_and(|error| error.is::<MacroError>())
    }

    #[test]
    fn assumptions_are_removed_without_evaluating_their_condition() {
        let source = "local calls=0 local function probe() calls=calls+1 return true end LUARIS_ASSUME(probe()) LPH_ASSUME(calls==99); for i=1,2 do LUARIS_ASSUME(probe() and i>0) end local function f() LPH_ASSUME(probe()) return calls end return f()";
        let output = apply_macros(source, &MacroOptions::default()).unwrap();
        assert!(!output.contains("ASSUME") && !output.contains("calls==99"), "{output}");
        assert_eq!(execute(&output, false), execute("return 0", false));
        let output = apply_macros("local f=function() return 1 end local x=f LUARIS_ASSUME(x);(print)() return x()", &MacroOptions::default()).unwrap();
        assert!(output.contains(";(print)()"), "{output}");
    }

    #[test]
    fn assumed_conditions_do_not_count_as_uses() {
        for source in [
            "local a=LUARIS_STACKALLOC(2) LUARIS_ASSUME(a~=nil) a[1]=1 return a[1]",
            "local function f(x) LUARIS_ATTRIBUTES(INLINE()) return x end LUARIS_ASSUME(f~=nil) return f(2)",
        ] {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            assert!(!output.contains("ASSUME"), "{output}");
        }
        let sealed = crate::macros::extract_encrypt_functions("local n=0 n=n+1 local function f(x) LUARIS_ATTRIBUTES(ENCRYPT(7,k)) LUARIS_ASSUME(n>0) return x end local function g(y) LUARIS_ASSUME(y) LUARIS_ATTRIBUTES(ENCRYPT(7,k)) return y end return f,g").unwrap();
        assert_eq!(sealed.functions.len(), 2);
        assert!(sealed.functions[0].call_args.is_empty(), "{}", sealed.functions[0].call_args);
        // A marker after an assumption is still the first statement.
        let output = crate::macros::apply_macros_with_warnings("local function f(x) LUARIS_ASSUME(x>0) LUARIS_ATTRIBUTES(VM(NONE)) return x end return f(1)", &MacroOptions::default()).unwrap();
        assert!(output.warnings.is_empty() && output.source.contains("!luaris:function:vm:none"), "{:?} {}", output.warnings, output.source);
        let lifted = crate::macros::extract_loader_prechecks("local limit=7 LUARIS_PRECHECK(function() LUARIS_ASSUME(limit>0) return 7 end,7) return 1", true, 1).unwrap();
        assert!(lifted.program.is_some_and(|program| !program.contains("ASSUME")));
    }

    #[test]
    fn malformed_hints_fail_the_build_and_shims_stay_valid() {
        for source in [
            "LUARIS_ASSUME()",
            "LUARIS_ASSUME(a,b)",
            "local x=LUARIS_ASSUME(a)",
            "return LPH_ASSUME(a)",
            "print(LUARIS_ASSUME(a))",
            "LUARIS_ASSUME(a)(b)",
            "LUARIS_ASSUME 'a'",
            "return LUARIS_OPAQUE()",
            "return LPH_OPAQUE(1,2)",
        ] {
            assert!(rejected(source), "{source}");
        }
        let output = apply_macros("if not LPH_OBFUSCATED then LPH_ASSUME=function() end LPH_OPAQUE=function(...) return ... end end LPH_ASSUME(true) return LPH_OPAQUE(1)", &MacroOptions::default()).unwrap();
        assert_eq!(execute(&output, false), execute("return 1", false), "{output}");
    }

    #[test]
    fn opaque_values_are_not_folded_and_yield_one_value_once() {
        let fold = |source: &str| {
            let output = apply_macros(source, &MacroOptions::default()).unwrap();
            luaris_ast::print(&crate::peephole_optimize::PeepholeOptimize::PRE.apply(luaris_ast::parse(&output).unwrap()))
        };
        assert!(fold("return 5+1").contains("return 6"));
        let output = fold("return LUARIS_OPAQUE(5)+1, LPH_OPAQUE(2)*3");
        assert!(output.contains("LUARIS_OPAQUE(5)+1") && output.contains("LPH_OPAQUE(2)*3"), "{output}");
        assert_eq!(execute(&output, false), execute("return 6,6", false));
        let output = fold("local n=0 local function bump() n=n+1 return n,9 end local function three() return 1,2,3 end local v=LUARIS_OPAQUE(bump()) return v,n,select('#',LUARIS_OPAQUE(three())),LPH_OPAQUE(three())");
        assert_eq!(execute(&output, false), execute("return 1,1,1,1", false), "{output}");
    }
}
