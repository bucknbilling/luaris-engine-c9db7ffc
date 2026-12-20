//! Advisory reserved-name diagnostics. Never scan opaque string/comment tokens.
use full_moon::ast::{
    Assignment, Ast, Call, FunctionBody, FunctionCall, FunctionDeclaration, GenericFor,
    LocalAssignment, LocalFunction, NumericFor, Parameter, Prefix, Stmt, Suffix, Var,
};
use full_moon::tokenizer::TokenReference;
use full_moon::visitors::Visitor;

fn reserved(name: &str) -> bool {
    name.starts_with("LPH_") || name.starts_with("LUARIS_") || name.starts_with("LUARIS_")
}

pub(super) fn known_call(name: &str) -> bool {
    if let Some(canonical) = super::aliases::canonical(name) { return known_call(&canonical); }
    // Derive shim names from the actual prelude to avoid a second alias list.
    // Compile-time-only and lifecycle macros are listed separately.
    matches!(name, "LPH_ATTRIBUTES" | "LUARIS_ATTRIBUTES" | "LUARIS_TRACK" | "LUARIS_ON_UNLOAD"
        | "LPH_STACKALLOC" | "LUARIS_STACKALLOC" | "LUARIS_ASSUME" | "LPH_ASSUME")
        || super::BASE_MACRO_PRELUDE.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
            .any(|token| token == name)
}

#[derive(Default)]
struct Diagnostics {
    messages: Vec<String>,
}

impl Diagnostics {
    fn emit(&mut self, token: &TokenReference, reason: &str) {
        let name = token.token().to_string();
        if reserved(&name) && self.messages.len() < 100 {
            self.messages.push(format!("macro warning at line {}: {name} {reason}; reserved macro names may be rewritten during protection",
                token.token().start_position().line()));
        }
    }
}

impl Visitor for Diagnostics {
    fn visit_stmt(&mut self, statement: &Stmt) {
        match statement {
            Stmt::CompoundAssignment(assignment) => {
                if let Var::Name(name) = assignment.lhs() { self.emit(name, "is assigned to"); }
            }
            Stmt::ConstAssignment(local) => {
                for name in local.names().iter() { self.emit(name, "is declared as a constant"); }
            }
            Stmt::ConstFunction(function) => self.emit(function.name(), "is declared as a constant function"),
            _ => {}
        }
    }
    fn visit_local_assignment(&mut self, local: &LocalAssignment) {
        for name in local.names().iter() { self.emit(name, "is declared as a local"); }
    }
    fn visit_local_function(&mut self, function: &LocalFunction) {
        self.emit(function.name(), "is declared as a local function");
    }
    fn visit_function_body(&mut self, body: &FunctionBody) {
        for parameter in body.parameters().iter() {
            if let Parameter::Name(name) = parameter { self.emit(name, "is declared as a parameter"); }
        }
    }
    fn visit_numeric_for(&mut self, node: &NumericFor) {
        self.emit(node.index_variable(), "is declared as a loop variable");
    }
    fn visit_generic_for(&mut self, node: &GenericFor) {
        for name in node.names().iter() { self.emit(name, "is declared as a loop variable"); }
    }
    fn visit_assignment(&mut self, assignment: &Assignment) {
        for var in assignment.variables().iter() {
            if let Var::Name(name) = var { self.emit(name, "is assigned to"); }
        }
    }
    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        if function.name().names().len() == 1 && function.name().method_name().is_none() {
            if let Some(name) = function.name().names().iter().next() {
                self.emit(name, "is assigned a function");
            }
        }
    }
    fn visit_function_call(&mut self, call: &FunctionCall) {
        if let Prefix::Name(name) = call.prefix() {
            let text = name.token().to_string();
            if matches!(text.as_str(), "LUARIS_NO_UPVALUES" | "LPH_NO_UPVALUES") && self.messages.len() < 100 {
                self.messages.push(format!("macro warning at line {}: {text} is deprecated and will be removed in a future update",
                    name.token().start_position().line()));
            }
            if reserved(&name.token().to_string())
                && matches!(call.suffixes().next(), Some(Suffix::Call(Call::AnonymousCall(_))))
                && !known_call(&name.token().to_string()) {
                self.emit(name, "is an unknown macro call");
            }
        }
    }
}

pub(super) fn warnings(ast: &Ast) -> Vec<String> {
    let mut scan = Diagnostics::default();
    scan.visit_ast(ast);
    scan.messages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnoses_bindings_assignments_and_unknown_calls_without_rejecting_shims() {
        let source = "local LPH_X=1\nlocal function LPH_SHIM(LPH_ARG) return LPH_ARG end\nLPH_ENCSTR=LPH_SHIM\nfunction LUARIS_CUSTOM() end\nLPH_UNKNOWN()\nfor LPH_I=1,2 do end\nfor LUARIS_K in pairs({}) do end\n";
        let output = crate::macros::apply_macros_with_warnings(source, &Default::default()).unwrap();
        assert_eq!(output.warnings.len(), 8, "{:?}", output.warnings);
        assert!(output.warnings.iter().any(|w| w.contains("line 5: LPH_UNKNOWN is an unknown")));
        assert!(luaris_ast::parse(&output.source).is_ok());
    }

    #[test]
    fn ignores_strings_comments_fields_and_known_macros() {
        let source = "-- LPH_UNKNOWN()\nlocal text='local LPH_X=1'\nlocal t={LPH_X=1}\nt.LPH_X=2\nt.LPH_METHOD()\nLUARIS_ENCSTR('ok')\nLPH_ATTRIBUTES(VM(OPAL))\nLUARIS_ON_UNLOAD(function() end)\nlocal a=LUARIS_STACKALLOC(4)\nlocal b=LPH_STACKALLOC(4)\n";
        assert!(warnings(&luaris_ast::parse(source).unwrap()).is_empty());
    }

    #[test]
    fn diagnostics_are_bounded_for_large_misuse_inputs() {
        let source = "LPH_UNKNOWN()\n".repeat(120);
        assert_eq!(warnings(&luaris_ast::parse(&source).unwrap()).len(), 100);
    }

    #[test]
    fn compound_assignments_warn_without_treating_table_fields_as_macros() {
        let messages = warnings(&luaris_ast::parse("LPH_X += 1\nt.LPH_X += 1\n").unwrap());
        assert_eq!(messages.len(), 1);
        assert!(messages[0].contains("LPH_X is assigned to"));
    }
}
