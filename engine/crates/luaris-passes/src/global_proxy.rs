//! GlobalProxy parity port.
//!
//! Every global read and write is routed through one captured environment so
//! its identifier becomes a string literal for SharedStringPool. Frequently
//! used globals hoist only their key, preserving forward references and writes
//! made by other modules, callbacks, or the host environment.

use std::collections::{BTreeMap, HashMap, HashSet};

use luaris_ast::{parse, Transform};
use full_moon::ast::{
    Ast, FunctionBody, GenericFor, LocalAssignment, LocalFunction, NumericFor, Prefix, Stmt, Var,
};
use full_moon::node::Node;
use full_moon::tokenizer::{Token, TokenType};
use full_moon::visitors::{Visitor, VisitorMut};

use crate::namegen::{NameGen, NameGenerator};
use crate::scope::{all_identifier_texts, analyze};
use crate::util::{graft_trivia, parse_expr, parse_stmt};

const HOIST_LIMIT: usize = 100;
const SAFE_ROOT_LOCALS: usize = 190;

pub struct GlobalProxy {
    pub seed: u64,
}

#[derive(Clone, Debug)]
struct Candidate {
    name: String,
    reads: usize,
    writes: usize,
}

impl Candidate {
    fn total(&self) -> usize {
        self.reads + self.writes
    }
}

fn root_local_slots(ast: &Ast) -> usize {
    struct Counter {
        function_depth: usize,
        slots: usize,
    }
    impl Counter {
        fn add(&mut self, count: usize) {
            if self.function_depth == 0 {
                self.slots = self.slots.saturating_add(count);
            }
        }
    }
    impl Visitor for Counter {
        fn visit_function_body(&mut self, _body: &FunctionBody) {
            self.function_depth += 1;
        }

        fn visit_function_body_end(&mut self, _body: &FunctionBody) {
            self.function_depth = self.function_depth.saturating_sub(1);
        }

        fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
            self.add(assignment.names().len());
        }

        fn visit_local_function(&mut self, _function: &LocalFunction) {
            self.add(1);
        }

        fn visit_numeric_for(&mut self, _numeric_for: &NumericFor) {
            self.add(1);
        }

        fn visit_generic_for(&mut self, generic_for: &GenericFor) {
            self.add(generic_for.names().len());
        }
    }
    let mut counter = Counter {
        function_depth: 0,
        slots: 0,
    };
    Visitor::visit_ast(&mut counter, ast);
    counter.slots
}

fn parse_var(source: &str) -> Option<Var> {
    let ast = parse(&format!("{source}=nil")).ok()?;
    let Stmt::Assignment(assignment) = ast.nodes().stmts().next()? else {
        return None;
    };
    assignment.variables().iter().next().cloned()
}

fn quote_identifier(name: &str) -> String {
    // Scope analysis only records identifier tokens, so quotes/backslashes are
    // impossible. Keeping a tiny defensive escape makes the helper standalone.
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

struct Rewriter {
    reads: HashMap<usize, String>,
    writes: HashMap<usize, String>,
    attribute_temp: String,
}

impl Rewriter {
    fn replacement(&self, token_offset: usize) -> Option<&str> {
        self.writes
            .get(&token_offset)
            .or_else(|| self.reads.get(&token_offset))
            .map(String::as_str)
    }

    fn replace_var(&self, variable: Var) -> Var {
        let Var::Name(token) = &variable else {
            return variable;
        };
        let Some(source) = self.replacement(token.token().start_position().bytes()) else {
            return variable;
        };
        let replacement = parse_var(source).expect("generated global variable access must parse");
        let leading: Vec<Token> = token.leading_trivia().cloned().collect();
        let trailing: Vec<Token> = token.trailing_trivia().cloned().collect();
        graft_trivia(replacement, leading, trailing)
    }

    fn replace_prefix(&self, prefix: Prefix) -> Prefix {
        let Prefix::Name(token) = &prefix else {
            return prefix;
        };
        let Some(source) = self.reads.get(&token.token().start_position().bytes()) else {
            return prefix;
        };
        let expression =
            parse_expr(&format!("({source})")).expect("generated global prefix must parse");
        let leading: Vec<Token> = token.leading_trivia().cloned().collect();
        let trailing: Vec<Token> = token.trailing_trivia().cloned().collect();
        Prefix::Expression(Box::new(graft_trivia(expression, leading, trailing)))
    }

    fn lower_global_function(&self, statement: Stmt) -> Stmt {
        let Stmt::FunctionDeclaration(function) = &statement else {
            return statement;
        };
        if function.name().names().len() != 1 || function.name().method_name().is_some() {
            return statement;
        }
        let Some(name) = function.name().names().iter().next() else {
            return statement;
        };
        let Some(target) = self.writes.get(&name.token().start_position().bytes()) else {
            return statement;
        };

        let attributes = function
            .attributes()
            .map(ToString::to_string)
            .collect::<String>();

        let source = if attributes.is_empty() {
            format!("{target}=function{}", function.body())
        } else {
            // Function expressions cannot carry Luau attributes. A scoped local
            // declaration preserves them, then assigns the closure into ENV.
            format!(
                "do {attributes}local function {}{} {target}={} end",
                self.attribute_temp,
                function.body(),
                self.attribute_temp
            )
        };
        let replacement = parse_stmt(&source).expect("generated global declaration must parse");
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

    fn disambiguate_parenthesized_call(&self, statement: Stmt) -> Stmt {
        if !matches!(
            statement,
            Stmt::FunctionCall(_) | Stmt::Assignment(_) | Stmt::CompoundAssignment(_)
        ) || !statement
            .tokens()
            .next()
            .is_some_and(|token| token.token().to_string() == "(")
        {
            return statement;
        }
        // A parenthesized indexed write is ambiguous after a preceding call,
        // just like a parenthesized call statement: f()\n(env[key]).x=1.
        // These statements bind no locals, so an explicit do block preserves
        // scope and effects while making the boundary unambiguous.
        let replacement = parse_stmt(&format!("do {statement}\nend\n"))
            .expect("generated global statement boundary must parse");
        let leading: Vec<Token> = statement
            .tokens()
            .next()
            .map(|token| token.leading_trivia().cloned().collect())
            .unwrap_or_default();
        let mut trailing: Vec<Token> = statement
            .tokens()
            .last()
            .map(|token| token.trailing_trivia().cloned().collect())
            .unwrap_or_default();
        trailing.push(Token::new(TokenType::Whitespace {
            characters: "\n".into(),
        }));
        graft_trivia(replacement, leading, trailing)
    }
}

impl VisitorMut for Rewriter {
    fn visit_var_end(&mut self, variable: Var) -> Var {
        self.replace_var(variable)
    }

    fn visit_prefix_end(&mut self, prefix: Prefix) -> Prefix {
        self.replace_prefix(prefix)
    }

    fn visit_stmt_end(&mut self, statement: Stmt) -> Stmt {
        let statement = self.lower_global_function(statement);
        self.disambiguate_parenthesized_call(statement)
    }
}

/// Rewrite only free bindings selected by the caller. Lexical declarations,
/// member names and shadowed parameters retain their original meaning.
pub(crate) fn rewrite_free_bindings(
    ast: Ast,
    bindings: &HashMap<String, String>,
    seed: u64,
) -> Ast {
    rewrite_bindings(ast,bindings,seed,false)
}

pub(crate) fn rewrite_free_bindings_except_kernels(ast:Ast,bindings:&HashMap<String,String>,seed:u64)->Ast {
    rewrite_bindings(ast,bindings,seed,true)
}

fn rewrite_bindings(ast:Ast,bindings:&HashMap<String,String>,seed:u64,exclude_kernels:bool)->Ast {
    let ast = ast.update_positions();
    let info = analyze(&ast, seed);
    struct Kernels(Vec<(usize,usize)>);
    impl Visitor for Kernels {
        fn visit_function_body(&mut self,body:&FunctionBody) {
            if luaris_ast::provenance::is_generated_kernel(body)
                || crate::function_profiles::selected_vm(body)==Some(crate::function_profiles::FunctionVm::None) {
                if let (Some(start),Some(end))=(body.start_position(),body.end_position()) { self.0.push((start.bytes(),end.bytes())); }
            }
        }
    }
    let mut kernels=Kernels(Vec::new());
    if exclude_kernels { kernels.visit_ast(&ast); }
    let allowed=|offset:usize| !kernels.0.iter().any(|(start,end)|offset>=*start && offset<*end);
    let mut names = NameGen::new(seed, all_identifier_texts(&ast));
    Rewriter {
        reads: info
            .global_reads
            .iter()
            .filter_map(|(offset, name)| bindings.get(name).filter(|_|allowed(*offset)).map(|value| (*offset, value.clone())))
            .collect(),
        writes: info
            .global_writes
            .iter()
            .filter_map(|(offset, name)| bindings.get(name).filter(|_|allowed(*offset)).map(|value| (*offset, value.clone())))
            .collect(),
        attribute_temp: names.fresh(),
    }
    .visit_ast(ast)
}

impl Transform for GlobalProxy {
    fn name(&self) -> &'static str {
        "global_proxy"
    }

    fn apply(&self, ast: Ast) -> Ast {
        // The VM's selective environment capability resolves the current
        // function on each access. Capturing this chunk's table first would
        // defeat function-object setfenv, including changes during a call.
        if crate::dynamic_environment::requested(&ast) { return ast; }
        self.apply_with_outer_bindings(ast, &HashSet::new())
    }
}

impl GlobalProxy {
    /// A detached function-body fragment cannot resolve its parameters and
    /// captured outer locals. Its owner supplies those lexical names here.
    pub(crate) fn apply_with_outer_bindings(&self, ast: Ast, outer: &HashSet<String>) -> Ast {
        // Previous passes can splice separately parsed fragments whose token
        // positions overlap. Normalization restores one unique offset space.
        let normalized = ast.update_positions();
        let mut info = analyze(&normalized, self.seed);
        info.global_reads.retain(|_, name| !outer.contains(name));
        info.global_writes.retain(|_, name| !outer.contains(name));

        let mut tallies: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for name in info
            .global_reads
            .values()
            .filter(|name| name.as_str() != "_ENV")
        {
            tallies.entry(name.clone()).or_default().0 += 1;
        }
        for name in info
            .global_writes
            .values()
            .filter(|name| name.as_str() != "_ENV")
        {
            tallies.entry(name.clone()).or_default().1 += 1;
        }
        if tallies.is_empty() {
            return normalized;
        }

        let mut candidates: Vec<Candidate> = tallies
            .iter()
            .map(|(name, (reads, writes))| Candidate {
                name: name.clone(),
                reads: *reads,
                writes: *writes,
            })
            .collect();
        candidates.sort_by(|left, right| {
            right
                .total()
                .cmp(&left.total())
                .then_with(|| left.name.cmp(&right.name))
        });

        let mut names = NameGen::with_style(
            self.seed ^ 0x6106_9e11,
            all_identifier_texts(&normalized),
            NameGenerator::MangledShuffled,
        );
        let environment = names.fresh();
        let attribute_temp = names.fresh();
        let available = SAFE_ROOT_LOCALS
            .saturating_sub(root_local_slots(&normalized))
            .saturating_sub(1)
            .min(HOIST_LIMIT);
        let mut keys = BTreeMap::new();
        for candidate in candidates.into_iter().take(available) {
            // Even one source access may run on every callback invocation.
            // Hoist its immutable key within the root local budget.
            // No writes in this chunk does not make a global immutable:
            // require(), callbacks and yielded host work can initialize or
            // replace it after the prologue. Cache the key, never the value.
            keys.insert(candidate.name, names.fresh());
        }

        let key_source = |name: &str| {
            keys.get(name)
                .cloned()
                .unwrap_or_else(|| quote_identifier(name))
        };
        let read_source = |name: &str| format!("{environment}[{}]", key_source(name));
        let write_source = |name: &str| format!("{environment}[{}]", key_source(name));

        let reads: HashMap<usize, String> = info
            .global_reads
            .iter()
            .filter(|(_, name)| name.as_str() != "_ENV")
            .map(|(position, name)| (*position, read_source(name)))
            .collect();
        let writes: HashMap<usize, String> = info
            .global_writes
            .iter()
            .filter(|(_, name)| name.as_str() != "_ENV")
            .map(|(position, name)| (*position, write_source(name)))
            .collect();
        let rewritten = VisitorMut::visit_ast(
            &mut Rewriter {
                reads,
                writes,
                attribute_temp,
            },
            normalized,
        );

        let lexical = luaris_ast::provenance::uses_lexical_environment();
        let source_environment = if lexical { "(function() return _ENV end)()" }
            else { crate::util::SHARED_ENVIRONMENT_EXPR };
        let mut prologue = vec![format!("local {environment}={source_environment}")];
        for (name, local) in &keys {
            prologue.push(format!("local {local}={}", quote_identifier(name)));
        }
        let source = format!("{}\n", prologue.join("\n"));
        let source = if lexical {
            let prelude = luaris_ast::provenance::mark_generated_kernels(
                parse(&source).expect("owned global environment prelude"),
            );
            luaris_ast::print(&prelude)
        } else { source };
        crate::util::prepend_chunk_prelude(rewritten, &source).update_positions()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::print;

    #[test]
    fn owned_proxy_preludes_match_concatenation_for_writes_attributes_and_eof() {
        let prelude="local __environment=getgenv and getgenv() or getfenv and getfenv() or _ENV or _G\nlocal __key=\"counter\"\n";
        for source in [
            "local captured=3; counter=counter+captured; return counter -- eof",
            "@native function object:run(delta:number) self.value+=delta return self.value end\nreturn object:run(2)\n",
            "-- source header\nlocal function outer(value) return function() counter=counter+value return counter end end; return outer(3) -- tail\n",
        ] {
            let _scope=luaris_ast::source_map::Scope::enter(source);
            let ast=luaris_ast::source_map::mark_original(parse(source).unwrap());
            let expected=parse(&format!("{prelude}{}",print(&ast))).unwrap();
            let actual=crate::util::prepend_chunk_prelude(ast,prelude).update_positions();
            assert_eq!(print(&actual),print(&expected));
            assert_eq!(actual.eof().to_string(),expected.eof().to_string());
            struct Origins(Vec<Option<usize>>);
            impl Visitor for Origins {fn visit_function_body(&mut self,body:&FunctionBody){self.0.push(luaris_ast::source_map::line(body));}}
            let origins=|ast:&Ast|{let mut visitor=Origins(Vec::new());visitor.visit_ast(ast);visitor.0};
            assert_eq!(origins(&actual),origins(&expected));
            let proxy=GlobalProxy{seed:73};
            let original=parse(source).unwrap();
            let normalized=parse(&print(&original)).unwrap();
            let expected=proxy.apply_with_outer_bindings(normalized,&HashSet::new());
            let actual=proxy.apply_with_outer_bindings(original,&HashSet::new());
            assert_eq!(print(&actual),print(&expected));
        }
    }

    #[test]
    fn owned_capture_offsets_match_reparse_for_grafted_scopes_and_origins() {
        struct Grafted;
        impl VisitorMut for Grafted {
            fn visit_token_reference(&mut self,node:full_moon::tokenizer::TokenReference)->full_moon::tokenizer::TokenReference {
                full_moon::tokenizer::TokenReference::new(node.leading_trivia().cloned().collect(),Token::new(node.token_type().clone()),node.trailing_trivia().cloned().collect())
            }
        }
        let bindings=HashMap::from([("counter".to_owned(),"captures[1][1]".to_owned()),("worker".to_owned(),"captures[2][1]".to_owned()),("missing".to_owned(),"captures[3][1]".to_owned())]);
        for source in [
            "local captured=2\nfunction worker(value:number): number return counter+value+captured end\ncounter=worker(3) return counter -- eof",
            "local counter=4 local function outer(self) return function(counter:number) return self.value+counter+missing end end return outer({value=7})\n",
            "local object={} function object:run() return self.value+counter end return object\n",
            "local function native(--[[!luaris:function:vm:none]]x) return missing+x end\nreturn missing,native(3)\n",
        ] {
            let _scope=luaris_ast::source_map::Scope::enter(source);
            let original=luaris_ast::source_map::mark_original(parse(source).unwrap());
            for ast in [original.clone(),Grafted.visit_ast(original)] {for exclude in [false,true] {
                let expected=rewrite_bindings(parse(&print(&ast)).unwrap(),&bindings,73,exclude);
                let actual=rewrite_bindings(ast.clone(),&bindings,73,exclude);
                assert_eq!(print(&actual),print(&expected));
                struct Origins(Vec<Option<usize>>);
                impl Visitor for Origins {fn visit_function_body(&mut self,body:&FunctionBody){self.0.push(luaris_ast::source_map::line(body));}}
                let origins=|ast:&Ast|{let mut visitor=Origins(Vec::new());visitor.visit_ast(ast);visitor.0};
                assert_eq!(origins(&actual),origins(&expected));
            }}
        }
    }

    fn proxy(source: &str) -> String {
        print(&GlobalProxy { seed: 4 }.apply(parse(source).unwrap()))
    }

    #[test]
    fn repeated_read_only_globals_keep_poolable_keys_not_value_snapshots() {
        let output = proxy("print(math.floor(1.5))\nprint(math.floor(2.5))\n");
        assert!(output.contains("\"print\""), "{output}");
        assert!(output.contains("\"math\""), "{output}");
        assert!(
            !output.contains("[\"print\"]"),
            "value snapshot survived: {output}"
        );
        assert!(
            !output.contains("[\"math\"]"),
            "value snapshot survived: {output}"
        );
        assert!(
            !output.contains("=print"),
            "plaintext global capture leaked: {output}"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn written_globals_stay_live_through_environment() {
        let output = proxy("counter = 0\ncounter += 1\nprint(counter)\n");
        assert!(
            !output.contains("counter ="),
            "bare write survived: {output}"
        );
        assert!(
            output.contains("\"counter\""),
            "missing poolable key: {output}"
        );
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn lowers_bare_global_function_declarations() {
        let output = proxy("function greet(name) return print(name) end\nreturn greet('x')\n");
        assert!(
            !output.contains("function greet"),
            "global declaration leaked: {output}"
        );
        assert!(
            output.contains("\"greet\""),
            "missing poolable function key: {output}"
        );
        assert!(parse(&output).is_ok(), "{output}");
    }

    #[test]
    fn leaves_language_environment_upvalue_untouched() {
        let output = proxy("local e = _ENV\nreturn e\n");
        assert_eq!(output, "local e = _ENV\nreturn e\n");
    }

    #[test]
    fn statement_level_dynamic_global_calls_have_an_unambiguous_boundary() {
        let output = proxy("local value = 7\nprint(value)\nprint(value + 1)\nprint(value + 2)\n");
        assert!(
            output.contains("do ("),
            "dynamic call needs a scoped boundary: {output}"
        );
        assert!(output.contains("\"print\""));
        assert_eq!(
            output.matches("do (").count(),
            3,
            "every dynamic statement call needs its own boundary: {output}"
        );
        assert!(
            !output.contains("enddo"),
            "adjacent generated blocks fused: {output}"
        );
        assert!(parse(&output).is_ok(), "{output}");
    }
}
