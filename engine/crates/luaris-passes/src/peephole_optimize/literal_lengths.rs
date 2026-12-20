//! PRE-only scalar proof. Do not materialize protected strings merely to take
//! the byte length of an unchanged, uncaptured lexical string literal.
use super::*;
use full_moon::ast::{FunctionBody, GenericFor, LocalAssignment, NumericFor, UnOp, Var};
use full_moon::tokenizer::{TokenReference, TokenType};
use full_moon::visitors::Visitor;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq)]
enum Scalar {
    Number,
    String,
    Other,
}
fn bare(expression: &Expression) -> &Expression {
    if let Expression::Parentheses { expression, .. } = expression {
        bare(expression)
    } else {
        expression
    }
}
fn binding<'a>(name: &TokenReference, scope: &'a HashMap<usize, String>) -> Option<&'a String> {
    scope.get(&name.token().start_position().bytes())
}
fn scalar(
    expression: &Expression,
    scope: &HashMap<usize, String>,
    known: &HashMap<String, Scalar>,
) -> Option<Scalar> {
    scalar_bounded(expression, scope, known, &mut 128)
}
fn scalar_bounded(
    expression: &Expression,
    scope: &HashMap<usize, String>,
    known: &HashMap<String, Scalar>,
    budget: &mut usize,
) -> Option<Scalar> {
    if *budget == 0 {
        return None;
    }
    *budget -= 1;
    // Parentheses must consume the same budget; constant() deliberately peels
    // them recursively and would otherwise bypass the bound.
    if let Expression::Parentheses { expression, .. } = expression {
        return scalar_bounded(expression, scope, known, budget);
    }
    if let Some(value) = constant(expression) {
        return Some(match value {
            Constant::Number { .. } => Scalar::Number,
            Constant::String(_) => Scalar::String,
            _ => Scalar::Other,
        });
    }
    match expression {
        Expression::Var(Var::Name(name)) => known.get(binding(name, scope)?).copied(),
        Expression::UnaryOperator { unop, expression } => match unop {
            UnOp::Hash(_)
                if scalar_bounded(expression, scope, known, budget) == Some(Scalar::String) =>
            {
                Some(Scalar::Number)
            }
            UnOp::Minus(_)
                if scalar_bounded(expression, scope, known, budget) == Some(Scalar::Number) =>
            {
                Some(Scalar::Number)
            }
            UnOp::Not(_) => Some(Scalar::Other),
            _ => None,
        },
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let (left, right) = (
                scalar_bounded(lhs, scope, known, budget)?,
                scalar_bounded(rhs, scope, known, budget)?,
            );
            match binop {
                BinOp::Plus(_)
                | BinOp::Minus(_)
                | BinOp::Star(_)
                | BinOp::Slash(_)
                | BinOp::Percent(_)
                | BinOp::Caret(_)
                    if left == Scalar::Number && right == Scalar::Number =>
                {
                    Some(Scalar::Number)
                }
                BinOp::TwoDots(_)
                    if matches!(left, Scalar::Number | Scalar::String)
                        && matches!(right, Scalar::Number | Scalar::String) =>
                {
                    Some(Scalar::String)
                }
                BinOp::TwoEqual(_) | BinOp::TildeEqual(_) | BinOp::And(_) | BinOp::Or(_) => {
                    Some(Scalar::Other)
                }
                BinOp::LessThan(_)
                | BinOp::LessThanEqual(_)
                | BinOp::GreaterThan(_)
                | BinOp::GreaterThanEqual(_)
                    if left == right && matches!(left, Scalar::Number | Scalar::String) =>
                {
                    Some(Scalar::Other)
                }
                _ => None,
            }
        }
        _ => None,
    }
}
#[derive(Clone)]
struct Candidate {
    offset: usize,
    owner: usize,
    length: usize,
    keep_declaration: bool,
}
fn owner(stack: &[usize]) -> usize {
    stack.last().copied().unwrap_or(0)
}
fn body_id(body: &FunctionBody) -> usize {
    body.start_position()
        .expect("parsed function position")
        .bytes()
}

pub(super) fn apply(ast: Ast) -> Ast {
    // Grafted nodes may share offsets. Analyze/rewrite the same positioned CST,
    // preserving authenticated source-map trivia without printing or reparsing.
    let ast = ast.update_positions();
    let scope = crate::scope::resolve(&ast, 0);
    struct Collect<'a> {
        scope: &'a HashMap<usize, String>,
        stack: Vec<usize>,
        known: HashMap<String, Scalar>,
        owners: HashMap<String, usize>,
        candidates: HashMap<String, Candidate>,
    }
    impl Visitor for Collect<'_> {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.stack.push(body_id(body));
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            self.stack.pop();
        }
        fn visit_numeric_for(&mut self, statement: &NumericFor) {
            if let Some(key) = binding(statement.index_variable(), self.scope) {
                self.known.insert(key.clone(), Scalar::Number);
                self.owners.insert(key.clone(), owner(&self.stack));
            }
        }
        fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
            if assignment.names().len() != 1 || assignment.expressions().len() != 1 {
                return;
            }
            let name = assignment.names().iter().next().unwrap();
            if name.token().to_string() == "_ENV" {
                return;
            }
            let Some(key) = binding(name, self.scope) else {
                return;
            };
            let value = assignment.expressions().iter().next().unwrap();
            let Some(value) = constant(value) else {
                return;
            };
            self.known.insert(
                key.clone(),
                match &value {
                    Constant::Number { .. } => Scalar::Number,
                    Constant::String(_) => Scalar::String,
                    _ => Scalar::Other,
                },
            );
            self.owners.insert(key.clone(), owner(&self.stack));
            if let Constant::String(value) = value {
                // Root policy can be attached to the first declaration rather
                // than a function signature. Retain its carrier statement.
                let keep_declaration=assignment.tokens().any(|token|token.leading_trivia().chain(token.trailing_trivia()).any(|trivia|matches!(trivia.token_type(),TokenType::MultiLineComment{comment,..} if comment.starts_with("!luaris:root:"))));
                self.candidates.insert(
                    key.clone(),
                    Candidate {
                        offset: name.token().start_position().bytes(),
                        owner: owner(&self.stack),
                        length: value.len(),
                        keep_declaration,
                    },
                );
            }
        }
    }
    let mut collect = Collect {
        scope: &scope,
        stack: Vec::new(),
        known: HashMap::new(),
        owners: HashMap::new(),
        candidates: HashMap::new(),
    };
    collect.visit_ast(&ast);
    if collect.candidates.is_empty() {
        return ast;
    }
    struct Proof<'a> {
        scope: &'a HashMap<usize, String>,
        known: &'a HashMap<String, Scalar>,
        owners: &'a HashMap<String, usize>,
        candidates: &'a HashMap<String, Candidate>,
        stack: Vec<usize>,
        unsafe_owners: HashSet<usize>,
        written: HashSet<String>,
        captured: HashSet<String>,
        lengths: HashMap<usize, (usize, String)>,
    }
    impl Proof<'_> {
        fn unsafe_owner(&mut self) {
            self.unsafe_owners.insert(owner(&self.stack));
        }
        fn write(&mut self, var: &Var, value: Option<&Expression>) {
            let Var::Name(name) = var else {
                self.unsafe_owner();
                return;
            };
            let Some(key) = binding(name, self.scope) else {
                self.unsafe_owner();
                return;
            };
            self.written.insert(key.clone());
            if self.known.get(key).is_some_and(|kind| {
                value.and_then(|value| scalar(value, self.scope, self.known)) != Some(*kind)
            }) {
                self.unsafe_owner();
            }
        }
    }
    impl Visitor for Proof<'_> {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            self.stack.push(body_id(body));
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            self.stack.pop();
        }
        fn visit_identifier(&mut self, token: &Token) {
            if let Some(key) = self.scope.get(&token.start_position().bytes()) {
                if self
                    .candidates
                    .get(key)
                    .is_some_and(|candidate| candidate.owner != owner(&self.stack))
                {
                    self.captured.insert(key.clone());
                }
                // A scalar fact belonging to another activation can be stale
                // after that binding is reassigned outside this function.
                if self
                    .owners
                    .get(key)
                    .is_some_and(|binding_owner| *binding_owner != owner(&self.stack))
                {
                    self.unsafe_owner();
                }
            }
        }
        fn visit_function_call(&mut self, _: &full_moon::ast::FunctionCall) {
            self.unsafe_owner();
        }
        fn visit_generic_for(&mut self, _: &GenericFor) {
            self.unsafe_owner();
        }
        fn visit_function_declaration(&mut self, statement: &full_moon::ast::FunctionDeclaration) {
            self.unsafe_owner();
            if let Some(name) = statement.name().names().iter().next() {
                if let Some(key) = binding(name, self.scope) {
                    self.written.insert(key.clone());
                }
            }
        }
        fn visit_expression(&mut self, expression: &Expression) {
            match expression {
                Expression::Number(_)
                | Expression::String(_)
                | Expression::Symbol(_)
                | Expression::Parentheses { .. }
                | Expression::TableConstructor(_) => {}
                Expression::Var(Var::Name(name)) if binding(name, self.scope).is_some() => {}
                Expression::BinaryOperator { .. } | Expression::UnaryOperator { .. }
                    if scalar(expression, self.scope, self.known).is_some() => {}
                // Includes interpolated strings (__tostring), indexes, calls,
                // closures and unfamiliar dialect-specific expression forms.
                _ => self.unsafe_owner(),
            }
            if let Expression::UnaryOperator {
                unop: UnOp::Hash(token),
                expression,
            } = expression
            {
                if let Expression::Var(Var::Name(name)) = bare(expression) {
                    if let Some(key) =
                        binding(name, self.scope).filter(|key| self.candidates.contains_key(*key))
                    {
                        self.lengths.insert(
                            token.token().start_position().bytes(),
                            (name.token().start_position().bytes(), key.clone()),
                        );
                    }
                }
            }
        }
        fn visit_assignment(&mut self, assignment: &full_moon::ast::Assignment) {
            for (index, var) in assignment.variables().iter().enumerate() {
                self.write(var, assignment.expressions().iter().nth(index));
            }
        }
        fn visit_stmt(&mut self, statement: &Stmt) {
            if let Stmt::CompoundAssignment(assignment) = statement {
                // Keep all compound-assignment semantics outside this bounded
                // scalar proof, including concatenation changing a number's type.
                self.unsafe_owner();
                if let Var::Name(name) = assignment.lhs() {
                    if let Some(key) = binding(name, self.scope) {
                        self.written.insert(key.clone());
                    }
                }
            }
        }
    }
    let mut proof = Proof {
        scope: &scope,
        known: &collect.known,
        owners: &collect.owners,
        candidates: &collect.candidates,
        stack: Vec::new(),
        unsafe_owners: HashSet::new(),
        written: HashSet::new(),
        captured: HashSet::new(),
        lengths: HashMap::new(),
    };
    proof.visit_ast(&ast);
    let eligible = collect
        .candidates
        .iter()
        .filter(|(key, candidate)| {
            !proof.written.contains(*key)
                && !proof.captured.contains(*key)
                && !proof.unsafe_owners.contains(&candidate.owner)
        })
        .map(|(key, _)| key.clone())
        .collect::<HashSet<_>>();
    let replacements = proof
        .lengths
        .iter()
        .filter(|(_, (_, key))| eligible.contains(key))
        .map(|(offset, (_, key))| (*offset, collect.candidates[key].length))
        .collect::<HashMap<_, _>>();
    if replacements.is_empty() {
        return ast;
    }
    let folded_refs = proof
        .lengths
        .values()
        .filter(|(_, key)| eligible.contains(key))
        .map(|(offset, _)| *offset)
        .collect::<HashSet<_>>();
    // One reference scan rather than a full scan per candidate. Large source
    // files can contain thousands of independent literal bindings.
    let blocked = scope
        .iter()
        .filter_map(|(offset, key)| {
            let candidate = collect.candidates.get(key)?;
            (eligible.contains(key) && *offset != candidate.offset && !folded_refs.contains(offset))
                .then(|| key.clone())
        })
        .collect::<HashSet<_>>();
    let removable = eligible
        .iter()
        .filter(|key| !collect.candidates[*key].keep_declaration && !blocked.contains(*key))
        .map(|key| collect.candidates[key].offset)
        .collect::<HashSet<_>>();
    struct Rewrite {
        replacements: HashMap<usize, usize>,
        removable: HashSet<usize>,
    }
    impl VisitorMut for Rewrite {
        fn visit_expression_end(&mut self, expression: Expression) -> Expression {
            let Expression::UnaryOperator {
                unop: UnOp::Hash(token),
                ..
            } = &expression
            else {
                return expression;
            };
            let offset = token.token().start_position().bytes();
            let Some(length) = self.replacements.get(&offset) else {
                return expression;
            };
            let (leading, original_trailing) = crate::util::source_trivia(&expression);
            // Keep the source-map marker carried by the original # token and
            // the operand's lexical closing trivia (including parentheses).
            // A separator prevents #label..suffix becoming numeric token 3...
            let trailing = std::iter::once(Token::new(TokenType::spaces(1)))
                .chain(token.trailing_trivia().cloned())
                .chain(original_trailing)
                .collect();
            graft_trivia(parse_expr(&length.to_string()).unwrap(), leading, trailing)
        }
        fn visit_stmt_end(&mut self, statement: Stmt) -> Stmt {
            if let Stmt::LocalAssignment(assignment) = &statement {
                if assignment.names().iter().next().is_some_and(|name| {
                    self.removable
                        .contains(&name.token().start_position().bytes())
                }) {
                    return Stmt::Do(Do::new());
                }
            }
            statement
        }
    }
    Rewrite {
        replacements,
        removable,
    }
    .visit_ast(ast)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn run(source: &str, lua51: bool) -> String {
        let path = std::env::temp_dir().join(format!(
            "literal-lengths-{}-{}.lua",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, source).unwrap();
        let executable = if lua51 {
            std::env::var("LUARIS_LUA51").unwrap_or_else(|_| {
                if cfg!(windows) {
                    "lua5.1.exe"
                } else {
                    "lua5.1"
                }
                .into()
            })
        } else {
            std::env::var("LUARIS_LUAU_BIN")
                .or_else(|_| std::env::var("LUAU_BIN"))
                .unwrap_or_else(|_| if cfg!(windows) { "luau.exe" } else { "luau" }.into())
        };
        let output = Command::new(executable)
            .arg(&path)
            .output()
            .expect("real Lua runtime required for literal-length contract tests");
        let _ = fs::remove_file(&path);
        assert!(
            output.status.success(),
            "{}\n{source}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .replace("\r\n", "\n")
    }
    fn run_luau(source: &str) -> String {
        run(source, false)
    }
    fn run_lua51(source: &str) -> String {
        run(source, true)
    }
    fn optimize(source: &str) -> String {
        print(&super::super::PeepholeOptimize::PRE.apply(parse(source).unwrap()))
    }
    fn parity(source: &str) {
        let output = optimize(source);
        assert_eq!(run_luau(&output), run_luau(source));
        assert_eq!(run_lua51(&output), run_lua51(source));
    }
    #[test]
    fn folds_uncaptured_scalar_loop_lengths_and_removes_only_dead_literal_bindings() {
        let source="local function work(n) local label='protected configuration' local sum=0 for j=1,n do sum=sum+j+#label end return sum end print(work(2),work(9))";
        let output = optimize(source);
        assert!(!output.contains("label"), "{output}");
        assert!(output.contains("23"));
        parity(source);
        let partial="local function work(n) local label='xyz' local sum=0 for j=1,n do sum=sum+j+#label end return sum,label end print(work(3))";
        let output = optimize(partial);
        assert!(output.contains("local label='xyz'"));
        assert!(!output.contains("#label"));
        parity(partial);
        for expression in [
            "#label+1",
            "#label*2",
            "(#label+1)*2",
            "#label==3",
            "(#label..'!')=='3!'",
            "#label+#label",
            "#(label)",
        ] {
            let source = format!(
                "local function work() local label='abc' return {expression} end print(work())"
            );
            assert!(!optimize(&source).contains("#label"));
            parity(&source);
        }
    }
    #[test]
    fn preserves_rebindings_captured_writes_and_implicit_loop_bindings() {
        for source in [
            "local function work() local label='abc' label='other' return #label end print(work())",
            "local function work() local label='abc' local function change() label='other' end change() return #label end print(work())",
            "local label='abc' local function work() return #label end label='other' print(work())",
            "local function work() local label='abc' local child=function()return #label end return child() end print(work())",
            "local function work() local label='abc' function label()return 1 end return #label end local ok,e=pcall(work) print(ok,type(e))",
        ] {let output=optimize(source);assert!(output.contains("#label"),"unsafe rewrite: {output}");parity(source);}
        let source="local function work(n) local label='abc' local sum=0 for label=1,n do sum=sum+label end for j=1,n do sum=sum+j+#label end return sum end print(work(3))";
        let output = optimize(source);
        assert!(!output.contains("#label"));
        parity(source);
        let source="local function work(n) local label='abc' local sum=0 for _,label in ipairs({'a','bb'}) do sum=sum+#label end return sum+#label end print(work(3))";
        assert!(optimize(source).contains("#label"));
        parity(source);
    }
    #[test]
    fn rejects_calls_aliases_globals_members_and_unproven_metamethod_operands() {
        for source in [
            "local function work(host) local label='abc' local x=host() return #label end print(work(function()return 1 end))",
            "local function work(value) local label='abc' local x=value+1 return #label end print(work(2))",
            "local function work(value) local label='abc' local x=value.field return #label end print(work({field=2}))",
            "local function work() local label='abc' local x=external return #label end print(work())",
            "local x=1 local function work() local label='abc' local y=x+1 return #label end x=2 print(work())",
            "local function work(host) local label='abc' local alias=host local x=alias() return #label end print(work(function()return 1 end))",
        ] {assert!(optimize(source).contains("#label"));parity(source);}
        let globals="label='global' local object={label='member'} local function work() local label='abc' local sum=0 for i=1,2 do sum=sum+#label end return sum end print(#label,#object.label,work())";
        let output = optimize(globals);
        assert!(output.contains("#label") && output.contains("#object.label"));
        parity(globals);
        let native_debug="local function work(host) local label='abc' host() return #label end local function host() for i=1,20 do local name=debug.getlocal(2,i) if name=='label' then debug.setlocal(2,i,'changed') return end end error('local absent') end print(work(host))";
        let output = optimize(native_debug);
        assert!(output.contains("#label"));
        assert_eq!(run_lua51(&output), "7\n");
    }
    #[test]
    fn uses_utf8_byte_counts_and_leaves_unsupported_literals_and_assertions_unchanged() {
        for (literal, count) in [("''", 0), ("'a'", 1), ("'é🙂'", 6), ("('abc')", 3)] {
            let source = format!(
                "local function work() local label={literal} return #label end print(work())"
            );
            let output = optimize(&source);
            assert!(!output.contains("label"), "{output}");
            assert_eq!(run_luau(&output), format!("{count}\n"));
            parity(&source);
        }
        for literal in ["'a\\nb'", "'\\097bc'", "[[abc]]", "[=[abc]=]"] {
            let source = format!(
                "local function work() local label={literal} return #label end print(work())"
            );
            assert!(optimize(&source).contains("#label"));
            parity(&source);
        }
        let typed =
            "local function work() local label='abc' return #(label::string) end print(work())";
        let output = optimize(typed);
        assert!(output.contains("label"));
        assert_eq!(run_luau(&output), "3\n");
        let interpolated="local function work(value) local label='abc' local x=`{value}` return #label end print(work(2))";
        let output = optimize(interpolated);
        assert!(output.contains("#label"));
        assert_eq!(run_luau(&output), "3\n");
    }
    #[test]
    fn preserves_escaping_string_reads_and_shadowed_or_multi_initializer_bindings() {
        for source in [
            "local function work() local label='abc' return #label,label end print(work())",
            "local function work() local label,other='abc',7 return #label,other end print(work())",
            "local function work() local label='abc' do local label='longer' local n=#label end return #label end print(work())",
        ] {parity(source);}
        let source =
            "local function work() local label='abc' return #label,label end print(work())";
        let output = optimize(source);
        assert!(output.contains("local label='abc'") && !output.contains("#label"));
    }
    #[test]
    fn preserves_interleaved_closure_calls_and_post_number_shapes() {
        let source="local function make() return function(n) local label='abc' local sum=0 for i=1,n do sum=sum+i+#label end return sum end end local f=make() local co=coroutine.create(function()coroutine.yield(f(2)) return f(3)end) print(f(4),coroutine.resume(co)) print(coroutine.resume(co))";
        assert!(!optimize(source).contains("label"));
        parity(source);
        let source = "local function work()local label='abc' return #label end";
        let output = print(&super::super::PeepholeOptimize::POST.apply(parse(source).unwrap()));
        assert!(output.contains("#label"));
        let compound="local function work()local label='abc' local sum=1 sum..=2 return #label end print(work())";
        assert!(optimize(compound).contains("#label"));
        assert_eq!(run_luau(&optimize(compound)), "3\n");
    }
    #[test]
    fn retains_root_vm_preset_and_error_policy_carrier_trivia() {
        for marker in [
            "!luaris:root:vm:quartz",
            "!luaris:root:vm:none",
            "!luaris:root:preset:max",
            "!luaris:root:errors:false",
            "!luaris:root:errors:true",
        ] {
            let source = format!("--[[{marker}]]\nlocal label='abc'\nreturn #label");
            let output = optimize(&source);
            assert!(
                output.contains(marker)
                    && output.contains("local label='abc'")
                    && !output.contains("#label"),
                "{output}"
            );
            assert_eq!(
                run_luau(&format!("local function work() {output} end print(work())")),
                "3\n"
            );
        }
    }
    #[test]
    fn many_distinct_bindings_keep_only_real_unfolded_references() {
        let mut source = "local functions={}\n".to_owned();
        for index in 0..600 {
            let change = if index % 5 == 0 {
                "label='changed' "
            } else {
                ""
            };
            let extra = if index % 3 == 0 { ",label" } else { "" };
            source.push_str(&format!("functions[{}]=function(n) local label='xyz' {change}local sum=0 for i=1,n do sum=sum+i+#label end return sum{extra} end\n",index+1));
        }
        source.push_str(
            "local total=0 for i=1,#functions do total=total+functions[i](2) end print(total)\n",
        );
        let output = optimize(&source);
        assert_eq!(output.matches("local label=").count(), 280);
        assert_eq!(output.matches("#label").count(), 120);
        for lua51 in [false, true] {
            assert_eq!(run(&output, lua51), run(&source, lua51));
        }
    }
    #[test]
    fn long_scalar_proofs_decline_without_unbounded_subtree_rescans() {
        let chain = std::iter::repeat_n("1", 600).collect::<Vec<_>>().join("+");
        let source = format!(
            "local function work() local label='abc' return {chain}+#label end print(work())"
        );
        let output = optimize(&source);
        assert!(output.contains("#label"), "over-budget proof must decline");
        for lua51 in [false, true] {
            assert_eq!(run(&output, lua51), run(&source, lua51));
        }
    }
}
