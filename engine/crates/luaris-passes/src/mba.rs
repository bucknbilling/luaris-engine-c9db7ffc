//! Mixed Boolean Arithmetic parity port.
//!
//! Eligible constants are encoded with three addition identities and two
//! independent zero identities. All four bit32 methods are captured through
//! seeded local aliases, and loop-invariant expressions are hoisted with the
//! same 100-local safety ceiling as the legacy engine.

use std::collections::HashMap;

use full_moon::ast::{
    Ast, Expression, FunctionBody, GenericFor, LocalAssignment, LocalFunction, NumericFor,
    Parameter, Repeat, Stmt, TableConstructor, While,
};
use full_moon::tokenizer::Token;
use full_moon::visitors::{Visitor, VisitorMut};
use luaris_ast::Transform;

use crate::namegen::{NameGen, NameGenerator};
use crate::numbers::{internal_number_marker, is_internal_number, parse_unsigned_integer};
use crate::rng::Rng;
use crate::scope::all_identifier_texts;
use crate::util::{graft_trivia, parse_expr, parse_stmt};

const MAX_VALUE: u64 = 0x3fff_ffff;
const HOIST_SCOPE_LIMIT: usize = 100;
const ROOT_KEY: usize = usize::MAX;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MbaConfig {
    pub threshold: f64,
}

impl Default for MbaConfig {
    fn default() -> Self {
        Self { threshold: 0.35 }
    }
}

impl MbaConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.threshold.is_finite() && (0.0..=1.0).contains(&self.threshold) {
            Ok(())
        } else {
            Err("threshold must be a finite number between 0 and 1".to_owned())
        }
    }
}

pub struct Mba {
    pub seed: u64,
}

pub struct MbaConfigured {
    pub seed: u64,
    pub config: MbaConfig,
}

impl Transform for Mba {
    fn name(&self) -> &'static str {
        "mba"
    }

    fn apply(&self, ast: Ast) -> Ast {
        apply_mba(ast, self.seed, MbaConfig::default())
    }
}

impl Transform for MbaConfigured {
    fn name(&self) -> &'static str {
        "mba"
    }

    fn apply(&self, ast: Ast) -> Ast {
        debug_assert!(self.config.validate().is_ok());
        apply_mba(ast, self.seed, self.config)
    }
}

fn body_key(body: &FunctionBody) -> usize {
    body.parameters_parentheses()
        .tokens()
        .0
        .token()
        .start_position()
        .bytes()
}

fn count_local_slots(ast: &Ast) -> HashMap<usize, usize> {
    struct Counter {
        stack: Vec<usize>,
        counts: HashMap<usize, usize>,
    }
    impl Counter {
        fn add(&mut self, count: usize) {
            if let Some(current) = self.stack.last_mut() {
                *current = current.saturating_add(count);
            }
        }
    }
    impl Visitor for Counter {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            let parameters = body
                .parameters()
                .iter()
                .filter(|parameter| matches!(parameter, Parameter::Name(_)))
                .count();
            self.stack.push(parameters);
        }

        fn visit_function_body_end(&mut self, body: &FunctionBody) {
            self.counts
                .insert(body_key(body), self.stack.pop().unwrap_or_default());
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
        stack: vec![0],
        counts: HashMap::new(),
    };
    Visitor::visit_ast(&mut counter, ast);
    counter
        .counts
        .insert(ROOT_KEY, counter.stack.pop().unwrap_or_default());
    counter.counts
}

fn chance(rng: &mut Rng, probability: f64) -> bool {
    if probability <= 0.0 {
        return false;
    }
    if probability >= 1.0 {
        return true;
    }
    (rng.next() as f64) / (u64::MAX as f64) < probability
}

fn internal(value: u64) -> Option<Expression> {
    parse_expr(&format!("{value}--[[{}]]", internal_number_marker()))
}

struct Aliases {
    bit32: String,
    bxor: String,
    band: String,
    bor: String,
    bnot: String,
    fallback_op: String,
    left: String,
    right: String,
    mode: String,
    result: String,
    power: String,
    index: String,
    left_bit: String,
    right_bit: String,
    take: String,
}

fn parse_helper_statement(source: &str) -> Option<Stmt> {
    // This AST contains only the compiler's portable bit library. Never mark
    // the customer AST: its arithmetic and functions keep ordinary lowering.
    let ast = luaris_ast::provenance::mark_generated_kernels(luaris_ast::parse(source).ok()?);
    let statement = ast.nodes().stmts().next().cloned();
    statement
}

impl Aliases {
    fn declarations(&self) -> Option<Vec<Stmt>> {
        Some(vec![
            parse_stmt(&format!("local {}=bit32\n", self.bit32))?,
            parse_helper_statement(&format!(
                "if not {bit} then local {op}=function({left},{right},{mode}) local {result},{power}=0,1 for {index}=1,32 do local {left_bit}={left}%2 local {right_bit}={right}%2 local {take}=({mode}==1 and {left_bit}~={right_bit}) or ({mode}==2 and {left_bit}==1 and {right_bit}==1) or ({mode}==3 and ({left_bit}==1 or {right_bit}==1)) if {take} then {result}={result}+{power} end {left}=({left}-{left_bit})/2 {right}=({right}-{right_bit})/2 {power}={power}*2 end return {result} end {bit}={{bxor=function({left},{right}) return {op}({left},{right},1) end,band=function({left},{right}) return {op}({left},{right},2) end,bor=function({left},{right}) return {op}({left},{right},3) end,bnot=function({left}) return 4294967295-{left} end}} end\n",
                bit = self.bit32,
                op = self.fallback_op,
                left = self.left,
                right = self.right,
                mode = self.mode,
                result = self.result,
                power = self.power,
                index = self.index,
                left_bit = self.left_bit,
                right_bit = self.right_bit,
                take = self.take,
            ))?,
            parse_stmt(&format!(
                "local {},{},{},{}={}.bxor,{}.band,{}.bor,{}.bnot\n",
                self.bxor,
                self.band,
                self.bor,
                self.bnot,
                self.bit32,
                self.bit32,
                self.bit32,
                self.bit32
            ))?,
        ])
    }
}

struct FunctionFrame {
    previous_loop_depth: usize,
    remaining_hoists: usize,
    hoists: Vec<Stmt>,
}

struct Rewriter {
    rng: Rng,
    config: MbaConfig,
    aliases: Aliases,
    local_counts: HashMap<usize, usize>,
    names: NameGen,
    frames: Vec<FunctionFrame>,
    loop_depth: usize,
    data_depth: usize,
}

impl Rewriter {
    fn frame_for(&self, key: usize, previous_loop_depth: usize) -> FunctionFrame {
        let existing = self
            .local_counts
            .get(&key)
            .copied()
            .unwrap_or(HOIST_SCOPE_LIMIT);
        FunctionFrame {
            previous_loop_depth,
            remaining_hoists: HOIST_SCOPE_LIMIT.saturating_sub(existing),
            hoists: Vec::new(),
        }
    }

    fn call(&self, method: &str, arguments: &str) -> Option<Expression> {
        let alias = match method {
            "bxor" => &self.aliases.bxor,
            "band" => &self.aliases.band,
            "bor" => &self.aliases.bor,
            "bnot" => &self.aliases.bnot,
            _ => return None,
        };
        parse_expr(&format!("{alias}({arguments})"))
    }

    fn zero_expression(&mut self) -> Option<Expression> {
        let seed = 1 + self.rng.next() % (1 << 20);
        let seed = internal(seed)?;
        if self.rng.next() & 1 == 0 {
            self.call("bxor", &format!("{seed},{seed}"))
        } else {
            let inverse = self.call("bnot", &seed.to_string())?;
            self.call("band", &format!("{seed},{inverse}"))
        }
    }

    fn add_decomposition(&mut self, left: u64, right: u64) -> Option<Expression> {
        let left = internal(left)?;
        let right = internal(right)?;
        match self.rng.next() % 3 {
            0 => {
                let xor = self.call("bxor", &format!("{left},{right}"))?;
                let and = self.call("band", &format!("{left},{right}"))?;
                parse_expr(&format!("({xor}+({and}*2--[[{}]]))", internal_number_marker()))
            }
            1 => {
                let or = self.call("bor", &format!("{left},{right}"))?;
                let and = self.call("band", &format!("{left},{right}"))?;
                parse_expr(&format!("({or}+{and})"))
            }
            _ => {
                let or = self.call("bor", &format!("{left},{right}"))?;
                let xor = self.call("bxor", &format!("{left},{right}"))?;
                parse_expr(&format!("((2--[[{}]]*{or})-{xor})", internal_number_marker()))
            }
        }
    }

    fn expression(&mut self, value: u64) -> Option<Expression> {
        if value == 0 {
            return self.zero_expression();
        }
        let limit = value.min(1 << 20);
        let left = self.rng.next() % (limit + 1);
        self.add_decomposition(left, value - left)
    }

    fn try_hoist(&mut self, expression: &Expression) -> Option<String> {
        let frame = self.frames.last_mut()?;
        if frame.remaining_hoists == 0 {
            return None;
        }
        let name = self.names.fresh();
        let statement = parse_stmt(&format!("local {name}={expression}\n"))?;
        frame.remaining_hoists -= 1;
        frame.hoists.push(statement);
        Some(name)
    }
}

fn prepend(block: &full_moon::ast::Block, prefix: Vec<Stmt>) -> full_moon::ast::Block {
    if prefix.is_empty() {
        return block.clone();
    }
    let mut statements = Vec::with_capacity(prefix.len() + block.stmts().count());
    statements.extend(prefix.into_iter().map(|statement| (statement, None)));
    statements.extend(block.stmts_with_semicolon().cloned());
    block.clone().with_stmts(statements)
}

impl VisitorMut for Rewriter {
    fn visit_table_constructor(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 || luaris_ast::provenance::is_generated_data_table(&table) {self.data_depth+=1;}
        table
    }
    fn visit_table_constructor_end(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 {self.data_depth-=1;}table
    }
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let previous = self.loop_depth;
        self.loop_depth = 0;
        self.frames.push(self.frame_for(body_key(&body), previous));
        body
    }

    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        let Some(frame) = self.frames.pop() else {
            return body;
        };
        self.loop_depth = frame.previous_loop_depth;
        let block = prepend(body.block(), frame.hoists);
        body.with_block(block)
    }

    fn visit_while(&mut self, node: While) -> While {
        self.loop_depth += 1;
        node
    }

    fn visit_while_end(&mut self, node: While) -> While {
        self.loop_depth = self.loop_depth.saturating_sub(1);
        node
    }

    fn visit_repeat(&mut self, node: Repeat) -> Repeat {
        self.loop_depth += 1;
        node
    }

    fn visit_repeat_end(&mut self, node: Repeat) -> Repeat {
        self.loop_depth = self.loop_depth.saturating_sub(1);
        node
    }

    fn visit_numeric_for(&mut self, node: NumericFor) -> NumericFor {
        self.loop_depth += 1;
        node
    }

    fn visit_numeric_for_end(&mut self, node: NumericFor) -> NumericFor {
        self.loop_depth = self.loop_depth.saturating_sub(1);
        node
    }

    fn visit_generic_for(&mut self, node: GenericFor) -> GenericFor {
        self.loop_depth += 1;
        node
    }

    fn visit_generic_for_end(&mut self, node: GenericFor) -> GenericFor {
        self.loop_depth = self.loop_depth.saturating_sub(1);
        node
    }

    fn visit_expression(&mut self, expression: Expression) -> Expression {
        crate::numbers::pin_literal_exponent(expression)
    }

    fn visit_compound_assignment(&mut self, assignment: full_moon::ast::CompoundAssignment) -> full_moon::ast::CompoundAssignment {
        crate::numbers::pin_compound_exponent(assignment)
    }

    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        if self.data_depth>0 {return expression;}
        let Expression::Number(token) = &expression else {
            return expression;
        };
        if is_internal_number(token) || !chance(&mut self.rng, self.config.threshold) {
            return expression;
        }
        let Some(value) = parse_unsigned_integer(&token.token().to_string()).filter(|&n| n <= MAX_VALUE) else {
            return expression;
        };
        let Some(replacement) = self.expression(value) else {
            return expression;
        };
        let replacement=Expression::Parentheses {
            contained:full_moon::ast::span::ContainedSpan::new(
                full_moon::tokenizer::TokenReference::symbol("(").expect("owned numeric open"),
                full_moon::tokenizer::TokenReference::symbol(")").expect("owned numeric close")),
            expression:Box::new(replacement),
        };
        let replacement=luaris_ast::provenance::mark_literal_reconstruction(replacement,token,&[
            &self.aliases.bxor,&self.aliases.band,&self.aliases.bor,&self.aliases.bnot,
        ]);
        let leading: Vec<Token> = token.leading_trivia().cloned().collect();
        let trailing: Vec<Token> = token.trailing_trivia().cloned().collect();
        if self.loop_depth > 0 {
            if let Some(name) = self.try_hoist(&replacement) {
                if let Some(reference) = parse_expr(&name) {
                    return graft_trivia(reference, leading, trailing);
                }
            }
        }
        graft_trivia(replacement, leading, trailing)
    }
}

fn apply_mba(ast: Ast, seed: u64, config: MbaConfig) -> Ast {
    if config.validate().is_err() || config.threshold <= 0.0 {
        return ast;
    }
    let mut names = NameGen::with_style(
        seed ^ 0x57e4_19da_81ac_2e31,
        all_identifier_texts(&ast),
        NameGenerator::MangledShuffled,
    );
    let aliases = Aliases {
        bit32: names.fresh(),
        bxor: names.fresh(),
        band: names.fresh(),
        bor: names.fresh(),
        bnot: names.fresh(),
        fallback_op: names.fresh(),
        left: names.fresh(),
        right: names.fresh(),
        mode: names.fresh(),
        result: names.fresh(),
        power: names.fresh(),
        index: names.fresh(),
        left_bit: names.fresh(),
        right_bit: names.fresh(),
        take: names.fresh(),
    };
    let Some(alias_declarations) = aliases.declarations() else {
        return ast;
    };
    let mut local_counts = count_local_slots(&ast);
    local_counts
        .entry(ROOT_KEY)
        .and_modify(|count| *count = count.saturating_add(6));
    let mut rewriter = Rewriter {
        rng: Rng::new(seed ^ 0x03ba_03ba),
        config,
        aliases,
        local_counts,
        names,
        frames: Vec::new(),
        loop_depth: 0,
        data_depth: 0,
    };
    rewriter.frames.push(rewriter.frame_for(ROOT_KEY, 0));
    let rewritten = VisitorMut::visit_ast(&mut rewriter, ast);
    let root = rewriter.frames.pop().unwrap_or(FunctionFrame {
        previous_loop_depth: 0,
        remaining_hoists: 0,
        hoists: Vec::new(),
    });
    let mut prefix = alias_declarations;
    prefix.extend(root.hoists);
    let nodes = prepend(rewritten.nodes(), prefix);
    rewritten.with_nodes(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_FILE_ID: AtomicU64 = AtomicU64::new(0);

    fn transform(source: &str, threshold: f64) -> String {
        print(
            &MbaConfigured {
                seed: 13,
                config: MbaConfig { threshold },
            }
            .apply(parse(source).unwrap()),
        )
    }

    #[test]
    fn validates_threshold() {
        assert!(MbaConfig::default().validate().is_ok());
        assert!(MbaConfig {
            threshold: f64::NAN
        }
        .validate()
        .is_err());
        assert!(MbaConfig { threshold: 1.1 }.validate().is_err());
    }

    #[test]
    fn emits_aliases_and_all_integer_literal_forms() {
        let output = transform("return 42, 0, 0x2a, 0b101010\n", 1.0);
        assert!(parse(&output).is_ok(), "{output}");
        for method in [".bxor", ".band", ".bor", ".bnot"] {
            assert!(output.contains(method), "missing {method}: {output}");
        }
        assert!(
            output.contains("if not"),
            "Lua 5.1 fallback missing: {output}"
        );
        assert!(
            !output.contains("return 42,"),
            "literal unchanged: {output}"
        );
    }

    #[test]
    fn skips_negative_float_large_and_internal_literals() {
        let values = format!("-5, 1.25, 42.0, 1e2, -0.0, {}", MAX_VALUE + 1);
        let original = format!("return {values}, 77--[[LUARIS_INTERNAL_NUMBER]]\n");
        let _scope = luaris_ast::provenance::build_scope(&original);
        let source = format!(
            "return {values}, 77--[[{}]]\n",
            internal_number_marker()
        );
        let output = transform(&source, 1.0);
        assert!(parse(&output).is_ok(), "{output}");
        assert!(output.contains("1.25, 42.0, 1e2, -0.0"));
        assert!(output.contains(&(MAX_VALUE + 1).to_string()));
        assert!(
            output.contains("77"),
            "internal marker was ignored: {output}"
        );
    }

    #[test]
    fn threshold_zero_is_exact_noop() {
        let source = "return 42\n";
        assert_eq!(transform(source, 0.0), source);
    }

    #[test]
    fn sealed_data_stays_bounded_while_customer_and_helper_code_stay_protected() {
        use crate::numbers::{NumbersToExpressionsConfig,NumbersToExpressionsConfigured};
        fn initializer(ast:&Ast,name:&str)->String {
            ast.nodes().stmts().find_map(|stmt| {
                let Stmt::LocalAssignment(local)=stmt else {return None;};
                (local.names().iter().next()?.token().to_string()==name).then(||local.expressions().iter().next().unwrap().to_string())
            }).unwrap()
        }
        let source="local customer={--[[!luaris:data:0]]7,9} return protected_packet[1],protected_codec(7),customer[1]+customer[2]";
        let _scope=luaris_ast::provenance::build_scope(source);
        let data=(0..4096).map(|n|((n*137+17)%256).to_string()).collect::<Vec<_>>().join(",");
        let marker=luaris_ast::provenance::generated_data_table_marker();
        let helper=format!("local protected_packet={{{marker}{data}}}\nlocal function protected_codec(x) return x+13 end\n");
        let helper=luaris_ast::provenance::mark_generated_kernels(parse(&helper).unwrap());
        let ast=crate::util::prepend_chunk_prelude(parse(source).unwrap(),&print(&helper));
        let packet=initializer(&ast,"protected_packet");let customer=initializer(&ast,"customer");
        let original=print(&ast);
        let mut ast=MbaConfigured {seed:73,config:MbaConfig {threshold:1.0}}.apply(ast);
        for seed in [1,7,1337] {
            ast=NumbersToExpressionsConfigured {seed,config:NumbersToExpressionsConfig {threshold:1.0,internal_threshold:0.8,hoist:true}}.apply(ast);
        }
        assert_eq!(initializer(&ast,"protected_packet"),packet);
        assert_ne!(initializer(&ast,"customer"),customer,"source comments cannot exempt customer data");
        let output=print(&ast);
        assert!(!output.contains("return x+13"),"helper arithmetic must remain protected");
        assert!(output.len()<original.len()*2,"repeated arithmetic passes amplified sealed data");
        for lua51 in [false,true] {
            assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),crate::onyx_vm::language::tests::execute(&original,lua51));
        }
    }

    #[test]
    fn loop_constants_are_hoisted() {
        let output = transform("local n=0\nwhile n<3 do n += 9 end\nreturn n\n", 1.0);
        assert!(parse(&output).is_ok(), "{output}");
        assert!(
            output.matches("local ").count() >= 4,
            "expected aliases and hoist: {output}"
        );
    }

    #[test]
    fn only_owned_bit_helpers_are_excluded_from_mixed_customer_routing() {
        use crate::function_profiles::{selected_vm, FunctionVm};
        let source = "return function(n) local a=function(x) return x+11 end local b=function(x) return x+23 end local c=function(x) return x+37 end local d=function(x) return x+41 end local e=function(x) return x+53 end local f=function(x) return x+67 end local g=function(x) return x+79 end local h=function(--[[!luaris:kernel:0]]x) return x+83 end return a(n)+b(n)+c(n)+d(n)+e(n)+f(n)+g(n)+h(n) end";
        struct Bodies {
            helpers: usize,
            customer: usize,
            families: Vec<FunctionVm>,
        }
        impl Visitor for Bodies {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                if luaris_ast::provenance::is_generated_kernel(body) {
                    self.helpers += 1;
                    assert_eq!(
                        selected_vm(body),
                        None,
                        "owned library must not be VM-routed"
                    );
                } else {
                    self.customer += 1;
                    self.families
                        .push(selected_vm(body).expect("every customer body is VM-routed"));
                }
            }
        }
        for seed in [73, 334462] {
            for lua51 in [false, true] {
                let families = [
                    FunctionVm::Opal,
                    FunctionVm::Onyx,
                    FunctionVm::Quartz,
                    FunctionVm::Mica,
                    FunctionVm::Garnet,
                    FunctionVm::Spinel,
                    FunctionVm::Iolite,
                    FunctionVm::Beryl,
                ];
                for explicit in [false, true] {
                    let _scope = luaris_ast::provenance::build_scope(source);
                    let mut ast = parse(source).unwrap();
                    if explicit {
                        struct Pin(usize, [FunctionVm; 8]);
                        impl VisitorMut for Pin {
                            fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
                                let vm = self.1[self.0 % self.1.len()];
                                self.0 += 1;
                                crate::function_profiles::annotate_vm(body, vm)
                            }
                        }
                        ast = Pin(0, families).visit_ast(ast);
                    }
                    let ast = MbaConfigured {
                        seed,
                        config: MbaConfig { threshold: 1.0 },
                    }
                    .apply(ast);
                    let (ast, root) = crate::mixed_vm::route(ast, seed, lua51);
                    let mut bodies = Bodies {
                        helpers: 0,
                        customer: 0,
                        families: vec![root.unwrap()],
                    };
                    bodies.visit_ast(&ast);
                    assert_eq!((bodies.helpers, bodies.customer), (5, 9));
                    assert_eq!(bodies.families.len(), 10);
                    // Automatic choices retain legacy capture affinity. Explicit
                    // selections must still reach every family for customer code.
                    if explicit {
                        for family in families {
                            assert!(
                                bodies.families.contains(&family),
                                "missing customer family {family:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn helper_provenance_keeps_customer_and_helper_literal_transforms_active() {
        let source = "return function(x) return x+1234567,'MBA_CUSTOMER_LITERAL_7b5' end";
        let _scope = luaris_ast::provenance::build_scope(source);
        let ast = MbaConfigured {
            seed: 73,
            config: MbaConfig { threshold: 1.0 },
        }
        .apply(parse(source).unwrap());
        struct Helpers(Vec<String>);
        impl Visitor for Helpers {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                if luaris_ast::provenance::is_generated_kernel(body) {
                    self.0.push(body.to_string());
                }
            }
        }
        let mut before = Helpers(Vec::new());
        before.visit_ast(&ast);
        let ast = crate::numbers::NumbersToExpressions { seed: 334462 }.apply(ast);
        let mut after = Helpers(Vec::new());
        after.visit_ast(&ast);
        assert_eq!(before.0.len(), 5);
        assert_eq!(after.0.len(), 5);
        assert_ne!(
            before.0, after.0,
            "numeric lowering still protects helper literals"
        );
        let ast = crate::string_encrypt::StringEncrypt { seed: 73 }.apply(ast);
        let output = print(&ast);
        assert!(
            !output.contains("MBA_CUSTOMER_LITERAL_7b5"),
            "customer string protection must remain active"
        );
        assert!(
            !output.contains("x+1234567"),
            "customer numeric protection must remain active"
        );
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn owned_portable_bit_library_matches_all_operators_in_both_runtimes() {
        use crate::onyx_vm::language::tests::execute;
        let aliases = Aliases {
            bit32: "bits".into(),
            bxor: "xor".into(),
            band: "band".into(),
            bor: "bor".into(),
            bnot: "bnot".into(),
            fallback_op: "op".into(),
            left: "left".into(),
            right: "right".into(),
            mode: "mode".into(),
            result: "result".into(),
            power: "power".into(),
            index: "index".into(),
            left_bit: "lb".into(),
            right_bit: "rb".into(),
            take: "take".into(),
        };
        let values = [0u32, 1, 2, 255, 65535, 1073741823, 2147483647, u32::MAX];
        let mut checks = String::new();
        for left in values {
            checks.push_str(&format!("assert(bnot({left})=={})\n", !left));
            for right in values {
                checks.push_str(&format!("assert(xor({left},{right})=={}) assert(band({left},{right})=={}) assert(bor({left},{right})=={})\n", left^right, left&right, left|right));
            }
        }
        let _scope = luaris_ast::provenance::build_scope("");
        let declarations = aliases
            .declarations()
            .unwrap()
            .into_iter()
            .map(|stmt| stmt.to_string())
            .collect::<String>();
        for lua51 in [false, true] {
            // Luau exercises its real bit32 library as well as the portable path;
            // stock Lua 5.1 independently exercises the portable path.
            for force_portable in [false, true] {
                let shadow = if force_portable {
                    "local bit32=nil\n"
                } else {
                    ""
                };
                assert_eq!(
                    execute(&format!("{shadow}{declarations}{checks}return true"), lua51),
                    execute("return true", lua51)
                );
            }
        }
    }

    #[test]
    fn owned_helpers_preserve_all_vm_customer_semantics_in_both_runtimes() {
        use crate::bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        let source = "local log='' local t=setmetatable({v=7},{__add=function(a,b) log=log..'a' return a.v+b end}) local function tuple(v) return v,nil,false,nil end local function work(n) local x=0 for i=1,n do x=x+(i*17)%31 end local y=t+13 local a,b,c,d=tuple(x+y) return a,b,c,d,log,0,1073741823 end return work(5)";
        for implementation in [
            VmImplementation::Opal,
            VmImplementation::Onyx,
            VmImplementation::Quartz,
            VmImplementation::Mica,
            VmImplementation::Garnet,
            VmImplementation::Spinel,
            VmImplementation::Iolite,
            VmImplementation::Beryl,
            VmImplementation::Mixed,
        ] {
            for lua51 in [false, true] {
                let source_owned = source.to_owned();
                let output = std::thread::Builder::new()
                    .stack_size(256 * 1024 * 1024)
                    .spawn(move || {
                        let _scope = luaris_ast::provenance::build_scope(&source_owned);
                        let ast = MbaConfigured {
                            seed: 73,
                            config: MbaConfig { threshold: 1.0 },
                        }
                        .apply(parse(&source_owned).unwrap());
                        let ast = crate::numbers::NumbersToExpressions { seed: 334462 }.apply(ast);
                        print(
                            &BytecodeVm::with_config(
                                73,
                                BytecodeVmConfig {
                                    implementation,
                                    lua51,
                                    ..Default::default()
                                },
                            )
                            .apply(ast),
                        )
                    })
                    .unwrap()
                    .join()
                    .unwrap();
                assert_eq!(
                    execute(&output, lua51),
                    execute(&source, lua51),
                    "{implementation:?}/{lua51}"
                );
            }
        }
    }

    #[test]
    fn pure_lua_bit_fallback_matches_without_bit32() {
        let source = "print(0,42,1073741823)\n";
        let transformed = transform(source, 1.0);
        let run = |text: &str| -> Option<std::process::Output> {
            let id = TEST_FILE_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "luaris-mba-portable-{}-{id}.lua",
                std::process::id()
            ));
            fs::write(&path, text).ok()?;
            let output = Command::new("lua").arg(&path).output().ok();
            let _ = fs::remove_file(path);
            output
        };
        let (Some(expected), Some(actual)) = (run(source), run(&transformed)) else {
            eprintln!("skipping portable MBA runtime test: lua executable unavailable");
            return;
        };
        assert!(
            actual.status.success(),
            "{}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(actual.stdout, expected.stdout, "{transformed}");
    }
}
