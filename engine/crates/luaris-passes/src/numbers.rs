//! Bounded, seeded radix decomposition of exact numeric values.
//!
//! Rewrites decimal, hexadecimal, and binary literals into exact IEEE-754
//! arithmetic identities. Generated leaves carry a private trivia marker so
//! later N2E/MBA passes do not recursively explode them; the final Minify pass
//! removes that marker. Pure loop constants can be hoisted to their enclosing
//! function, capped against Luau's local-register limit.

use std::collections::HashMap;

use luaris_ast::Transform;
use full_moon::ast::{
    Ast, BinOp, CompoundAssignment, CompoundOp, Expression, FunctionBody, GenericFor, LocalAssignment,
    LocalFunction, NumericFor, Parameter, Repeat, Stmt, While,
};
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::{Visitor, VisitorMut};

use crate::namegen::{NameGen, NameGenerator};
use crate::rng::Rng;
use crate::scope::all_identifier_texts;
use crate::util::{graft_trivia, parse_expr, parse_stmt};

pub const INTERNAL_NUMBER_MARKER: &str = "LUARIS_INTERNAL_NUMBER";

pub fn internal_number_marker() -> String {
    luaris_ast::provenance::numeric_annotation().unwrap_or_default()
}

pub fn is_internal_number_comment(token: &Token) -> bool {
    luaris_ast::provenance::is_numeric_annotation(token)
}
// Large exact integers always receive bounded radix decomposition; the
// threshold controls smaller leaves. Wide Lua integers retain their spelling
// for the literal codec instead of being rounded through a Rust f64.
const SPLIT_THRESHOLD: f64 = 1_048_576.0; // 2^20
const SPLIT_MAX: f64 = 9_007_199_254_740_992.0; // 2^53, the exact-integer ceiling
const HOIST_SCOPE_LIMIT: usize = 100;
const ROOT_KEY: usize = usize::MAX;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NumbersToExpressionsConfig {
    pub threshold: f64,
    pub internal_threshold: f64,
    pub hoist: bool,
}

impl Default for NumbersToExpressionsConfig {
    fn default() -> Self {
        Self {
            threshold: 1.0,
            internal_threshold: 0.2,
            hoist: true,
        }
    }
}

impl NumbersToExpressionsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.threshold.is_finite() || !(0.0..=1.0).contains(&self.threshold) {
            return Err("threshold must be a finite number between 0 and 1".to_owned());
        }
        if !self.internal_threshold.is_finite() || !(0.0..=0.8).contains(&self.internal_threshold) {
            return Err("internalThreshold must be a finite number between 0 and 0.8".to_owned());
        }
        Ok(())
    }
}

pub struct NumbersToExpressions {
    pub seed: u64,
}

pub struct NumbersToExpressionsConfigured {
    pub seed: u64,
    pub config: NumbersToExpressionsConfig,
}

impl Transform for NumbersToExpressions {
    fn name(&self) -> &'static str {
        "numbers_to_expressions"
    }

    fn apply(&self, ast: Ast) -> Ast {
        apply_numbers(ast, self.seed, NumbersToExpressionsConfig::default())
    }
}

impl Transform for NumbersToExpressionsConfigured {
    fn name(&self) -> &'static str {
        "numbers_to_expressions"
    }

    fn apply(&self, ast: Ast) -> Ast {
        debug_assert!(self.config.validate().is_ok());
        apply_numbers(ast, self.seed, self.config)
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
            let count = self.stack.pop().unwrap_or_default();
            self.counts.insert(body_key(body), count);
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

pub(crate) fn parse_number(text: &str) -> Option<f64> {
    let normalized = text.replace('_', "");
    let value = if let Some(hex) = normalized
        .strip_prefix("0x")
        .or_else(|| normalized.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()? as f64
    } else if let Some(binary) = normalized
        .strip_prefix("0b")
        .or_else(|| normalized.strip_prefix("0B"))
    {
        u64::from_str_radix(binary, 2).ok()? as f64
    } else {
        normalized.parse::<f64>().ok()?
    };
    value.is_finite().then_some(value)
}

pub(crate) fn parse_unsigned_integer(text: &str) -> Option<u64> {
    let normalized = text.replace('_', "");
    match normalized.get(..2) {
        Some("0x" | "0X") => u64::from_str_radix(&normalized[2..], 16).ok(),
        Some("0b" | "0B") => u64::from_str_radix(&normalized[2..], 2).ok(),
        _ => normalized.parse().ok(),
    }
}

fn number_source(value: f64) -> String {
    if value == 0.0 && value.is_sign_negative() {
        "-0.0".to_owned()
    } else {
        value.to_string()
    }
}

pub fn is_internal_number(token: &TokenReference) -> bool {
    token
        .leading_trivia()
        .chain(token.trailing_trivia())
        .any(is_internal_number_comment)
}

/// Luau evaluates a literal exponent of 2, 0.5 or 3 as `x*x`, `sqrt(x)` or
/// `x*x*x`. Any other exponent expression calls `pow`, which can differ in the
/// last bit (and for -inf and -0) and is slower. Marking the literal internal
/// keeps every number pass off it, so protected arithmetic matches the source.
pub(crate) fn pin_exponent(expression: Expression) -> Expression {
    match expression {
        Expression::Parentheses { contained, expression } => Expression::Parentheses {
            contained,
            expression: Box::new(pin_exponent(*expression)),
        },
        Expression::Number(token)
            if !is_internal_number(&token)
                && matches!(parse_number(&token.token().to_string()), Some(value) if value == 2.0 || value == 0.5 || value == 3.0) =>
        {
            let marker = internal_number_marker();
            if marker.is_empty() {
                return Expression::Number(token);
            }
            let mut trailing: Vec<Token> = token.trailing_trivia().cloned().collect();
            trailing.insert(0, Token::new(TokenType::MultiLineComment { blocks: 0, comment: marker.into() }));
            Expression::Number(TokenReference::new(token.leading_trivia().cloned().collect(), token.token().clone(), trailing))
        }
        other => other,
    }
}

pub(crate) fn pin_literal_exponent(expression: Expression) -> Expression {
    match expression {
        Expression::BinaryOperator { lhs, binop: binop @ BinOp::Caret(_), rhs } => {
            Expression::BinaryOperator { lhs, binop, rhs: Box::new(pin_exponent(*rhs)) }
        }
        other => other,
    }
}

pub(crate) fn pin_compound_exponent(assignment: CompoundAssignment) -> CompoundAssignment {
    if !matches!(assignment.compound_operator(), CompoundOp::CaretEqual(_)) {
        return assignment;
    }
    let rhs = pin_exponent(assignment.rhs().clone());
    assignment.with_rhs(rhs)
}

fn internal_number(value: f64) -> Option<full_moon::ast::Expression> {
    parse_expr(&format!(
        "{}--[[{}]]",
        number_source(value),
        internal_number_marker(),
    ))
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

struct FunctionFrame {
    previous_loop_depth: usize,
    remaining_hoists: usize,
    hoists: Vec<Stmt>,
    hoists_by_spelling: HashMap<String, String>,
}

struct Rewriter {
    rng: Rng,
    config: NumbersToExpressionsConfig,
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
            hoists_by_spelling: HashMap::new(),
        }
    }

    fn create_number_expression(
        &mut self,
        value: f64,
        _depth: usize,
    ) -> Option<full_moon::ast::Expression> {
        if value == 0.0 {
            return internal_number(value);
        }
        // Factor the IEEE value into an exact integer significand and a power
        // of two, then reconstruct it in a per-literal radix. This has bounded
        // size and no recursive identity tree for upstream N2E pattern rules.
        // It remains a diversification pass, not secrecy against evaluation.
        let bits = value.abs().to_bits();
        let exponent_bits = ((bits >> 52) & 2047) as i32;
        let mut significand = bits & ((1_u64 << 52) - 1);
        let mut exponent = if exponent_bits == 0 {
            -1074
        } else {
            significand |= 1_u64 << 52;
            exponent_bits - 1075
        };
        if value.fract() == 0.0 && value.abs() < SPLIT_MAX {
            significand = value.abs() as u64;
            exponent = 0;
        } else {
            // Removing trailing zero bits shortens exact binary fractions.
            let shift = significand.trailing_zeros();
            significand >>= shift;
            exponent += shift as i32;
        }
        let width = if chance(&mut self.rng, self.config.internal_threshold) {
            7 + (self.rng.next() % 4) as u32
        } else {
            11 + (self.rng.next() % 6) as u32
        };
        let radix = 1_u64 << width;
        let mut digits = Vec::new();
        while significand > 0 {
            digits.push(significand % radix);
            significand /= radix;
        }
        let marker = internal_number_marker();
        let leaf = |number: u64| format!("{number}--[[{marker}]]");
        let base = leaf(radix);
        let mut expression = String::new();
        for digit in digits.into_iter().rev() {
            let share = radix + 1 + self.rng.next() % 65_521;
            let digit = format!("({}-{})", leaf(digit + share), leaf(share));
            expression = if expression.is_empty() {
                digit
            } else {
                format!("({expression}*({base})+{digit})")
            };
        }
        if exponent != 0 {
            let magnitude = leaf(exponent.unsigned_abs() as u64);
            let power = if exponent < 0 {
                format!("(-({magnitude}))")
            } else {
                format!("({magnitude})")
            };
            expression = format!("({expression}*({}^{power}))", leaf(2));
        }
        if value.is_sign_negative() {
            expression = format!("(-{expression})");
        }
        parse_expr(&expression)
    }

    fn try_hoist(&mut self, expression: &full_moon::ast::Expression, spelling: &str) -> Option<String> {
        let frame = self.frames.last_mut()?;
        // Keep spellings distinct: integer/float subtypes and wide literal
        // forms must never share a normalized f64 key. Every activation owns
        // this immutable local; nested functions have independent frames.
        if let Some(name) = frame.hoists_by_spelling.get(spelling) {
            return Some(name.clone());
        }
        if frame.remaining_hoists == 0 {
            return None;
        }
        let name = self.names.fresh();
        let statement = parse_stmt(&format!("local {name}={expression}\n"))?;
        frame.remaining_hoists -= 1;
        frame.hoists.push(statement);
        frame.hoists_by_spelling.insert(spelling.to_owned(), name.clone());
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
    fn visit_table_constructor(&mut self, table: full_moon::ast::TableConstructor) -> full_moon::ast::TableConstructor {
        if self.data_depth>0 || luaris_ast::provenance::is_generated_data_table(&table) {self.data_depth+=1;}
        table
    }
    fn visit_table_constructor_end(&mut self, table: full_moon::ast::TableConstructor) -> full_moon::ast::TableConstructor {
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
        pin_literal_exponent(expression)
    }

    fn visit_compound_assignment(&mut self, assignment: CompoundAssignment) -> CompoundAssignment {
        pin_compound_exponent(assignment)
    }

    fn visit_expression_end(
        &mut self,
        expression: full_moon::ast::Expression,
    ) -> full_moon::ast::Expression {
        if self.data_depth>0 {return expression;}
        let full_moon::ast::Expression::Number(token) = &expression else {
            return expression;
        };
        if is_internal_number(token) {
            return expression;
        }
        let spelling = token.token().to_string();
        let normalized = spelling.replace('_', "");
        let hex = normalized.starts_with("0x") || normalized.starts_with("0X");
        let integer_spelling = if hex {
            normalized[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
        } else {
            normalized.bytes().all(|byte| byte.is_ascii_digit())
                || normalized.starts_with("0b")
                || normalized.starts_with("0B")
        };
        let Some(value) = parse_number(&spelling) else {
            return expression;
        };
        if integer_spelling && value.abs() >= SPLIT_MAX {
            return expression;
        }
        // Large integer literals are ALWAYS decomposed, never sampled: a
        // plaintext large constant is a statically dumpable value, and presets
        // that sample only a fraction of numbers (max uses 0.45) would otherwise
        // leave it in the clear. `chance` is still called so the RNG stream is
        // unchanged for the smaller numbers that remain threshold-sampled.
        let is_large =
            value.fract() == 0.0 && value.abs() >= SPLIT_THRESHOLD && value.abs() < SPLIT_MAX;
        let sampled = chance(&mut self.rng, self.config.threshold);
        if !is_large && !sampled {
            return expression;
        }
        // Zero, including the number inside unary `-0.0`, must remain untouched.
        if value == 0.0 {
            return expression;
        }
        let Some(mut replacement) = self.create_number_expression(value, 0) else {
            return expression;
        };
        if !integer_spelling && value.fract() == 0.0 {
            replacement = parse_expr(&format!(
                "({replacement}+0.0--[[{}]])", internal_number_marker()
            ))
            .expect("typed number reconstruction");
        }
        replacement=luaris_ast::provenance::mark_literal_reconstruction(replacement,token,&[]);
        let leading: Vec<Token> = token.leading_trivia().cloned().collect();
        let trailing: Vec<Token> = token.trailing_trivia().cloned().collect();

        if self.config.hoist && self.loop_depth > 0 {
            if let Some(name) = self.try_hoist(&replacement, &spelling) {
                if let Some(reference) = parse_expr(&name) {
                    return graft_trivia(reference, leading, trailing);
                }
            }
        }
        graft_trivia(replacement, leading, trailing)
    }
}

fn apply_numbers(ast: Ast, seed: u64, config: NumbersToExpressionsConfig) -> Ast {
    if config.validate().is_err() || config.threshold <= 0.0 {
        return ast;
    }
    let local_counts = count_local_slots(&ast);
    let names = NameGen::with_style(
        seed ^ 0xa24b_1c62_5e91_774d,
        all_identifier_texts(&ast),
        NameGenerator::MangledShuffled,
    );
    let mut rewriter = Rewriter {
        rng: Rng::new(seed ^ 0x2222_3333),
        config,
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
        hoists_by_spelling: HashMap::new(),
    });
    let nodes = prepend(rewritten.nodes(), root.hoists);
    rewritten.with_nodes(nodes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    fn transform(source: &str, config: NumbersToExpressionsConfig) -> String {
        print(&NumbersToExpressionsConfigured { seed: 9, config }.apply(parse(source).unwrap()))
    }

    #[test]
    fn issued_numeric_reconstructions_become_sealed_literals_in_all_vms() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::{self,Body};
        let source="return 123456.0";
        let _scope=luaris_ast::provenance::build_scope(source);
        let numbers=NumbersToExpressionsConfigured {seed:73,config:NumbersToExpressionsConfig {threshold:1.0,internal_threshold:0.18,hoist:true}};
        let ast=numbers.apply(parse(source).unwrap());
        assert!(print(&ast).contains("!luaris:number:"),"ordinary output retains its numeric protection");
        let program=language::compile_block(ast.nodes(),false).unwrap();
        assert_eq!(program.root.constants,vec!["123456.0"]);
        let Body::Graph(graph)=program.root.body else {panic!()};
        assert_eq!(graph.blocks.iter().map(|b|b.instructions.len()).sum::<usize>(),1);

        let source="local function values() return 123456,123456.0,0.125,1e2,0x2a,9007199254740993,-0.0 end local a,b,c,d,e,f,g=values() assert(1/g<0) return a,b,c,d,e,f";
        let _scope=luaris_ast::provenance::build_scope(source);
        let mut ast=crate::mba::MbaConfigured {seed:73,config:crate::mba::MbaConfig {threshold:1.0}}.apply(parse(source).unwrap());
        for seed in [1,7,1337] {
            ast=NumbersToExpressionsConfigured {seed,config:numbers.config}.apply(ast);
        }
        for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl,VmImplementation::Mixed] {
            for lua51 in [false,true] {
                let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast.clone()));
                assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(source,lua51),"{implementation:?}/{lua51}");
            }
        }
    }

    #[test]
    fn literal_fast_path_exponents_stay_literal_and_match_the_interpreter_exactly() {
        let source = "local seed=12345 local function rnd() seed=(seed*1103515245+12345)%2147483648 return seed/2147483648 end local acc=0 for i=1,4000 do local x=(rnd()-0.3)*10^math.floor(rnd()*12-6) local y=x y^=2 acc=(acc+(x^2%1+x^3%1+math.abs(x)^0.5%1+(x)^(2)%1+y%1+x^4%1+2^(x%3)%1)*1e6)%1000003 end local z=-1/math.huge return string.format('%.17g',acc),1/(z^0.5),(-math.huge)^0.5";
        let _scope = luaris_ast::provenance::build_scope(source);
        let all = NumbersToExpressionsConfig { threshold: 1.0, internal_threshold: 0.18, hoist: true };
        let mut ast = crate::mba::MbaConfigured { seed: 73, config: crate::mba::MbaConfig { threshold: 1.0 } }.apply(parse(source).unwrap());
        for seed in [1, 7] {
            ast = NumbersToExpressionsConfigured { seed, config: all }.apply(ast);
        }
        let output = luaris_ast::print_final(ast);
        let compact = output.split_whitespace().collect::<String>();
        for kept in ["x^2%", "x^3%", "^0.5%", "(x)^(2)%", "y^=2", "z^0.5", "^0.5)"] {
            assert!(compact.contains(kept), "{kept} was rewritten: {output}");
        }
        assert!(!compact.contains("x^4%") && !compact.contains("+2^(x%"), "other operands stay protected: {output}");
        use crate::onyx_vm::language::tests::execute;
        assert_eq!(execute(&output, false), execute(source, false));
    }

    #[test]
    fn validates_every_public_setting() {
        assert!(NumbersToExpressionsConfig::default().validate().is_ok());
        assert!(NumbersToExpressionsConfig {
            threshold: -0.1,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(NumbersToExpressionsConfig {
            internal_threshold: 0.81,
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn handles_integer_float_hex_binary_and_negative_zero() {
        let output = transform(
            "return 42, 0.125, 0x2a, 0b101010, 1 / -0.0\n",
            NumbersToExpressionsConfig {
                internal_threshold: 0.8,
                ..Default::default()
            },
        );
        assert!(parse(&output).is_ok(), "{output}");
        assert!(
            !output.contains("return 42,"),
            "integer was not transformed: {output}"
        );
        assert!(
            output.contains("-0.0"),
            "negative zero must survive: {output}"
        );
    }

    #[test]
    fn later_pass_does_not_expand_marked_leaves() {
        let source = "return 314159\n";
        // Reparsed compiler output retains authority only within its owning build.
        let _scope = luaris_ast::provenance::build_scope(source);
        let first = transform(source, NumbersToExpressionsConfig::default());
        let second = print(
            &NumbersToExpressionsConfigured {
                seed: 10,
                config: NumbersToExpressionsConfig::default(),
            }
            .apply(parse(&first).unwrap()),
        );
        assert!(
            second.len() < first.len() * 3,
            "recursive explosion: {} -> {}",
            first.len(),
            second.len()
        );
        assert_eq!(second, first, "a later pass must preserve this build's issued leaves exactly");
    }

    #[test]
    fn hoists_inside_each_loop_but_not_when_disabled() {
        let source = "local total=0\nfor i=1,3 do total += 17 end\nreturn total\n";
        let hoisted = transform(source, NumbersToExpressionsConfig::default());
        let inline = transform(
            source,
            NumbersToExpressionsConfig {
                hoist: false,
                ..Default::default()
            },
        );
        assert!(hoisted.trim_start().starts_with("local "), "{hoisted}");
        assert_ne!(hoisted, inline);
        assert!(parse(&hoisted).is_ok());
        assert!(parse(&inline).is_ok());
    }

    #[test]
    fn repeated_loop_hoists_reuse_exact_spellings_even_after_the_local_budget_is_full() {
        use crate::onyx_vm::language::tests::execute;
        struct Hoists {
            original: std::collections::HashSet<String>,
            entries: HashMap<String, Vec<String>>,
        }
        impl Visitor for Hoists {
            fn visit_local_assignment(&mut self, assignment:&LocalAssignment) {
                for (name,expression) in assignment.names().iter().zip(assignment.expressions()) {
                    let name=name.token().to_string();
                    if self.original.contains(&name) {continue;}
                    if let Some(source)=luaris_ast::provenance::literal_reconstruction_source(expression) {
                        self.entries.entry(source).or_default().push(name);
                    }
                }
            }
        }
        struct References<'a> {name:&'a str,count:usize}
        impl Visitor for References<'_> {
            fn visit_identifier(&mut self,token:&Token) {
                self.count+=usize::from(token.to_string()==self.name);
            }
        }
        let reserved=(0..96).map(|index|format!("reserved{index}")).collect::<Vec<_>>().join(",");
        let cases=[
            ("local function work(n) local total=0 for i=1,n do total=total+12345+12345+12345 end return total end return work(2)".to_owned(),"12345",2usize),
            //99 original local slots leave exactly one hoist. The loop's
            // initial1 fills it; body occurrences must still reuse that local.
            (format!("local function work(n) local {reserved} local total=0 for i=1,n do total=total+1+1 end return total end return work(2)"),"1",1usize),
        ];
        for (source,repeated,expected_hoists) in cases {
            let _scope=luaris_ast::provenance::build_scope(&source);
            let original=parse(&source).unwrap();
            let mut found=Hoists {original:all_identifier_texts(&original),entries:HashMap::new()};
            let ast=NumbersToExpressionsConfigured {seed:73,config:NumbersToExpressionsConfig::default()}.apply(original);
            Visitor::visit_ast(&mut found,&ast);
            assert_eq!(found.entries.values().map(Vec::len).sum::<usize>(),expected_hoists);
            let names=&found.entries[repeated];assert_eq!(names.len(),1);
            let mut references=References {name:&names[0],count:0};Visitor::visit_ast(&mut references,&ast);
            assert!(references.count>=4,"declaration and repeated loop reads must share one protected local");
            let output=print(&ast);
            for lua51 in [false,true] {assert_eq!(execute(&output,lua51),execute(&source,lua51));}
        }
    }

    #[test]
    fn reused_hoists_keep_nested_frames_float_spelling_mutation_and_owner_denial_in_all_vms() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        std::thread::Builder::new().stack_size(64*1024*1024).spawn(|| {
            let source=r#"return function(n)
local total=0
local function child(value) local inner,zero=0.0,0.0 for j=1,2 do inner=inner+1.0+1.0 end return value+inner,1/-zero end
for i=1,n do total=total+1+1 if i==2 then __hoist_observe() end end
return total,child(total)
end"#;
            let _scope=luaris_ast::provenance::build_scope(source);
            let ast=NumbersToExpressionsConfigured {seed:73,config:NumbersToExpressionsConfig::default()}.apply(parse(source).unwrap());
            let allow=|body:&str|format!("local env=(getfenv and getfenv()) or _ENV local calls=0 env.__hoist_observe=function() calls=calls+1 end local work=(function(...) {body} end)() local a,b,c=work(3) assert(a==6 and b==10 and c==-math.huge and calls==1,'hoist allow a='..tostring(a)..' b='..tostring(b)..' c='..tostring(c)..' calls='..calls) return true");
            for lua51 in [false,true] {
                assert_eq!(execute(&allow(&print(&ast)),lua51),execute(&allow(source),lua51));
                for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {
                        implementation,lua51,revocation_key:"__hoist_stop".into(),..Default::default()
                    }).apply(ast.clone()));
                    assert_eq!(execute(&allow(&output),lua51),execute(&allow(source),lua51),"{implementation:?}/{lua51}");
                    let label=format!("{implementation:?}/{lua51}");
                    let denied=if implementation==VmImplementation::Onyx {
                        // The standalone Onyx check raises its exact revocation
                        // reason; an outer revoked entry may return no values.
                        format!(r#"local function pack(...) return {{n=select('#',...),...}} end
local function denied(n)
 local values=pack(pcall(work,n))
 if values[1] then assert(values.n==1,'{label} revoked work('..n..') result count='..(values.n-1)..' first='..tostring(values[2]))
 else local reason=values[2] assert(values.n==2 and type(reason)=='string' and (reason=='ONYX_REVOKED' or string.match(reason,'^Luaris source line %d+: ONYX_REVOKED$')~=nil),'{label} revoked work('..n..') error count='..values.n..' reason='..tostring(reason)) end
end denied(3) denied(1)"#)
                    }else{format!("local count,first=__hoist_count(work(3)) assert(count==0,'{label} revoked work(3) count='..count..' first='..tostring(first)) local count,first=__hoist_count(work(1)) assert(count==0,'{label} future work(1) count='..count..' first='..tostring(first))")};
                    let deny=format!("local function scenario(...) local env=(getfenv and getfenv()) or _ENV local function __hoist_count(...) return select('#',...),... end local work=(function(...) {output} end)() env.__hoist_observe=function() local stopped=env.__hoist_stop() assert(stopped==true,'{label} stop returned='..tostring(stopped)) end local count,a,b,c=__hoist_count(work(1)) assert(count==3 and a==2 and b==6 and c==-math.huge,'{label} pre-revoke count='..count..' values='..tostring(a)..','..tostring(b)..','..tostring(c)) {denied} return true end local ok,value=pcall(scenario) assert(ok,'{label} denial scenario error='..tostring(value)) return value");
                    assert_eq!(execute(&deny,lua51),execute("return true",lua51),"owner denial/{implementation:?}/{lua51}");
                }
            }
        }).unwrap().join().unwrap();
    }

    #[test]
    fn threshold_zero_is_a_true_noop() {
        let source = "return 12.5\n";
        let output = transform(
            source,
            NumbersToExpressionsConfig {
                threshold: 0.0,
                ..Default::default()
            },
        );
        assert_eq!(output, source);
    }
}
