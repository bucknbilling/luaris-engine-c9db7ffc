//! Configurable straight-line control-flow flattening.
//!
//! Only assignment and call statement runs are lifted. They introduce no new
//! lexical bindings, so enclosing scope and multi-value behavior remain intact.
//! Each run is encoded behind a keyed, multi-lane dispatcher with unreachable
//! authenticated, single-use successor shares and shape-compatible decoy states.

use std::collections::HashSet;

use luaris_ast::Transform;
use full_moon::ast::{Ast, Block, FunctionBody, Stmt};
use full_moon::tokenizer::{Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;

use crate::namegen::NameGen;
use crate::numbers::{internal_number_marker, is_internal_number};
use crate::rng::Rng;
use crate::scope::all_identifier_texts;

const MODULUS: u64 = 1_048_573;
const LANE_MULTIPLIERS: [u64; 12] = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43];

#[derive(Clone, Debug, PartialEq)]
pub struct ControlFlowConfig {
    pub threshold: f64,
    pub min_run_length: usize,
    pub max_run_length: usize,
    pub opaque_predicates: bool,
    /// Flatten statement runs inside loop bodies. Off by default: a flattened
    /// loop body re-runs its authenticated state machine on every iteration,
    /// which is the dominant runtime cost of protected hot loops (the VM still
    /// virtualizes the body). The per-function `TRANSFORM(CONTROL_FLOW)` override
    /// enables it to buy maximum control-flow obfuscation despite the cost.
    pub flatten_loops: bool,
}

impl Default for ControlFlowConfig {
    fn default() -> Self {
        Self {
            threshold: 0.6,
            min_run_length: 3,
            max_run_length: 8,
            opaque_predicates: true,
            flatten_loops: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlFlowConfigError(pub String);

#[derive(Clone, Debug)]
pub struct ControlFlowFlatten {
    pub seed: u64,
    pub config: ControlFlowConfig,
}

impl ControlFlowFlatten {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: ControlFlowConfig::default(),
        }
    }

    pub fn with_config(
        seed: u64,
        config: ControlFlowConfig,
    ) -> Result<Self, ControlFlowConfigError> {
        validate_config(&config)?;
        Ok(Self { seed, config })
    }
}

impl Transform for ControlFlowFlatten {
    fn name(&self) -> &'static str {
        "control_flow_flatten"
    }

    fn apply(&self, ast: Ast) -> Ast {
        // Configuration reaching a Transform has already crossed the validated
        // constructor/CLI boundary. Keep direct struct construction fail-closed.
        validate_config(&self.config).expect("invalid control-flow configuration");
        if self.config.threshold == 0.0 {
            return ast;
        }
        let reserved = all_identifier_texts(&ast);
        let mut flattener = Flattener {
            rng: Rng::new(self.seed ^ 0xC0F1_0F1A_77E0_0001),
            names: NameGen::new(self.seed ^ 0xC0F1_5EED, reserved),
            config: self.config.clone(),
            skip_frames: vec![crate::vmify::source_local_count(ast.nodes()) > 180],
            type_depth: 0,
            loop_depth: 0,
            loop_frames: Vec::new(),
            header: None,
        };
        let ast = flattener.visit_ast(ast);
        struct Restore(Option<Vec<Token>>);
        impl VisitorMut for Restore {
            fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
                let Some(mut header) = self.0.take() else {
                    return token;
                };
                header.extend(token.leading_trivia().cloned());
                TokenReference::new(
                    header,
                    token.token().clone(),
                    token.trailing_trivia().cloned().collect(),
                )
            }
        }
        Restore(flattener.header).visit_ast(ast).update_positions()
    }
}

fn validate_config(config: &ControlFlowConfig) -> Result<(), ControlFlowConfigError> {
    if !config.threshold.is_finite() || !(0.0..=1.0).contains(&config.threshold) {
        return Err(ControlFlowConfigError(
            "threshold must be a finite number from 0 through 1".to_owned(),
        ));
    }
    if !(2..=12).contains(&config.min_run_length) {
        return Err(ControlFlowConfigError(
            "minRunLength must be from 2 through 12".to_owned(),
        ));
    }
    if config.max_run_length < config.min_run_length || config.max_run_length > 24 {
        return Err(ControlFlowConfigError(
            "maxRunLength must be at least minRunLength and at most 24".to_owned(),
        ));
    }
    Ok(())
}

struct Flattener {
    rng: Rng,
    names: NameGen,
    config: ControlFlowConfig,
    skip_frames: Vec<bool>,
    type_depth: usize,
    /// Loop-body nesting depth. Flattening a run inside a loop turns straight-
    /// line code into an authenticated state machine that then re-executes every
    /// iteration — the dominant runtime cost of protected hot loops. Skipped by
    /// default (the VM still virtualizes the body); the per-function
    /// `TRANSFORM(CONTROL_FLOW)` override runs a dedicated pass with
    /// `flatten_loops` set, which flattens loop bodies too.
    loop_depth: usize,
    loop_frames: Vec<usize>,
    header: Option<Vec<Token>>,
}

impl VisitorMut for Flattener {
    fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
        if self.header.is_some() {
            return token;
        }
        self.header = Some(token.leading_trivia().cloned().collect());
        TokenReference::new(
            Vec::new(),
            token.token().clone(),
            token.trailing_trivia().cloned().collect(),
        )
    }

    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        // Defining a callback inside a loop does not execute its body in that
        // loop. Do not let the enclosing loop remove the callback's protection.
        self.loop_frames.push(self.loop_depth);
        self.loop_depth = 0;
        self.skip_frames.push(
            // Owned codec kernels already enter the authenticated VM as bulk
            // operations. Flattening their arithmetic again creates a second
            // state machine per decoded word. Only build-issued provenance can
            // select this boundary; customer functions retain ordinary CFF.
            luaris_ast::provenance::is_generated_kernel(&body)
                || crate::vmify::source_local_count(body.block()).saturating_add(body.parameters().len())
                    > 180,
        );
        body
    }

    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.skip_frames.pop();
        self.loop_depth = self.loop_frames.pop().expect("function loop scope");
        body
    }

    fn visit_type_function(
        &mut self,
        node: full_moon::ast::luau::TypeFunction,
    ) -> full_moon::ast::luau::TypeFunction {
        self.type_depth += 1;
        node
    }

    fn visit_type_function_end(
        &mut self,
        node: full_moon::ast::luau::TypeFunction,
    ) -> full_moon::ast::luau::TypeFunction {
        self.type_depth -= 1;
        node
    }

    fn visit_while(&mut self, node: full_moon::ast::While) -> full_moon::ast::While {
        self.loop_depth += 1;
        node
    }
    fn visit_while_end(&mut self, node: full_moon::ast::While) -> full_moon::ast::While {
        self.loop_depth -= 1;
        node
    }
    fn visit_numeric_for(&mut self, node: full_moon::ast::NumericFor) -> full_moon::ast::NumericFor {
        self.loop_depth += 1;
        node
    }
    fn visit_numeric_for_end(
        &mut self,
        node: full_moon::ast::NumericFor,
    ) -> full_moon::ast::NumericFor {
        self.loop_depth -= 1;
        node
    }
    fn visit_generic_for(&mut self, node: full_moon::ast::GenericFor) -> full_moon::ast::GenericFor {
        self.loop_depth += 1;
        node
    }
    fn visit_generic_for_end(
        &mut self,
        node: full_moon::ast::GenericFor,
    ) -> full_moon::ast::GenericFor {
        self.loop_depth -= 1;
        node
    }
    fn visit_repeat(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.loop_depth += 1;
        node
    }
    fn visit_repeat_end(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.loop_depth -= 1;
        node
    }

    fn visit_block_end(&mut self, block: Block) -> Block {
        if self.type_depth > 0
            || self.skip_frames.last().copied().unwrap_or(false)
            || (self.loop_depth > 0 && !self.config.flatten_loops)
        {
            return block;
        }
        let statements: Vec<(Stmt, Option<TokenReference>)> =
            block.stmts_with_semicolon().cloned().collect();
        if statements.len() < self.config.min_run_length {
            return block;
        }

        let mut rebuilt = Vec::with_capacity(statements.len());
        let mut index = 0;
        while index < statements.len() {
            if !eligible(&statements[index].0) || self.random_unit() > self.config.threshold {
                rebuilt.push(statements[index].clone());
                index += 1;
                continue;
            }

            let mut end = index;
            while end < statements.len()
                && end - index < self.config.max_run_length
                && eligible(&statements[end].0)
            {
                end += 1;
            }
            if end - index < self.config.min_run_length {
                rebuilt.extend(statements[index..end].iter().cloned());
                index = end;
                continue;
            }

            let run: Vec<Stmt> = statements[index..end]
                .iter()
                .map(|(statement, _)| statement.clone())
                .collect();
            if let Some(flattened) = self.flatten_run(&run) {
                rebuilt.push((flattened, None));
            } else {
                rebuilt.extend(statements[index..end].iter().cloned());
            }
            index = end;
        }
        block.with_stmts(rebuilt)
    }
}

impl Flattener {
    fn random_unit(&mut self) -> f64 {
        ((self.rng.next() >> 11) as f64) / ((1_u64 << 53) as f64)
    }

    fn opaque_zero(&mut self) -> String {
        if !self.config.opaque_predicates {
            return "0".to_owned();
        }
        let value = 2 + self.rng.next() % 96;
        match self.rng.next() % 3 {
            0 => format!("(({value}*{value}+{value})%2)"),
            1 => format!("(({value}*{value}-{value})%2)"),
            _ => format!("(({value}+({value}%2)*{value})%2)"),
        }
    }

    fn flatten_run(&mut self, statements: &[Stmt]) -> Option<Stmt> {
        if statements.len() < 2 {
            return None;
        }

        let opaque = self.config.opaque_predicates;

        let state_name = self.names.fresh();
        let key_name = self.names.fresh();
        let logical_name = self.names.fresh();
        let lane_name = self.names.fresh();
        let witness_name = self.names.fresh();
        let routes = self.names.fresh();
        let edge = self.names.fresh();
        let successor = self.names.fresh();
        let edge_mul = 17 + self.rng.next() % 251;
        let edge_add = 257 + self.rng.next() % 65521;
        let tag_mul = 19 + self.rng.next() % 251;
        let mut route_entries = Vec::new();

        let witness_mul = 17 + self.rng.next() % 83;
        let key_witness_mul = 19 + self.rng.next() % 79;
        let witness_add = 257 + self.rng.next() % 8191;

        let multiplier = 17 + self.rng.next() % 81;
        let increment = 257 + self.rng.next() % 7_935;
        let mask = 3 + self.rng.next() % 29;
        let initial_key = 1_024 + self.rng.next() % (MODULUS - 2_048);
        let lane_count = 2 + self.rng.next() % (statements.len().min(3) as u64 - 1);
        let lane_multiplier = LANE_MULTIPLIERS[self.rng.next() as usize % LANE_MULTIPLIERS.len()];
        let lane_increment = 1 + self.rng.next() % 79;

        let mut used_states = HashSet::new();
        let mut states = Vec::with_capacity(statements.len());
        for _ in statements {
            states.push(new_state(
                &mut self.rng,
                &mut used_states,
                None,
                lane_multiplier,
                lane_increment,
                lane_count,
            ));
        }

        // Pre-generate decoy states so real transitions can fork toward them and so
        // decoy handlers can transition like real ones instead of being obvious
        // dead ends. Density mirrors the previous policy (empty lane -> 2, else 1-2).
        let mut real_per_lane = vec![0usize; lane_count as usize];
        for &state in &states {
            let lane = ((state * lane_multiplier + lane_increment) % lane_count) as usize;
            real_per_lane[lane] += 1;
        }
        let mut decoy_lane: Vec<Vec<u64>> = vec![Vec::new(); lane_count as usize];
        let mut decoy_states: Vec<u64> = Vec::new();
        for lane in 0..lane_count as usize {
            let decoy_count = if real_per_lane[lane] == 0 {
                2
            } else {
                1 + (self.rng.next() % 2) as usize
            };
            for _ in 0..decoy_count {
                let state = new_state(
                    &mut self.rng,
                    &mut used_states,
                    Some(lane as u64),
                    lane_multiplier,
                    lane_increment,
                    lane_count,
                );
                decoy_states.push(state);
                decoy_lane[lane].push(state);
            }
        }

        let mut cases: Vec<Vec<(u64, String)>> = vec![Vec::new(); lane_count as usize];

        // Successors are not present as literal PC assignments in handlers.
        // Each entry is bound to its predecessor and the rolling execution key,
        // authenticated before the associated customer statement, then consumed.
        let mut route_key = initial_key;
        for (position, statement) in statements.iter().enumerate() {
            let state = states[position];
            let lane = ((state * lane_multiplier + lane_increment) % lane_count) as usize;
            let target = states.get(position + 1).copied().unwrap_or(0);
            let luaris = (target + route_key * edge_mul + edge_add) % MODULUS;
            let tag = (luaris * tag_mul + state * witness_mul + route_key) % MODULUS;
            route_entries.push(format!("[{state}]={luaris},[-{state}]={tag}"));
            if opaque {
                let guard =
                    (state * key_witness_mul + route_key * witness_mul + luaris * 7) % MODULUS;
                route_entries.push(format!("[{}]={guard}", state + MODULUS));
            }
            route_key = (route_key * multiplier + increment) % MODULUS;
            let statement_source = statement.to_string().trim().to_owned();
            let body = if position + 1 == statements.len() {
                format!("{statement_source}\nbreak")
            } else {
                let next_key = format!("(({key_name}*{multiplier}+{increment})%{MODULUS})");
                let advanced_key = self.names.fresh();
                let zero = self.opaque_zero();
                let next_state = &successor;
                let next_witness = &successor;
                format!(
                    "{statement_source}\ndo local {advanced_key}={next_key}\n{state_name},{key_name},{witness_name}=({next_state})+{advanced_key}*{mask}+{zero},{advanced_key},({next_witness})*{witness_mul}+{advanced_key}*{key_witness_mul}+{witness_add} end"
                )
            };
            cases[lane].push((state, body));
        }

        // Decoy handlers. Never reached at runtime (no real transition targets a
        // decoy state), so their bodies are free; under opaque mode they mimic real
        // transitions so a structural pass cannot pattern-drop them, and their
        // outgoing edges keep the static reachability graph connected.
        for lane in 0..lane_count as usize {
            let lane_decoys: Vec<u64> = decoy_lane[lane].clone();
            for state in lane_decoys {
                let route_key = 1_024 + self.rng.next() % (MODULUS - 2_048);
                let target = self.pick_decoy(&decoy_states, state);
                let luaris = (target + route_key * edge_mul + edge_add) % MODULUS;
                let tag = (luaris * tag_mul + state * witness_mul + route_key) % MODULUS;
                route_entries.push(format!("[{state}]={luaris},[-{state}]={tag}"));
                if opaque {
                    let guard =
                        (state * key_witness_mul + route_key * witness_mul + luaris * 7) % MODULUS;
                    route_entries.push(format!("[{}]={guard}", state + MODULUS));
                }
                let body = if opaque {
                    let fake_key = 1_024 + self.rng.next() % (MODULUS - 2_048);
                    let next_key = format!("(({key_name}*{multiplier}+{increment})%{MODULUS})");
                    let zero = self.opaque_zero();
                    let next_state = &successor;
                    let next_witness = &successor;
                    format!(
                        "{state_name},{key_name},{witness_name}=({next_state})+{next_key}*{mask}+{zero},{fake_key},({next_witness})*{witness_mul}+{fake_key}*{key_witness_mul}+{witness_add}"
                    )
                } else {
                    let scratch = self.names.fresh();
                    let left = 17 + self.rng.next() % 981;
                    let right = 19 + self.rng.next() % 973;
                    let divisor = 101 + self.rng.next() % 409;
                    let zero = self.opaque_zero();
                    format!(
                        "local {scratch}=(({left}*{right}+{zero})%{divisor})\nif {scratch}==nil then {scratch}=0 end\nerror(\"LUARIS_CFF_DECOY\")"
                    )
                };
                cases[lane].push((state, body));
            }
            self.rng.shuffle(&mut cases[lane]);
        }

        let mut lane_sources = Vec::with_capacity(lane_count as usize);
        for (lane, lane_cases) in cases.iter().enumerate() {
            let mut chain = String::new();
            for (case_index, (state, body)) in lane_cases.iter().enumerate() {
                let keyword = if case_index == 0 { "if" } else { "elseif" };
                chain.push_str(&format!("{keyword} {logical_name}=={state} then\n{body}\n"));
            }
            chain.push_str("else error(\"LUARIS_CFF_STATE\") end");
            lane_sources.push((lane, chain));
        }
        self.rng.shuffle(&mut lane_sources);

        let mut lane_chain = String::new();
        for (position, (lane, chain)) in lane_sources.iter().enumerate() {
            let keyword = if position == 0 { "if" } else { "elseif" };
            lane_chain.push_str(&format!("{keyword} {lane_name}=={lane} then\n{chain}\n"));
        }
        lane_chain.push_str("else error(\"LUARIS_CFF_STATE\") end");

        self.rng.shuffle(&mut route_entries);
        let route_decl = format!("local {routes}={{{}}}\n", route_entries.join(","));
        let extra_guard = if opaque {
            format!("if {routes}[{logical_name}+{MODULUS}]~=({logical_name}*{key_witness_mul}+{key_name}*{witness_mul}+{edge}*7)%{MODULUS} then error(\"LUARIS_CFF_STATE\") end\n")
        } else {
            String::new()
        };
        let route_check = format!("local {edge}={routes}[{logical_name}]\nif {edge}==nil or {routes}[-{logical_name}]~=({edge}*{tag_mul}+{logical_name}*{witness_mul}+{key_name})%{MODULUS} then error(\"LUARIS_CFF_STATE\") end\n{extra_guard}local {successor}=({edge}-{key_name}*{edge_mul}-{edge_add})%{MODULUS}\n{routes}[{logical_name}],{routes}[-{logical_name}],{routes}[{logical_name}+{MODULUS}]=nil,nil,nil\n");
        // Keep the masked state and witness exact rather than reducing them
        // and immediately undoing that reduction on the next iteration. Keys
        // and authenticated successor shares still roll modulo MODULUS. The
        // largest witness is below 2^32, well inside Lua's exact integer range.
        let initial_state = states[0] + initial_key * mask;
        let initial_witness =
            states[0] * witness_mul + initial_key * key_witness_mul + witness_add;
        let source = format!(
            "do\n{route_decl}local {state_name},{key_name},{logical_name},{lane_name},{witness_name}={initial_state},{initial_key},nil,nil,{initial_witness}\nwhile true do\n{logical_name}={state_name}-{key_name}*{mask}\nif {witness_name}~={logical_name}*{witness_mul}+{key_name}*{key_witness_mul}+{witness_add} then error(\"LUARIS_CFF_STATE\") end\n{lane_name}=(({logical_name}*{lane_multiplier}+{lane_increment})%{lane_count})\n{route_check}{lane_chain}\nend\nend\n"
        );
        // The dispatcher is emitted as source, so its keys, route constants,
        // state math and opaque predicates arrive as fresh numeric literals.
        // Tag them internal (the same contract numbers.rs uses on its own
        // output) so the later N2E / MBA / constant-array passes do not
        // re-expand this scaffolding arithmetic. That amplification, once
        // VM-compiled, is what made control-heavy scripts blow up. The
        // flattened structure and behavior are unchanged, and Minify strips
        // the markers from the final output.
        let ast = luaris_ast::parse(&source)
            .expect("generated CFF must parse; refusing to omit protection");
        let ast = MarkInternalNumbers.visit_ast(ast);
        let stmt = ast
            .nodes()
            .stmts()
            .next()
            .cloned()
            .expect("generated CFF dispatch is exactly one statement");
        Some(stmt)
    }

    /// Pick a decoy state distinct from `avoid` when possible.
    fn pick_decoy(&mut self, decoys: &[u64], avoid: u64) -> u64 {
        if decoys.is_empty() {
            return avoid;
        }
        let start = (self.rng.next() as usize) % decoys.len();
        for offset in 0..decoys.len() {
            let candidate = decoys[(start + offset) % decoys.len()];
            if candidate != avoid {
                return candidate;
            }
        }
        decoys[start]
    }
}

/// Tags every numeric literal in a generated dispatcher as internal so the
/// later number / MBA / constant-array passes leave the scaffolding arithmetic
/// alone. Embedded user statements carry only a handful of literals; the bulk
/// (route tables, transitions, opaque predicates) is ours to protect once.
struct MarkInternalNumbers;

impl VisitorMut for MarkInternalNumbers {
    fn visit_token_reference(&mut self, token: TokenReference) -> TokenReference {
        if !matches!(token.token_type(), TokenType::Number { .. }) || is_internal_number(&token) {
            return token;
        }
        let mut trailing: Vec<Token> = token.trailing_trivia().cloned().collect();
        trailing.insert(
            0,
            Token::new(TokenType::MultiLineComment {
                blocks: 0,
                comment: internal_number_marker().into(),
            }),
        );
        TokenReference::new(
            token.leading_trivia().cloned().collect(),
            token.token().clone(),
            trailing,
        )
    }
}

fn eligible(statement: &Stmt) -> bool {
    matches!(
        statement,
        Stmt::Assignment(_) | Stmt::FunctionCall(_) | Stmt::CompoundAssignment(_)
    )
}

fn new_state(
    rng: &mut Rng,
    used: &mut HashSet<u64>,
    required_lane: Option<u64>,
    lane_multiplier: u64,
    lane_increment: u64,
    lane_count: u64,
) -> u64 {
    let span = MODULUS - 2_000;
    let start = rng.next() % span;
    for offset in 0..span {
        let value = 1_000 + (start + offset) % span;
        let lane_matches = required_lane
            .is_none_or(|lane| (value * lane_multiplier + lane_increment) % lane_count == lane);
        if !used.contains(&value) && lane_matches {
            used.insert(value);
            return value;
        }
    }
    panic!("CFF state space exhausted");
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CASE: AtomicU64 = AtomicU64::new(0);

    fn apply(source: &str, seed: u64, config: ControlFlowConfig) -> String {
        let source = source.to_owned();
        std::thread::Builder::new()
            .name("luaris-control-flow-test".to_owned())
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                print(
                    &ControlFlowFlatten::with_config(seed, config)
                        .unwrap()
                        .apply(parse(&source).unwrap()),
                )
            })
            .expect("spawn control-flow test worker")
            .join()
            .expect("control-flow test worker panicked")
    }

    fn run_luau(source: &str) -> Option<std::process::Output> {
        let id = CASE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-control-flow-{}-{id}.luau",
            std::process::id()
        ));
        std::fs::write(&path, source).unwrap();
        let output = Command::new("luau.exe").arg(&path).output();
        let _ = std::fs::remove_file(path);
        match output {
            Ok(output) => Some(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("could not execute Luau: {error}"),
        }
    }

    fn reparses(source: String) -> bool {
        std::thread::Builder::new()
            .name("luaris-control-flow-reparse".to_owned())
            .stack_size(32 * 1024 * 1024)
            .spawn(move || parse(&source).is_ok())
            .expect("spawn control-flow reparse worker")
            .join()
            .expect("control-flow reparse worker panicked")
    }

    fn maximum() -> ControlFlowConfig {
        ControlFlowConfig {
            threshold: 1.0,
            min_run_length: 2,
            max_run_length: 24,
            opaque_predicates: true,
            flatten_loops: true,
        }
    }

    #[test]
    fn owned_kernels_avoid_recursive_cff_but_source_cannot_claim_that_boundary() {
        std::thread::Builder::new().stack_size(32 * 1024 * 1024).spawn(|| {
        struct Kernel;
        impl Transform for Kernel {
            fn name(&self) -> &'static str { "test_kernel" }
            fn apply(&self, ast: Ast) -> Ast {
                let helper = luaris_ast::provenance::mark_generated_kernels(parse(
                    "local function owned(x) x=x+1 x=x*3 x=x-2 return x end\n"
                ).unwrap());
                crate::util::prepend_chunk_prelude(ast, &print(&helper))
            }
        }
        let source = "local function user(--[[!luaris:kernel:0]]x) x=x+1 x=x*3 x=x-2 return x end\nprint(owned(7),user(7))";
        let out = luaris_ast::run(source, &[&Kernel, &ControlFlowFlatten::with_config(71, maximum()).unwrap()]).unwrap();
        assert_eq!(out.matches("while true do").count(), 1, "only the owned helper avoids recursive CFF");
        assert_eq!(String::from_utf8(run_luau(&out).unwrap().stdout).unwrap().replace("\r\n", "\n"), "22\t22\n");
        }).unwrap().join().unwrap();
    }

    #[test]
    fn compound_assignments_headers_and_coroutine_yields_preserve_behavior() {
        let source = "--!strict\nlocal x=0\nlocal function work(...) x+=1 coroutine.yield(...) x*=3 x-=2 print(x) return ... end\nlocal co=coroutine.create(work)\nprint(coroutine.resume(co,7,nil,9))\nprint(coroutine.resume(co))";
        for seed in [0, 1, 71, u64::MAX] {
            let output = apply(source, seed, maximum());
            assert!(output.starts_with("--!strict\n"));
            assert!(output.contains("LUARIS_CFF_STATE"));
            let expected = run_luau(source).expect("CFF parity requires Luau");
            let actual = run_luau(&output).expect("CFF parity requires Luau");
            assert!(
                actual.status.success(),
                "{}",
                String::from_utf8_lossy(&actual.stderr)
            );
            assert_eq!(actual.stdout, expected.stdout);
        }
        assert!(reparses(apply(
            "#!/usr/bin/env luau\nprint(1) print(2)",
            7,
            maximum()
        )));
    }

    #[test]
    fn corrupted_cff_state_fails_before_customer_code() {
        let out = apply("print('customer1') print('customer2')", 7, maximum());
        let line = out
            .lines()
            .find(|line| line.starts_with("local ") && line.contains("nil,nil"))
            .unwrap();
        let state = line
            .strip_prefix("local ")
            .unwrap()
            .split(',')
            .next()
            .unwrap();
        let changed = out.replacen(
            "while true do",
            &format!("{state}={state}+1\nwhile true do"),
            1,
        );
        let harness = format!("local ok,message=pcall(function(...)\n{changed}\nend) print(ok,tostring(message):find('LUARIS_CFF_STATE',1,true)~=nil)");
        let result = run_luau(&harness).expect("CFF corruption test requires Luau");
        assert!(result.status.success());
        assert_eq!(
            String::from_utf8(result.stdout)
                .unwrap()
                .replace("\r\n", "\n"),
            "false\ttrue\n"
        );
    }

    #[test]
    fn cff_respects_register_budgets_type_functions_and_token_offsets() {
        std::thread::Builder::new().stack_size(256 * 1024 * 1024).spawn(|| {
            let names = (0..190).map(|n| format!("v{n}")).collect::<Vec<_>>().join(",");
            let source = format!("type function Identity(t) local a=t a=t a=t return a end\nlocal {names}\nv0=1 v0+=2 print(v0)");
            let ast = ControlFlowFlatten::with_config(71, maximum()).unwrap().apply(parse(&source).unwrap());
            assert!(!print(&ast).contains("LUARIS_CFF_STATE"));
            let normal = "local x=0\nx+=1 x*=7 print(x)\n";
            let ast = ControlFlowFlatten::with_config(71, maximum()).unwrap().apply(parse(normal).unwrap());
            let output = print(&crate::minify::Minify.apply(crate::rename::Rename { seed: 9 }.apply(ast)));
            let result = run_luau(&output).expect("CFF composition requires Luau");
            assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
            assert_eq!(result.stdout, run_luau(normal).unwrap().stdout);
        }).unwrap().join().unwrap();
    }

    #[test]
    fn validates_every_public_bound() {
        for invalid in [
            ControlFlowConfig {
                threshold: f64::NAN,
                ..maximum()
            },
            ControlFlowConfig {
                threshold: 1.1,
                ..maximum()
            },
            ControlFlowConfig {
                min_run_length: 1,
                ..maximum()
            },
            ControlFlowConfig {
                max_run_length: 25,
                ..maximum()
            },
            ControlFlowConfig {
                min_run_length: 8,
                max_run_length: 7,
                ..maximum()
            },
        ] {
            assert!(ControlFlowFlatten::with_config(1, invalid).is_err());
        }
    }

    #[test]
    fn zero_threshold_is_byte_lossless() {
        let source = "local x=0\nx=x+1\nprint(x)\nprint(x+1)\n";
        let output = apply(
            source,
            1,
            ControlFlowConfig {
                threshold: 0.0,
                ..maximum()
            },
        );
        assert_eq!(output, source);
    }

    #[test]
    fn flattens_eligible_runs_into_keyed_multi_lane_dispatch() {
        let output = apply(
            "local x=0\nx=x+1\nprint(x)\nx=x+2\nprint(x)\n",
            7,
            maximum(),
        );
        assert!(output.contains("while true do"));
        assert!(output.contains(&MODULUS.to_string()));
        assert!(output.matches("elseif").count() >= 2);
        assert!(reparses(output.clone()), "must reparse: {output}");
    }

    #[test]
    fn seed_is_deterministic_and_polymorphic() {
        let source = "local x=0\nx=x+1\nprint(x)\nx=x+2\nprint(x)\n";
        assert_eq!(apply(source, 5, maximum()), apply(source, 5, maximum()));
        assert_ne!(apply(source, 5, maximum()), apply(source, 6, maximum()));
    }

    #[test]
    fn nested_calls_and_assignments_are_behaviorally_identical() {
        let source = r#"
local total=0
local function add(v)
 total=total+v
 print("step",total)
 total=total*2
 print("double",total)
end
add(3)
total=total+4
print("final",total)
"#;
        let output = apply(source, 91, maximum());
        let (Some(expected), Some(actual)) = (run_luau(source), run_luau(&output)) else {
            return;
        };
        assert!(expected.status.success());
        assert!(
            actual.status.success(),
            "{}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(expected.stdout, actual.stdout);
        assert_eq!(expected.stderr, actual.stderr);
    }

    #[test]
    fn opaque_predicates_setting_changes_shape_not_behavior() {
        let source = "local x=0\nx=x+1\nprint(x)\nx=x+2\nprint(x)\n";
        let opaque = apply(source, 4, maximum());
        let plain = apply(
            source,
            4,
            ControlFlowConfig {
                opaque_predicates: false,
                ..maximum()
            },
        );
        assert_ne!(opaque, plain);
        assert!(opaque.matches("%2").count() > plain.matches("%2").count());
    }

    #[test]
    fn opaque_flattening_authenticates_and_consumes_successor_records() {
        let source = "local x=0\nx=x+1\nx=x+2\nx=x+3\nprint(x)\n";
        let opaque = apply(source, 21, maximum());
        assert!(
            !opaque.contains("={},{}"),
            "no constant table-identity predicate"
        );
        assert!(
            opaque.contains("=nil,nil,nil"),
            "successor records must be consumed"
        );
        assert!(!opaque.contains("LUARIS_CFF_DECOY"));
        // The explicit non-opaque policy still selects its requested decoy form.
        let plain = apply(
            source,
            21,
            ControlFlowConfig {
                opaque_predicates: false,
                ..maximum()
            },
        );
        assert!(plain.contains("LUARIS_CFF_DECOY"));
        assert!(!plain.contains("={},{}"));

        // Behavior is preserved end to end.
        let Some(expected) = run_luau(source) else {
            return;
        };
        let actual = run_luau(&opaque).expect("CFF parity requires Luau");
        assert!(
            actual.status.success(),
            "{}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(expected.stdout, actual.stdout);
    }

    #[test]
    fn loop_bodies_skip_flattening_by_default_and_flatten_when_forced() {
        // The only flattenable run (three assignments) is inside the loop body;
        // the chunk's own statements are not an eligible run.
        let source = "local x=0\nfor i=1,3 do\nx=x+1\nx=x+2\nx=x+3\nend\nprint(x)\n";

        // Default: loop bodies are left for the VM, so nothing here is flattened.
        let skipped = apply(
            source,
            7,
            ControlFlowConfig {
                opaque_predicates: false,
                flatten_loops: false,
                ..maximum()
            },
        );
        assert!(
            !skipped.contains("LUARIS_CFF_DECOY"),
            "loop body must not be flattened by default:\n{skipped}"
        );

        // The TRANSFORM(CONTROL_FLOW) override path flattens loop bodies too.
        let forced = apply(
            source,
            7,
            ControlFlowConfig {
                opaque_predicates: false,
                flatten_loops: true,
                ..maximum()
            },
        );
        assert!(
            forced.contains("LUARIS_CFF_DECOY"),
            "flatten_loops must flatten the loop body:\n{forced}"
        );

        // Both are behavior-identical to the original.
        if let Some(expected) = run_luau(source) {
            for variant in [&skipped, &forced] {
                let actual = run_luau(variant).expect("CFF parity requires Luau");
                assert!(
                    actual.status.success(),
                    "{}",
                    String::from_utf8_lossy(&actual.stderr)
                );
                assert_eq!(expected.stdout, actual.stdout);
            }
        }
    }

    #[test]
    fn callbacks_defined_inside_loops_retain_their_own_control_flow_protection() {
        let source = "local callbacks={} local x=0 for i=1,3 do callbacks[i]=function() x=x+1 x=x*3 x=x-2 return x end x=x+1 x=x+1 x=x+1 end print(callbacks[1](),callbacks[2](),callbacks[3](),x)";
        let output = apply(source, 71, ControlFlowConfig { flatten_loops: false, ..maximum() });
        assert_eq!(output.matches("while true do").count(), 1);
        let expected = run_luau(source).expect("callback CFF parity requires Luau");
        let actual = run_luau(&output).expect("callback CFF parity requires Luau");
        assert!(actual.status.success(), "{}", String::from_utf8_lossy(&actual.stderr));
        assert_eq!(actual.stdout, expected.stdout);
    }
}
