//! Sealed constant records with lazy authenticated reads and per-read resealing.
//! Legacy selection, placement, encoding and wrapper options remain supported.

use std::collections::{HashMap, HashSet};

use luaris_ast::Transform;
use full_moon::ast::{Ast, Expression, TableConstructor};
use full_moon::node::Node;
use full_moon::tokenizer::TokenType;
use full_moon::visitors::VisitorMut;

use crate::namegen::NameGen;
use crate::numbers::{is_internal_number, is_internal_number_comment};
use crate::rng::Rng;
use crate::scope::{all_identifier_texts, for_each_token};
use crate::string_encrypt::{expression_string_bytes, lua_bytes};
use crate::util::{graft_trailing, parse_expr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstantArrayEncoding {
    None,
    Base64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ConstantArrayConfig {
    pub threshold: f64,
    pub strings_only: bool,
    pub shuffle: bool,
    pub rotate: bool,
    pub local_wrapper_threshold: f64,
    pub local_wrapper_count: usize,
    pub local_wrapper_arg_count: usize,
    pub max_wrapper_offset: i64,
    pub encoding: ConstantArrayEncoding,
}

impl Default for ConstantArrayConfig {
    fn default() -> Self {
        Self {
            threshold: 1.0,
            strings_only: false,
            shuffle: true,
            rotate: true,
            local_wrapper_threshold: 1.0,
            local_wrapper_count: 0,
            local_wrapper_arg_count: 10,
            max_wrapper_offset: 65_535,
            encoding: ConstantArrayEncoding::Base64,
        }
    }
}

impl ConstantArrayConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [
            ("threshold", self.threshold),
            ("localWrapperThreshold", self.local_wrapper_threshold),
        ] {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Err(format!("{name} must be between 0 and 1"));
            }
        }
        if self.local_wrapper_count > 8 {
            return Err("localWrapperCount must be between 0 and 8".to_owned());
        }
        if !(1..=64).contains(&self.local_wrapper_arg_count) {
            return Err("localWrapperArgCount must be between 1 and 64".to_owned());
        }
        if !(0..=65_535).contains(&self.max_wrapper_offset) {
            return Err("maxWrapperOffset must be between 0 and 65535".to_owned());
        }
        Ok(())
    }
}

pub struct ConstantArray {
    pub seed: u64,
}

pub struct ConfiguredConstantArray {
    seed: u64,
    config: ConstantArrayConfig,
}

impl ConstantArray {
    pub fn with_config(
        seed: u64,
        config: ConstantArrayConfig,
    ) -> Result<ConfiguredConstantArray, String> {
        config.validate()?;
        Ok(ConfiguredConstantArray { seed, config })
    }
}

impl Transform for ConstantArray {
    fn name(&self) -> &'static str {
        "constant_array"
    }

    fn apply(&self, ast: Ast) -> Ast {
        ConfiguredConstantArray {
            seed: self.seed,
            config: ConstantArrayConfig::default(),
        }
        .apply(ast)
    }
}

impl Transform for ConfiguredConstantArray {
    fn name(&self) -> &'static str {
        "constant_array"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let mut collector = CandidateCollector {
            strings_only: self.config.strings_only,
            internal_numbers: internal_number_offsets(&ast),
            items: Vec::new(),
            data_depth: 0,
        };
        let ast = collector.visit_ast(ast);
        if collector.items.is_empty() {
            return ast;
        }
        let mut counts = HashMap::new();
        for item in &collector.items {
            *counts.entry(item.key.clone()).or_insert(0usize) += 1;
        }

        let mut rng = Rng::new(self.seed ^ 0x43_4f_4e_53_54);
        let mut selected_offsets = HashSet::new();
        let mut values = Vec::new();
        let mut seen = HashSet::new();
        for item in &collector.items {
            if should_extract(&item.key, counts[&item.key])
                && selected(&mut rng, self.config.threshold)
            {
                selected_offsets.insert(item.offset);
                if seen.insert(item.key.clone()) {
                    values.push(item.key.clone());
                }
            }
        }
        if values.is_empty() {
            return ast;
        }
        if self.config.shuffle {
            rng.shuffle(&mut values);
        }

        let mut alphabet =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec();
        rng.shuffle(&mut alphabet);
        let mut table_sources: Vec<String> = values
            .iter()
            .map(|key| match (key, self.config.encoding) {
                (ConstantKey::String(bytes), ConstantArrayEncoding::Base64) => {
                    lua_bytes(&base64_no_padding(bytes, &alphabet))
                }
                (ConstantKey::String(bytes), ConstantArrayEncoding::None) => lua_bytes(bytes),
                (ConstantKey::Scalar(source), _) => source.clone(),
            })
            .collect();

        let mut slots = HashMap::new();
        for (index, value) in values.iter().enumerate() {
            slots.insert(value.clone(), index + 1);
        }

        let shift = if self.config.rotate && table_sources.len() > 1 {
            rng.next() as usize % (table_sources.len() - 1) + 1
        } else {
            0
        };
        if shift > 0 {
            table_sources.rotate_right(shift);
        }

        let mut reserved = all_identifier_texts(&ast);
        // Getter/wrapper locals must not shadow the generated array or decoder.
        reserved.extend(["_i".to_owned(), "_v".to_owned()]);
        reserved.extend((0..self.config.local_wrapper_arg_count).map(|i| format!("_a{i}")));
        let mut names = NameGen::new(self.seed ^ 0x41_52_52_41_59, reserved);
        let array_name = names.fresh();
        let getter_name = names.fresh();
        let wrapper_table = names.fresh();
        let wrapper_offset = random_offset(&mut rng, self.config.max_wrapper_offset);
        let wrapper_specs = build_wrappers(&mut rng, &self.config, self.seed);

        let ast = ConstantReplace {
            slots,
            selected_offsets,
            getter_name: getter_name.clone(),
            wrapper_table: wrapper_table.clone(),
            wrapper_offset,
            config: &self.config,
            wrappers: &wrapper_specs,
            rng,
            data_depth: 0,
        }
        .visit_ast(ast);

        let key = 1 + rng_value(self.seed, 0x4B45_59) % 16_777_212;
        let record_seed = 1 + rng_value(self.seed, 0x5345_414C) % 16_777_212;
        let records = crate::vm_codec::seal_constants(&table_sources, key, record_seed);
        let data_marker=luaris_ast::provenance::generated_data_table_marker();
        let codec_name = names.fresh();
        let decoder_name = names.fresh();
        let mut prelude =
            crate::vm_codec::literal_runtime(&codec_name, "error", self.seed ^ 0x5245_434F_5244);
        // Build opaque records in an owned kernel instead of virtualizing each cipher word.
        prelude.push_str(&format!(
            "\nlocal {array_name}={codec_name}[2]((function() return {{{data_marker}{records}}} end)(),{key},{record_seed},nil,true)\n"
        ));
        let count = table_sources.len();
        let slot = if shift > 0 {
            format!("((_i+({wrapper_offset})-1+{shift})%{count}+1)")
        } else {
            format!("(_i+({wrapper_offset}))")
        };
        // A private reader capability performs the same generation checks,
        // two-limb authentication and per-read resealing as the proxy. Avoid
        // a metatable forwarding closure (and its extra VM invocation) on each
        // access, just as the lexical string pool already does.
        let getter_body = if self.config.encoding == ConstantArrayEncoding::Base64 {
            prelude.push_str(&render_decoder(&decoder_name, &alphabet));
            format!("local _v={array_name}({slot}) if type(_v)==\"string\" then return {decoder_name}(_v) end return _v")
        } else {
            format!("return {array_name}({slot})")
        };
        prelude.push_str(&format!("local {getter_name}=function(_i){getter_body} end\n"));
        if !wrapper_specs.is_empty() {
            prelude.push_str(&format!(
                "local {wrapper_table}={{{}}}\n",
                wrapper_specs
                    .iter()
                    // Preserve all weighted arguments, offsets and rotation;
                    // the forwarding getter contributes no additional check.
                    .map(|wrapper| format!("function({})local _i={} {getter_body} end", wrapper.parameters, wrapper.expression))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }

        // Large-input plans place ConstantArray before the VM. Its decoder
        // must use the same authenticated bulk-operation lowering as the
        // string pool, rather than interpreting each byte's arithmetic again.
        // Annotate only the freshly generated helpers, never customer code.
        let prelude = luaris_ast::print(&luaris_ast::provenance::mark_generated_kernels(
            luaris_ast::parse(&prelude).expect("owned constant kernel must parse"),
        ));
        crate::util::prepend_chunk_prelude(ast, &prelude)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum ConstantKey {
    String(Vec<u8>),
    Scalar(String),
}

struct Candidate {
    offset: usize,
    key: ConstantKey,
}

fn candidate(expression: &Expression, strings_only: bool) -> Option<Candidate> {
    let offset = expression.tokens().next()?.token().start_position().bytes();
    if let Some(bytes) = expression_string_bytes(expression) {
        return Some(Candidate {
            offset,
            key: ConstantKey::String(bytes),
        });
    }
    if strings_only {
        return None;
    }
    match expression {
        Expression::Number(token) if !is_internal_number(token) => Some(Candidate {
            offset,
            key: ConstantKey::Scalar(token.token().to_string()),
        }),
        Expression::Symbol(token)
            if matches!(token.token().to_string().as_str(), "true" | "false") =>
        {
            Some(Candidate {
                offset,
                key: ConstantKey::Scalar(token.token().to_string()),
            })
        }
        _ => None,
    }
}

fn internal_number_offsets(ast: &Ast) -> HashSet<usize> {
    // Source-order token walk with a marker state machine, over the O(n) flat
    // token stream instead of `Node::tokens()` (O(n^2) on the wide numeric
    // tables this very pass emits). The marker is a `--[[..]]` comment adjacent
    // to its numeric leaf: it precedes the number (leading trivia -> mark the
    // next number) or immediately follows it (trailing trivia -> mark that
    // number). Whitespace is ignored so it can't break that adjacency.
    let mut offsets = HashSet::new();
    let mut pending_marker = false;
    let mut last_number: Option<usize> = None;
    for_each_token(ast, |token| {
        let token_type = token.token_type();
        if matches!(token_type, TokenType::Whitespace { .. }) {
            return;
        }
        if matches!(token_type, TokenType::Number { .. }) {
            let offset = token.start_position().bytes();
            if pending_marker {
                offsets.insert(offset);
                pending_marker = false;
            }
            last_number = Some(offset);
            return;
        }
        if matches!(
            token_type,
            TokenType::SingleLineComment { .. } | TokenType::MultiLineComment { .. }
        ) {
            if is_internal_number_comment(token) {
                match last_number {
                    Some(offset) => {
                        offsets.insert(offset);
                    }
                    None => pending_marker = true,
                }
            }
            last_number = None;
            return;
        }
        // Any other syntax leaf ends both the "next number" and the
        // "immediately preceding number" adjacency windows.
        pending_marker = false;
        last_number = None;
    });
    offsets
}

fn should_extract(key: &ConstantKey, count: usize) -> bool {
    match key {
        ConstantKey::String(value) => {
            let length = value.len();
            let entropy = byte_entropy(value);
            if length <= 2 {
                count >= 4
            } else if length <= 4 {
                count >= 3
            } else if length <= 6 {
                count >= 2 || entropy <= 0.42
            } else if count >= 2 || (length >= 16 && entropy <= 0.72) {
                true
            } else {
                length >= 24
            }
        }
        ConstantKey::Scalar(source) if matches!(source.as_str(), "true" | "false") => count >= 6,
        ConstantKey::Scalar(source) => count >= 3 || (source.len() >= 6 && count >= 2),
    }
}

fn byte_entropy(bytes: &[u8]) -> f64 {
    let unique = bytes.iter().copied().collect::<HashSet<_>>().len();
    unique as f64 / bytes.len().max(1) as f64
}

fn selected(rng: &mut Rng, threshold: f64) -> bool {
    threshold >= 1.0 || (threshold > 0.0 && (rng.next() as f64) / (u64::MAX as f64) <= threshold)
}

fn random_offset(rng: &mut Rng, maximum: i64) -> i64 {
    if maximum == 0 {
        0
    } else {
        (rng.next() % (maximum as u64 * 2 + 1)) as i64 - maximum
    }
}

struct WrapperSpec {
    arg_index: usize,
    offset: i64,
    bias: i64,
    weights: Vec<i64>,
    parameters: String,
    expression: String,
}

fn build_wrappers(rng: &mut Rng, config: &ConstantArrayConfig, seed:u64) -> Vec<WrapperSpec> {
    (0..config.local_wrapper_count)
        .map(|wrapper_index| {
            let arg_index = rng.next() as usize % config.local_wrapper_arg_count;
            let local_offset = random_offset(rng, config.max_wrapper_offset);
            let args: Vec<String> = (0..config.local_wrapper_arg_count)
                .map(|index| format!("_a{index}"))
                .collect();
            let weights = (0..config.local_wrapper_arg_count)
                .map(|index| {
                    if index == arg_index {
                        1
                    } else {
                        3 + (rng.next() % 249) as i64
                    }
                })
                .collect::<Vec<_>>();
            let total=weights.iter().sum::<i64>();
            // Translate the existing shares, preserving every coefficient and RNG draw.
            let bias=if config.local_wrapper_arg_count<=16 {
                1024*total+2*config.max_wrapper_offset+1
                    +(rng_value(seed,0x4249_4153_5348_4152^(wrapper_index as u64).wrapping_mul(0x9E37_79B9))%65_536)as i64
            }else{0};
            let expression = weights
                .iter()
                .enumerate()
                .map(|(index, weight)| format!("_a{index}*{weight}"))
                .collect::<Vec<_>>()
                .join("+");
            WrapperSpec {
                arg_index,
                offset: local_offset,
                bias,
                weights,
                parameters: args.join(","),
                expression: format!("({expression})+({})",local_offset-bias*total),
            }
        })
        .collect()
}

fn rng_value(seed: u64, domain: u64) -> u64 {
    Rng::new(seed ^ domain).next()
}

fn render_decoder(name: &str, alphabet: &[u8]) -> String {
    format!(
        r#"local {name}=(function()
local _rev={{}} local _a={alphabet} for _i=1,#_a do _rev[string.byte(_a,_i)]=_i-1 end
return function(_s) local _acc,_bits=0,0 local _o,_n={{}},0
for _i=1,#_s do local _v=_rev[string.byte(_s,_i)] if _v==nil then error("LUARIS_CONSTANT_RECORD",0) end
_acc=_acc*64+_v _bits=_bits+6 if _bits>=8 then _bits=_bits-8 _n=_n+1 _o[_n]=string.char(math.floor(_acc/(2^_bits))%256) _acc=_acc%(2^_bits) end end
return table.concat(_o) end end)()"#,
        alphabet = lua_bytes(alphabet),
    )
}

fn base64_no_padding(input: &[u8], alphabet: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity((input.len() * 4).div_ceil(3));
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in input {
        accumulator = (accumulator << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            output.push(alphabet[((accumulator >> bits) & 63) as usize]);
            accumulator &= (1u32 << bits).wrapping_sub(1);
        }
    }
    if bits > 0 {
        output.push(alphabet[((accumulator << (6 - bits)) & 63) as usize]);
    }
    output
}

struct CandidateCollector {
    strings_only: bool,
    internal_numbers: HashSet<usize>,
    items: Vec<Candidate>,
    data_depth: usize,
}

impl VisitorMut for CandidateCollector {
    fn visit_table_constructor(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 || luaris_ast::provenance::is_generated_data_table(&table) {self.data_depth+=1;}
        table
    }
    fn visit_table_constructor_end(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 {self.data_depth-=1;}table
    }
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        if self.data_depth>0 {return expression;}
        if matches!(&expression, Expression::Number(token)
            if self.internal_numbers.contains(&token.token().start_position().bytes()))
        {
            return expression;
        }
        if let Some(item) = candidate(&expression, self.strings_only) {
            self.items.push(item);
        }
        expression
    }
}

struct ConstantReplace<'a> {
    slots: HashMap<ConstantKey, usize>,
    selected_offsets: HashSet<usize>,
    getter_name: String,
    wrapper_table: String,
    wrapper_offset: i64,
    config: &'a ConstantArrayConfig,
    wrappers: &'a [WrapperSpec],
    rng: Rng,
    data_depth: usize,
}

impl VisitorMut for ConstantReplace<'_> {
    fn visit_table_constructor(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 || luaris_ast::provenance::is_generated_data_table(&table) {self.data_depth+=1;}
        table
    }
    fn visit_table_constructor_end(&mut self, table: TableConstructor) -> TableConstructor {
        if self.data_depth>0 {self.data_depth-=1;}table
    }
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        if self.data_depth>0 {return expression;}
        let Some(item) = candidate(&expression, self.config.strings_only) else {
            return expression;
        };
        if !self.selected_offsets.contains(&item.offset) {
            return expression;
        }
        let Some(slot) = self.slots.get(&item.key).copied() else {
            return expression;
        };
        let source = if self.config.local_wrapper_count > 0
            && selected(&mut self.rng, self.config.local_wrapper_threshold)
        {
            let wrapper_index = self.rng.next() as usize % self.wrappers.len();
            let wrapper = &self.wrappers[wrapper_index];
            let wanted = slot as i64 - self.wrapper_offset - wrapper.offset;
            // Every argument contributes. Solve one share only after assigning
            // the others; there is no distinguished payload argument among
            // inert noise arguments for an upstream wrapper stripper to select.
            let mut args = (0..self.config.local_wrapper_arg_count)
                .map(|_| (self.rng.next() % 2049) as i64 - 1024)
                .collect::<Vec<_>>();
            args[wrapper.arg_index] = 0;
            args[wrapper.arg_index] = wanted
                - args
                    .iter()
                    .zip(&wrapper.weights)
                    .map(|(value, weight)| value * weight)
                    .sum::<i64>();
            format!(
                "{}[{}]({})",
                self.wrapper_table,
                wrapper_index + 1,
                args.iter()
                    .map(|value|(value+wrapper.bias).to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        } else {
            format!(
                "{}({})",
                self.getter_name,
                slot as i64 - self.wrapper_offset
            )
        };
        let trailing = expression
            .tokens()
            .last()
            .map(|token| token.trailing_trivia().cloned().collect())
            .unwrap_or_default();
        graft_trailing(
            // A literal always contributes exactly one value, including in
            // final argument/return/table positions. Keep that arity in the AST
            // so VM lowering never needs an expandable helper-call tuple.
            parse_expr(&format!("({source})")).expect("generated constant access must parse"),
            trailing,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::minify::Minify;
    use crate::numbers::INTERNAL_NUMBER_MARKER;
    use luaris_ast::{parse, print};

    fn large_stack<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(test)
            .unwrap()
            .join()
            .unwrap()
    }

    const SCALAR_SOURCE: &str = r#"
local function __constant_customer_probe()
 local function count(...) return select('#',...),... end
 local function returned() return 'SCALAR_RETURN_SECRET' end
 local t={11,'SCALAR_TABLE_SECRET'}
 local a,b,c='SCALAR_ASSIGN_SECRET'
 local n=select('#',returned())
 local m,x,y,z=count(11,'SCALAR_ARGUMENT_SECRET')
 return n,m,t[2],t[3],t[4],a,b,c
end
return __constant_customer_probe()
"#;

    fn scalar_access_control(ast: Ast) -> Ast {
        struct Bare;
        impl VisitorMut for Bare {
            fn visit_expression_end(&mut self,value:Expression)->Expression {
                match value {
                    Expression::Parentheses {expression,..} if matches!(&*expression,Expression::FunctionCall(_))=>*expression,
                    other=>other,
                }
            }
        }
        // This fixture's original expressions contain no parenthesized calls;
        // stripping generated call parentheses recreates the previous emitter.
        Bare.visit_ast(ast)
    }

    #[test]
    fn wrapper_share_bias_is_bijective_exact_and_preserves_existing_random_draws() {
        use crate::onyx_vm::language::tests::execute;
        let mut fixture=String::new();
        for seed in [1,73,991,u64::MAX] {for arguments in [1,6,16,17,64] {for maximum in [0,65_535] {
            let config=ConstantArrayConfig {local_wrapper_count:2,local_wrapper_arg_count:arguments,max_wrapper_offset:maximum,..Default::default()};
            let mut rng=Rng::new(seed);let mut control=Rng::new(seed);
            let specs=build_wrappers(&mut rng,&config,seed);
            for wrapper in specs {
                assert_eq!(wrapper.arg_index,control.next()as usize%arguments);
                assert_eq!(wrapper.offset,random_offset(&mut control,maximum));
                for (index,&weight) in wrapper.weights.iter().enumerate() {
                    assert_eq!(weight,if index==wrapper.arg_index {1}else{3+(control.next()%249)as i64});
                }
                assert_eq!(wrapper.bias>0,arguments<=16);
                let total=wrapper.weights.iter().sum::<i64>();
                if arguments>16 {assert_eq!(wrapper.expression,format!("({})+({})",wrapper.weights.iter().enumerate().map(|(i,w)|format!("_a{i}*{w}")).collect::<Vec<_>>().join("+"),wrapper.offset));}
                for slot in [1,16_777_211] {for global in [-maximum,maximum] {for noise in [-1024,1024] {
                    let mut old=vec![noise;arguments];old[wrapper.arg_index]=0;
                    old[wrapper.arg_index]=slot-global-wrapper.offset-old.iter().zip(&wrapper.weights).map(|(v,w)|v*w).sum::<i64>();
                    let biased=old.iter().map(|v|v+wrapper.bias).collect::<Vec<_>>();
                    assert!(old.iter().zip(&biased).all(|(a,b)|b-wrapper.bias==*a));
                    if arguments<=16 {assert!(biased.iter().all(|&v|v>0));}
                    let sum=biased.iter().zip(&wrapper.weights).map(|(v,w)|i128::from(*v)*i128::from(*w)).sum::<i128>();
                    let offset=i128::from(wrapper.offset)-i128::from(wrapper.bias)*i128::from(total);
                    assert_eq!(sum+offset,i128::from(slot-global));
                    let bound=biased.iter().zip(&wrapper.weights).map(|(v,w)|(i128::from(*v)*i128::from(*w)).abs()).sum::<i128>()+offset.abs();
                    assert!(bound<(1i128<<53));
                    let args=biased.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
                    fixture.push_str(&format!("do local function f({})return {} end assert(f({args})=={}) ",wrapper.parameters,wrapper.expression,slot-global));
                    if slot==1 && global==maximum && noise==1024 {
                        for (index,&weight) in wrapper.weights.iter().enumerate() {
                            let mut changed=biased.clone();changed[index]+=1;
                            let changed=changed.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
                            fixture.push_str(&format!("assert(f({changed})=={}) ",slot-global+weight));
                        }
                    }
                    fixture.push_str("end\n");
                }}}
            }
            assert_eq!(rng.next(),control.next());
        }}}
        fixture.push_str("return true");
        for lua51 in [false,true] {assert_eq!(execute(&fixture,lua51),execute("return true",lua51));}
    }

    #[test]
    fn positive_weighted_calls_enable_existing_bound_fusion_and_reduce_vm_rows() {
        use crate::onyx_vm::language::{self,Body,Operation,Prototype};
        fn sizes(prototype:&Prototype)->(usize,usize) {
            let mut result=if let Body::Graph(graph)=&prototype.body {
                (graph.blocks.iter().map(|b|b.instructions.len()).sum(),graph.blocks.iter().flat_map(|b|&b.instructions).filter(|i|matches!(i.operation,Operation::BoundCall {..})).count())
            }else{(0,0)};
            for child in &prototype.children {let other=sizes(child);result.0+=other.0;result.1+=other.1;}result
        }
        large_stack(|| {
            let config=ConstantArrayConfig {local_wrapper_count:1,local_wrapper_arg_count:6,..Default::default()};
            let wrapper=build_wrappers(&mut Rng::new(771),&config,73).remove(0);
            let old_expression=format!("({})+({})",wrapper.weights.iter().enumerate().map(|(i,w)|format!("_a{i}*{w}")).collect::<Vec<_>>().join("+"),wrapper.offset);
            let mut results=Vec::new();
            for biased in [false,true] {
                let scope=luaris_ast::provenance::build_scope("local function work() end");
                let expression=if biased {&wrapper.expression}else{&old_expression};
                let helper=luaris_ast::provenance::mark_generated_kernels(parse(&format!("local wrappers={{function({}) return {expression} end}}\n",wrapper.parameters)).unwrap());
                let mut source=String::from("local function work() local total=0\n");
                for wanted in 1..=24 {
                    let mut args=vec![-17;6];args[wrapper.arg_index]=0;
                    args[wrapper.arg_index]=wanted-wrapper.offset-args.iter().zip(&wrapper.weights).map(|(v,w)|v*w).sum::<i64>();
                    if biased {for value in &mut args {*value+=wrapper.bias;}}
                    source.push_str(&format!("total=total+(wrappers[1]({}))\n",args.iter().map(ToString::to_string).collect::<Vec<_>>().join(",")));
                }
                source.push_str("return total end return work()");
                let ast=crate::util::prepend_chunk_prelude(parse(&source).unwrap(),&print(&helper));
                let program=language::compile_block(ast.nodes(),false).unwrap();results.push(sizes(&program.root));drop(scope);
            }
            assert!(results[1].0<results[0].0 && results[1].1>results[0].1,"old/new VM rows and BoundCall counts: {results:?}");
        });
    }

    #[test]
    fn biased_weighted_wrappers_keep_scalar_arity_yields_and_all_eight_vm_results() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        large_stack(|| {
            let source=SCALAR_SOURCE.replace("return __constant_customer_probe()",r#"local co=coroutine.create(function() coroutine.yield('CONSTANT_BIAS_PAUSED') return __constant_customer_probe() end)
local ok,phase=coroutine.resume(co) assert(ok and phase=='CONSTANT_BIAS_PAUSED')
local done,a,b,c,d,e,f,g,h=coroutine.resume(co) assert(done)
return done,a,b,c,d,e,f,g,h,coroutine.status(co)"#);
            let _scope=luaris_ast::provenance::build_scope(&source);
            let ast=ConstantArray::with_config(73,ConstantArrayConfig {
                threshold:1.0,strings_only:true,local_wrapper_threshold:1.0,local_wrapper_count:2,local_wrapper_arg_count:6,
                encoding:ConstantArrayEncoding::Base64,rotate:true,shuffle:true,..Default::default()
            }).unwrap().apply(parse(&source).unwrap());
            let table=ast.nodes().stmts().find_map(|statement| {
                let full_moon::ast::Stmt::LocalAssignment(local)=statement else{return None;};
                let Expression::TableConstructor(table)=local.expressions().iter().next()? else{return None;};
                table.fields().iter().any(|field|matches!(field,full_moon::ast::Field::NoKey(Expression::Function(function)) if function.body().parameters().len()==6 && luaris_ast::provenance::is_generated_kernel(function.body())))
                    .then(||local.names().iter().next().unwrap().token().to_string())
            }).expect("weighted native wrapper table");
            let marker="local function __constant_customer_probe";
            let hook=format!("for i=1,#{table} do local saved={table}[i] {table}[i]=function(...) return saved(...),nil,false end end\n{marker}");
            let fixed=print(&ast).replacen(marker,&hook,1);
            let bare=print(&scalar_access_control(ast)).replacen(marker,&hook,1);
            assert!(fixed.contains("local saved="));
            for lua51 in [false,true] {
                let expected=execute(&source,lua51);assert_eq!(execute(&fixed,lua51),expected);assert_ne!(execute(&bare,lua51),expected);
                for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(parse(&fixed).unwrap()));
                    assert_eq!(execute(&output,lua51),expected,"{implementation:?}/{lua51}");
                }
            }
        });
    }

    #[test]
    fn scalar_access_parentheses_enforce_one_value_even_if_getter_returns_extras() {
        use crate::onyx_vm::language::tests::execute;
        large_stack(|| {
            for encoding in [ConstantArrayEncoding::None,ConstantArrayEncoding::Base64] {
                let _scope=luaris_ast::provenance::build_scope(SCALAR_SOURCE);
                let ast=ConstantArray::with_config(73,ConstantArrayConfig {
                    threshold:1.0,strings_only:true,encoding,local_wrapper_count:0,rotate:true,..Default::default()
                }).unwrap().apply(parse(SCALAR_SOURCE).unwrap());
                let getter=ast.nodes().stmts().find_map(|statement| {
                    let full_moon::ast::Stmt::LocalAssignment(local)=statement else{return None;};
                    let Expression::Function(function)=local.expressions().iter().next()? else{return None;};
                    luaris_ast::provenance::is_generated_kernel(function.body())
                        .then(||local.names().iter().next().unwrap().token().to_string())
                }).expect("owned top-level constant getter");
                let hook=format!("local __saved_constant_getter={getter}\n{getter}=function(...) return __saved_constant_getter(...),nil,false end\nlocal function __constant_customer_probe");
                let fixed=print(&ast).replacen("local function __constant_customer_probe",&hook,1);
                let bare=print(&scalar_access_control(ast)).replacen("local function __constant_customer_probe",&hook,1);
                assert!(fixed.contains("__saved_constant_getter"));
                for lua51 in [false,true] {
                    let expected=execute(SCALAR_SOURCE,lua51);
                    assert_eq!(execute(&fixed,lua51),expected,"{encoding:?}/{lua51}");
                    assert_ne!(execute(&bare,lua51),expected,"bare getter must expose the extra returned values");
                }
            }
        });
    }

    #[test]
    fn scalar_access_parentheses_reduce_tuple_lowering_and_keep_all_eight_vm_results() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::{self,Body,Operation,Prototype,CallResults};
        fn tuple_calls(prototype:&Prototype)->usize {
            let count=if let Body::Graph(graph)=&prototype.body {
                graph.blocks.iter().flat_map(|block|&block.instructions).filter(|instruction|matches!(instruction.operation,
                    Operation::Call {results:CallResults::Tuple,..}|Operation::BoundCall {results:CallResults::Tuple,..})).count()
            }else{0};
            count+prototype.children.iter().map(tuple_calls).sum::<usize>()
        }
        large_stack(|| {
            for wrappers in [0,2] {
                let _scope=luaris_ast::provenance::build_scope(SCALAR_SOURCE);
                let ast=ConstantArray::with_config(73,ConstantArrayConfig {
                    threshold:1.0,strings_only:true,encoding:ConstantArrayEncoding::Base64,
                    rotate:true,shuffle:true,local_wrapper_count:wrappers,local_wrapper_arg_count:6,
                    local_wrapper_threshold:1.0,..Default::default()
                }).unwrap().apply(parse(SCALAR_SOURCE).unwrap());
                let control=scalar_access_control(ast.clone());
                for lua51 in [false,true] {
                    let fixed=language::compile_block(ast.nodes(),lua51).unwrap();
                    let bare=language::compile_block(control.nodes(),lua51).unwrap();
                    assert!(tuple_calls(&fixed.root)<tuple_calls(&bare.root),"parentheses must remove expandable constant helper tuples");
                    let expected=language::tests::execute(SCALAR_SOURCE,lua51);
                    for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                        let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {
                            implementation,lua51,..Default::default()
                        }).apply(ast.clone()));
                        assert_eq!(language::tests::execute(&output,lua51),expected,"{implementation:?}/{wrappers}/{lua51}");
                    }
                }
            }
        });
    }

    #[test]
    fn extracts_strings_numbers_booleans_and_reparses() {
        let source =
            r#"print("repeated", "repeated", 123456, 123456, true,true,true,true,true,true)"#;
        let output =
            large_stack(move || print(&ConstantArray { seed: 3 }.apply(parse(source).unwrap())));
        assert!(!output.contains("repeated"));
        let parse_output = output.clone();
        assert!(
            large_stack(move || full_moon::parse(&parse_output).is_ok()),
            "{output}"
        );
    }

    #[test]
    fn all_settings_change_emission() {
        let source = "return 'this is a long repeated value','this is a long repeated value'";
        let plain_config = ConstantArrayConfig {
            encoding: ConstantArrayEncoding::None,
            rotate: false,
            shuffle: false,
            ..ConstantArrayConfig::default()
        };
        let plain = large_stack(move || {
            print(
                &ConstantArray::with_config(4, plain_config)
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        });
        assert!(!plain.contains("2^_bits"), "{plain}");

        let protected_config = ConstantArrayConfig {
            encoding: ConstantArrayEncoding::Base64,
            rotate: true,
            shuffle: false,
            local_wrapper_count: 2,
            local_wrapper_arg_count: 3,
            max_wrapper_offset: 12,
            ..ConstantArrayConfig::default()
        };
        let protected = large_stack(move || {
            print(
                &ConstantArray::with_config(4, protected_config)
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        });
        assert!(!protected.contains("this is a long repeated value"));
        assert!(protected.contains("2^_bits"), "{protected}");
        assert!(protected.matches("function(").count() >= 3, "{protected}");
        let parse_protected = protected.clone();
        assert!(large_stack(
            move || full_moon::parse(&parse_protected).is_ok()
        ));
    }

    #[test]
    fn threshold_and_strings_only_are_honored() {
        let config = ConstantArrayConfig {
            threshold: 0.0,
            ..ConstantArrayConfig::default()
        };
        let source = "return 999999,999999,'abcdefghijklmnopqrstuvwxyz'";
        let identity = large_stack(move || {
            print(
                &ConstantArray::with_config(2, config)
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        });
        assert_eq!(identity, source);

        let config = ConstantArrayConfig {
            strings_only: true,
            ..ConstantArrayConfig::default()
        };
        let output = large_stack(move || {
            print(
                &ConstantArray::with_config(2, config)
                    .unwrap()
                    .apply(parse(source).unwrap()),
            )
        });
        assert_eq!(output.matches("999999").count(), 2);
    }

    #[test]
    fn rejects_invalid_wrapper_config() {
        let config = ConstantArrayConfig {
            local_wrapper_arg_count: 0,
            ..ConstantArrayConfig::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn sealed_record_construction_is_one_owned_kernel_and_keeps_runtime_values() {
        use crate::bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use full_moon::visitors::{Visit, Visitor};
        struct Records(usize);
        impl Visitor for Records {
            fn visit_function_body(&mut self, body: &full_moon::ast::FunctionBody) {
                if body.to_string().contains("!luaris:data:") {
                    assert!(luaris_ast::provenance::is_generated_kernel(body));
                    self.0 += 1;
                }
            }
        }
        let source = format!(
            "local function customer() return {{ {} }} end local t=customer() for i=1,#t do assert(t[i]=='value-'..math.floor((i+1)/2)) end return #t,t[1],t[#t]",
            (1..=96).map(|i|format!("'value-{i}','value-{i}'")).collect::<Vec<_>>().join(",")
        );
        for encoding in [ConstantArrayEncoding::None, ConstantArrayEncoding::Base64] {
            let _scope = luaris_ast::provenance::build_scope(&source);
            let ast = ConstantArray::with_config(73, ConstantArrayConfig {
                threshold: 1.0, encoding, ..ConstantArrayConfig::default()
            }).unwrap().apply(parse(&source).unwrap());
            let mut records = Records(0); ast.nodes().visit(&mut records);
            assert_eq!(records.0, 1);
            let output = print(&BytecodeVm::with_config(73, BytecodeVmConfig {
                implementation: VmImplementation::Mixed, ..BytecodeVmConfig::default()
            }).apply(ast));
            assert!(!output.contains("value-96"));
            for lua51 in [false, true] {
                assert_eq!(execute(&output,lua51),execute(&source,lua51),"{encoding:?}/{lua51}");
            }
        }
    }

    #[test]
    fn encrypted_data_stays_literal_while_forged_markers_cannot_skip_pooling() {
        fn initializer(ast: &Ast, name: &str) -> String {
            ast.nodes().stmts().find_map(|stmt| {
                let full_moon::ast::Stmt::LocalAssignment(local)=stmt else {return None;};
                (local.names().iter().next()?.token().to_string()==name)
                    .then(||local.expressions().iter().next().unwrap().to_string())
            }).unwrap()
        }
        let source="local customer={--[[!luaris:data:0]]42,42,42,42,42} return #customer,customer[3],sealed[4096]";
        let _scope=luaris_ast::provenance::build_scope(source);
        let marker=luaris_ast::provenance::generated_data_table_marker();
        let records=(0..4096).map(|_|"42").collect::<Vec<_>>().join(",");
        let ast=crate::util::prepend_chunk_prelude(parse(source).unwrap(),&format!("local sealed={{{marker}{records}}}\n"));
        let original=print(&ast);
        let sealed=initializer(&ast,"sealed");let customer=initializer(&ast,"customer");
        let ast=ConstantArray::with_config(73,ConstantArrayConfig {
            threshold:1.0,..ConstantArrayConfig::default()
        }).unwrap().apply(ast);
        assert_eq!(initializer(&ast,"sealed"),sealed);
        assert_ne!(initializer(&ast,"customer"),customer);
        let output=print(&ast);
        for lua51 in [false,true] {
            assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),
                crate::onyx_vm::language::tests::execute(&original,lua51));
        }
    }

    #[test]
    fn internal_number_leaves_stay_out_of_the_pool_until_minify_strips_markers() {
        let source = format!(
            "return 123456--[[{INTERNAL_NUMBER_MARKER}]],--[[{INTERNAL_NUMBER_MARKER}]]123456,'abcdefghijklmnopqrstuvwxyz'"
        );
        let (marked, minified) = large_stack(move || {
            let _scope = luaris_ast::provenance::build_scope(&source);
            let source = source.replace(INTERNAL_NUMBER_MARKER, &crate::numbers::internal_number_marker());
            let ast = ConstantArray { seed: 11 }.apply(parse(&source).unwrap());
            (print(&ast), print(&Minify.apply(ast)))
        });
        assert!(marked.contains("!luaris:number:"), "{marked}");
        assert_eq!(marked.matches("123456").count(), 2, "{marked}");
        assert!(!minified.contains("!luaris:number:"));
        assert!(large_stack(move || full_moon::parse(&minified).is_ok()));
    }
}
