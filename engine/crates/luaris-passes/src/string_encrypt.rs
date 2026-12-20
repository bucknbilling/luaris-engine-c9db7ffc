//! Function-scoped encrypted string domains.
//!
//! Every eligible string is decoded to its exact Lua byte value and deduplicated
//! inside its lexical function. Each function receives an independent sealed
//! record set, key domain, and seeded decoder shape.
//! Recovering one function's domain therefore does not reveal another function's
//! strings. Domains retain only independently rekeyed ciphertext records; loop
//! literals may reuse an invocation-local value while the VM frame is active.

use std::collections::HashMap;

use luaris_ast::{parse, Transform};
use full_moon::ast::{
    span::ContainedSpan, Ast, Block, Expression, Field, FunctionBody, Index, Stmt, TableConstructor,
};
use full_moon::tokenizer::{StringLiteralQuoteType, Symbol, Token, TokenReference, TokenType};
use full_moon::visitors::VisitorMut;

use crate::namegen::NameGen;
use crate::rng::Rng;
use crate::scope::all_identifier_texts;
use crate::util::{graft_trailing, parse_expr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedStringPoolConfig {
    pub inline_threshold: usize,
}

impl Default for SharedStringPoolConfig {
    fn default() -> Self {
        Self {
            inline_threshold: 3,
        }
    }
}

impl SharedStringPoolConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.inline_threshold > 16 {
            return Err("inlineThreshold must be between 0 and 16".to_owned());
        }
        Ok(())
    }
}

pub struct SharedStringPool {
    seed: u64,
    config: SharedStringPoolConfig,
    lua51: bool,
}

impl SharedStringPool {
    pub fn with_config(seed: u64, config: SharedStringPoolConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            seed,
            config,
            lua51: false,
        })
    }

    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            config: SharedStringPoolConfig::default(),
            lua51: false,
        }
    }

    /// Lua 5.1 allows 60 upvalues per closure, so a top-level loop there keeps
    /// its per-read literals and its dot field names instead of gaining up to
    /// 24 cached locals that a native-case closure would capture.
    pub fn for_lua51(mut self, lua51: bool) -> Self {
        self.lua51 = lua51;
        self
    }
}

/// Backwards-compatible preset pass name. The implementation is now the shared
/// pool, not the old per-string XOR decryptor.
pub struct StringEncrypt {
    pub seed: u64,
}

impl Transform for StringEncrypt {
    fn name(&self) -> &'static str {
        "string_encrypt"
    }

    fn apply(&self, ast: Ast) -> Ast {
        SharedStringPool::new(self.seed).apply(ast)
    }
}

impl StringEncrypt {
    /// The preset pass for a given target; see [`SharedStringPool::for_lua51`].
    pub fn for_target(seed: u64, lua51: bool) -> SharedStringPool {
        SharedStringPool::new(seed).for_lua51(lua51)
    }
}

impl Transform for SharedStringPool {
    fn name(&self) -> &'static str {
        "string_encrypt"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let ast = crate::util::parenthesize_string_calls(ast);
        let mut visitor = DomainVisitor::new(
            self.seed,
            self.config.inline_threshold,
            all_identifier_texts(&ast),
        );
        visitor.push_domain();
        // Top-level loops get the same invocation-local literals as function
        // bodies, so a sealed field name in a root loop is decoded once.
        if !self.lua51 {
            visitor.frames[0].materialization_budget =
                100usize.saturating_sub(crate::vmify::source_local_count(ast.nodes())).min(24);
        }
        let rewritten = visitor.visit_ast(ast);
        let Some(mut root) = visitor.frames.pop() else {
            return rewritten;
        };
        let root_locals = visitor.materialization_prefix(&mut root);
        visitor.domains.push(root);
        visitor.domains.sort_by_key(|domain| domain.id);
        if visitor
            .domains
            .iter()
            .all(|domain| domain.locations.is_empty())
        {
            return rewritten;
        }
        let prelude = render_pool_prelude(&visitor.names, &visitor.domains);
        let prelude = luaris_ast::print(&luaris_ast::provenance::mark_generated_kernels(
            parse(&prelude).expect("owned literal kernel must parse"),
        ));
        let nodes = prepend_prelude(rewritten.nodes(), &(prelude + "\n" + &root_locals));
        rewritten.with_nodes(nodes)
    }
}

#[derive(Clone)]
struct DecoderNames {
    rolling_codec: String,
    accessor: String,
    specifications: String,
    cache: String,
}

impl DecoderNames {
    fn new(names: &mut NameGen) -> Self {
        Self {
            rolling_codec: names.fresh(),
            accessor: names.fresh(),
            specifications: names.fresh(),
            cache: names.fresh(),
        }
    }
}

struct DomainFrame {
    id: u64,
    seed: u64,
    // Callers already know the record index; byte offsets required a second map.
    locations: HashMap<Vec<u8>, usize>,
    origins:Vec<String>,
    complete_origins:bool,
    loop_depth: usize,
    materialization_budget: usize,
    materializations: Vec<(String, usize, TokenReference)>,
}

impl DomainFrame {
    fn origin(&mut self,value:&Expression) {
        if let Some(origin)=luaris_ast::provenance::literal_annotation(value) {self.origins.push(origin);}
        else {self.complete_origins=false;}
    }
    fn intern(&mut self, value: &[u8]) -> usize {
        if let Some(location) = self.locations.get(value) {
            return *location;
        }
        let location = self.locations.len()+1;
        self.locations.insert(value.to_vec(), location);
        location
    }
}

/// Above this many fields a table is bulk data: sealing every name in it buys
/// little and adds one sealed read per name.
const WIDE_TABLE_FIELDS: usize = 64;
/// A sealed field read costs startup time (about 25 us per read and 150 us for
/// a name's first read, measured under Luau), so past these counts top-level
/// field names stay as written.
const FIELD_SITE_BUDGET: usize = 4096;
const FIELD_NAME_BUDGET: usize = 512;

struct DomainVisitor {
    base_seed: u64,
    inline_threshold: usize,
    domain_index: u64,
    names: DecoderNames,
    frames: Vec<DomainFrame>,
    domains: Vec<DomainFrame>,
    generator: NameGen,
    wide_tables: usize,
    field_sites: usize,
    field_names: std::collections::HashSet<String>,
}

impl DomainVisitor {
    fn new(
        seed: u64,
        inline_threshold: usize,
        reserved: std::collections::HashSet<String>,
    ) -> Self {
        let mut generator = NameGen::new(seed ^ 0x50_4f_4f_4c, reserved);
        Self {
            base_seed: seed,
            inline_threshold,
            domain_index: 0,
            names: DecoderNames::new(&mut generator),
            frames: Vec::new(),
            domains: Vec::new(),
            generator,
            wide_tables: 0,
            field_sites: 0,
            field_names: std::collections::HashSet::new(),
        }
    }

    /// Whether the field name at this site becomes a sealed string key, so
    /// `a.name` and `{ name = v }` stop showing the name.
    ///
    /// Only top-level code: a virtualized function body already keeps field
    /// names as sealed VM constants, and a sealed read on every access measured
    /// 3-7x slower on a field-heavy method.
    /// shortcut: a body that falls back to native statements still shows its
    /// field names; sealing those belongs in the VM's native-case emitter.
    fn seals_field(&mut self, name: &str) -> bool {
        let known = self.field_names.contains(name);
        if self.frames.len() != 1
            || self.wide_tables > 0
            || name.len() <= self.inline_threshold
            || self.field_sites >= FIELD_SITE_BUDGET
            || (!known && self.field_names.len() >= FIELD_NAME_BUDGET)
        {
            return false;
        }
        let frame = &self.frames[0];
        if frame.loop_depth > 0 {
            // A loop reads a sealed name through a cached local or not at all:
            // decoding on every iteration measured 4-6x slower.
            let cached = frame
                .locations
                .get(name.as_bytes())
                .is_some_and(|index| frame.materializations.iter().any(|(_, at, _)| at == index));
            if !cached && frame.materializations.len() >= frame.materialization_budget {
                return false;
            }
        }
        self.field_sites += 1;
        if !known {
            self.field_names.insert(name.to_owned());
        }
        true
    }

    /// The `local name=(accessor(domain,index));` lines for a frame's loop
    /// literals, shared by function bodies and the top-level chunk.
    fn materialization_prefix(&self, frame: &mut DomainFrame) -> String {
        // A loop-invariant literal occupies an invocation-local VM register,
        // just as a customer-written local would. Repeated loop iterations do
        // not need to re-run a decoder for the identical immutable value. The
        // shared domain still holds only ciphertext and rekeys on each new
        // invocation; this never creates a persistent plaintext pool cache.
        let mut origins=Vec::new();let mut complete=true;
        let prefix = frame
            .materializations
            .iter()
            .map(|(name, index, source)| {
                let value=parse_expr(&format!("({}({},{index}))",self.names.accessor,frame.id)).expect("owned materialization must parse");
                let value=luaris_ast::provenance::mark_literal_reconstruction(value,source,&[&self.names.accessor]);
                if let Some(origin)=luaris_ast::provenance::literal_annotation(&value) {origins.push(origin);}else{complete=false;}
                format!("local {name}={value};\n")
            })
            .collect::<String>();
        frame.origins.extend(origins);frame.complete_origins&=complete;
        prefix
    }

    fn push_domain(&mut self) {
        self.domain_index = self.domain_index.wrapping_add(1);
        let seed = self.base_seed
            ^ self
                .domain_index
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .rotate_left((self.domain_index % 63) as u32 + 1);
        self.frames.push(DomainFrame {
            id: self.domain_index,
            seed,
            locations: HashMap::new(),
            origins:Vec::new(),
            complete_origins:true,
            loop_depth: 0,
            materialization_budget: 0,
            materializations: Vec::new(),
        });
    }
}

impl VisitorMut for DomainVisitor {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        self.push_domain();
        let locals = crate::vmify::source_local_count(body.block()) + body.parameters().len();
        self.frames.last_mut().unwrap().materialization_budget =
            100usize.saturating_sub(locals).min(24);
        body
    }

    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        let Some(mut frame) = self.frames.pop() else {
            return body;
        };
        let prefix = self.materialization_prefix(&mut frame);
        let body = if prefix.is_empty() {
            body
        } else {
            body.clone()
                .with_block(prepend_prelude(body.block(), &prefix))
        };
        self.domains.push(frame);
        body
    }

    fn visit_numeric_for(
        &mut self,
        node: full_moon::ast::NumericFor,
    ) -> full_moon::ast::NumericFor {
        self.frames.last_mut().unwrap().loop_depth += 1;
        node
    }
    fn visit_numeric_for_end(
        &mut self,
        node: full_moon::ast::NumericFor,
    ) -> full_moon::ast::NumericFor {
        self.frames.last_mut().unwrap().loop_depth -= 1;
        node
    }
    fn visit_generic_for(
        &mut self,
        node: full_moon::ast::GenericFor,
    ) -> full_moon::ast::GenericFor {
        self.frames.last_mut().unwrap().loop_depth += 1;
        node
    }
    fn visit_generic_for_end(
        &mut self,
        node: full_moon::ast::GenericFor,
    ) -> full_moon::ast::GenericFor {
        self.frames.last_mut().unwrap().loop_depth -= 1;
        node
    }
    fn visit_while(&mut self, node: full_moon::ast::While) -> full_moon::ast::While {
        self.frames.last_mut().unwrap().loop_depth += 1;
        node
    }
    fn visit_while_end(&mut self, node: full_moon::ast::While) -> full_moon::ast::While {
        self.frames.last_mut().unwrap().loop_depth -= 1;
        node
    }
    fn visit_repeat(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.frames.last_mut().unwrap().loop_depth += 1;
        node
    }
    fn visit_repeat_end(&mut self, node: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.frames.last_mut().unwrap().loop_depth -= 1;
        node
    }

    fn visit_table_constructor(&mut self, table: TableConstructor) -> TableConstructor {
        self.wide_tables += usize::from(table.fields().len() > WIDE_TABLE_FIELDS);
        table
    }
    fn visit_table_constructor_end(&mut self, table: TableConstructor) -> TableConstructor {
        self.wide_tables -= usize::from(table.fields().len() > WIDE_TABLE_FIELDS);
        table
    }

    // Both rewrites happen before the children are visited, so the new string
    // key is sealed by `visit_expression_end` in this same traversal.
    fn visit_index(&mut self, index: Index) -> Index {
        let Index::Dot { dot, name } = index else {
            return index;
        };
        let text = name.token().to_string();
        if !self.seals_field(&text) {
            return Index::Dot { dot, name };
        }
        let (brackets, expression) = string_key(
            dot.leading_trivia().cloned().collect(),
            &text,
            name.trailing_trivia().cloned().collect(),
        );
        Index::Brackets {
            brackets,
            expression,
        }
    }
    fn visit_field(&mut self, field: Field) -> Field {
        let Field::NameKey { key, equal, value } = field else {
            return field;
        };
        let text = key.token().to_string();
        if !self.seals_field(&text) {
            return Field::NameKey { key, equal, value };
        }
        let (brackets, name) = string_key(
            key.leading_trivia().cloned().collect(),
            &text,
            key.trailing_trivia().cloned().collect(),
        );
        Field::ExpressionKey {
            brackets,
            key: Box::new(name),
            equal,
            value,
        }
    }

    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let Some(value) = expression_string_bytes(&expression) else {
            return expression;
        };
        if luaris_ast::provenance::is_authenticated_ciphertext(&value) {
            return expression;
        }
        if value.len() <= self.inline_threshold {
            return expression;
        }
        let Some(frame) = self.frames.last_mut() else {
            return expression;
        };
        let index = frame.intern(&value);
        let Expression::String(token) = &expression else {
            return expression;
        };
        let call = if frame.loop_depth > 0 {
            if let Some((name, _, _)) = frame
                .materializations
                .iter()
                .find(|(_, at, _)| *at == index)
            {
                name.clone()
            } else if frame.materializations.len() < frame.materialization_budget {
                let name = self.generator.fresh();
                frame.materializations.push((name.clone(), index, token.clone()));
                name
            } else {
                format!("{}({},{index})", self.names.accessor, frame.id)
            }
        } else {
            format!("{}({},{index})", self.names.accessor, frame.id)
        };
        let mut replacement=parse_expr(&call).expect("generated literal access must parse");
        if matches!(replacement,Expression::FunctionCall(_)) {
            replacement=Expression::Parentheses {
                contained:ContainedSpan::new(TokenReference::symbol("(").unwrap(),TokenReference::symbol(")").unwrap()),
                expression:Box::new(replacement),
            };
            replacement=luaris_ast::provenance::mark_literal_reconstruction(replacement,token,&[&self.names.accessor]);
            frame.origin(&replacement);
        }
        let (replacement,trailing)=crate::util::separate_literal_replacement(replacement,token);
        graft_trailing(replacement,trailing)
    }
}

/// `["name"]`, carrying the trivia that surrounded the bare name; source-line
/// markers live in that trivia.
fn string_key(before: Vec<Token>, name: &str, after: Vec<Token>) -> (ContainedSpan, Expression) {
    let bracket = |symbol, leading: Vec<Token>, trailing: Vec<Token>| {
        TokenReference::new(leading, Token::new(TokenType::Symbol { symbol }), trailing)
    };
    let quoted = format!("{quote}{name}{quote}", quote = '"');
    (
        ContainedSpan::new(
            bracket(Symbol::LeftBracket, before, Vec::new()),
            bracket(Symbol::RightBracket, Vec::new(), after),
        ),
        parse_expr(&quoted).expect("an identifier is a valid string literal body"),
    )
}

fn prepend_prelude(block: &Block, prelude: &str) -> Block {
    let parsed = parse(prelude).expect("generated sealed string prelude must parse");
    let prefix: Vec<(Stmt, Option<full_moon::tokenizer::TokenReference>)> =
        parsed.nodes().stmts_with_semicolon().cloned().collect();
    let mut statements = Vec::with_capacity(prefix.len() + block.stmts().count());
    statements.extend(prefix);
    statements.extend(block.stmts_with_semicolon().cloned());
    block.clone().with_stmts(statements)
}

fn render_pool_prelude(names: &DecoderNames, domains: &[DomainFrame]) -> String {
    // Seal each literal at build time. Cold domains retain only a factory;
    // their record/word tables are allocated on first access, not chunk load.
    // The factory is then retired, and no plaintext strings are memoized.
    // Tiny pools do not justify another closure per domain. Keep their existing
    // layout; defer allocation where the aggregate record count is material.
    let lazy = domains
        .iter()
        .map(|domain| domain.locations.len())
        .sum::<usize>()
        >= 256;
    let specifications = domains
        .iter()
        .filter(|d| !d.locations.is_empty())
        .map(|domain| {
            let mut rng = Rng::new(domain.seed ^ 0x4C49_5445_5241_4C53);
            let key = 1 + rng.next() % 16_777_212;
            let seed = 1 + rng.next() % 16_777_212;
            let mut literals = domain.locations.iter().collect::<Vec<_>>();
            literals.sort_unstable_by_key(|(_,index)|**index);
            let values = literals
                .iter()
                .map(|(value,_)| lua_bytes(value))
                .collect::<Vec<_>>();
            let records = crate::vm_codec::seal_string_constants(&values, key, seed);
            let data_marker=luaris_ast::provenance::generated_data_table_marker();
            if lazy {
                let factory=parse(&format!("return function() return {{{data_marker}{records}}},{key},{seed} end")).expect("owned literal factory");
                let factory=if domain.complete_origins {luaris_ast::provenance::mark_literal_factory(factory,&domain.origins)}else{factory};
                let factory=luaris_ast::print(&factory);
                format!("[{}]={}",domain.id,factory.strip_prefix("return ").expect("owned factory return"))
            } else {
                format!("[{}]={{{{{data_marker}{records}}},{key},{seed}}}", domain.id)
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    let rolling = crate::vm_codec::string_runtime(
        &names.rolling_codec,
        "error",
        domains.first().map_or(0, |domain| domain.seed),
    );
    let accessor = if lazy {
        format!(
        "local function {accessor}(domain,index)\n\
         local pool={cache}[domain]\n\
         if not pool then local records,key,seed={specs}[domain]() pool={codec}[2](records,key,seed,true,true) {cache}[domain]=pool {specs}[domain]=nil end\n\
         return pool(index) end\n",
        specs=names.specifications, cache=names.cache, accessor=names.accessor, codec=names.rolling_codec)
    } else {
        format!(
        "local function {accessor}(domain,index)\n\
         local spec={specs}[domain] local pool={cache}[domain]\n\
         if not pool then pool={codec}[2](spec[1],spec[2],spec[3],true,true) {cache}[domain]=pool spec[1]=false end\n\
         return pool(index) end\n",
        specs=names.specifications, cache=names.cache, accessor=names.accessor, codec=names.rolling_codec)
    };
    format!(
        "{rolling}\nlocal {specs}={{{specifications}}}\nlocal {cache}={{}}\n{accessor}",
        specs = names.specifications,
        cache = names.cache,
    )
}

pub(crate) fn lua_bytes(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 4 + 2);
    output.push('"');
    for byte in bytes {
        output.push('\\');
        output.push(char::from(b'0' + byte / 100));
        output.push(char::from(b'0' + (byte / 10) % 10));
        output.push(char::from(b'0' + byte % 10));
    }
    output.push('"');
    output
}

pub fn expression_string_bytes(expression: &Expression) -> Option<Vec<u8>> {
    let Expression::String(token) = expression else {
        return None;
    };
    token_string_bytes(token)
}

pub(crate) fn token_string_bytes(token: &TokenReference) -> Option<Vec<u8>> {
    let TokenType::StringLiteral {
        literal,
        quote_type,
        ..
    } = token.token_type()
    else {
        return None;
    };
    match quote_type {
        StringLiteralQuoteType::Brackets => {
            let mut bytes = literal.as_bytes();
            if bytes.starts_with(b"\r\n") {
                bytes = &bytes[2..];
            } else if bytes.starts_with(b"\n") || bytes.starts_with(b"\r") {
                bytes = &bytes[1..];
            }
            Some(bytes.to_vec())
        }
        StringLiteralQuoteType::Double | StringLiteralQuoteType::Single => {
            decode_short_string(literal.as_bytes())
        }
        _ => None,
    }
}

fn decode_short_string(input: &[u8]) -> Option<Vec<u8>> {
    decode_string(input, false)
}

pub(crate) fn decode_interpolated_string(input: &[u8]) -> Option<Vec<u8>> {
    decode_string(input, true)
}

fn decode_string(input: &[u8], interpolated: bool) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] != b'\\' {
            output.push(input[index]);
            index += 1;
            continue;
        }
        index += 1;
        let escaped = *input.get(index)?;
        index += 1;
        match escaped {
            b'a' => output.push(7),
            b'b' => output.push(8),
            b'e' => output.push(27),
            b'f' => output.push(12),
            b'n' => output.push(b'\n'),
            b'r' => output.push(b'\r'),
            b't' => output.push(b'\t'),
            b'v' => output.push(11),
            b'\\' | b'"' | b'\'' => output.push(escaped),
            b'{' | b'}' | b'`' if interpolated => output.push(escaped),
            b'\n' => output.push(b'\n'),
            b'\r' => {
                if input.get(index) == Some(&b'\n') {
                    index += 1;
                }
                output.push(b'\n');
            }
            b'z' => {
                while input.get(index).is_some_and(u8::is_ascii_whitespace) {
                    index += 1;
                }
            }
            b'x' => {
                let high = hex(*input.get(index)?)?;
                let low = hex(*input.get(index + 1)?)?;
                output.push(high * 16 + low);
                index += 2;
            }
            b'u' => {
                if input.get(index) != Some(&b'{') {
                    return None;
                }
                index += 1;
                let start = index;
                while input.get(index).is_some_and(|byte| *byte != b'}') {
                    index += 1;
                }
                if index == start || input.get(index) != Some(&b'}') {
                    return None;
                }
                let text = std::str::from_utf8(&input[start..index]).ok()?;
                let scalar = u32::from_str_radix(text, 16).ok()?;
                let character = char::from_u32(scalar)?;
                let mut buf = [0u8; 4];
                output.extend_from_slice(character.encode_utf8(&mut buf).as_bytes());
                index += 1;
            }
            digit if digit.is_ascii_digit() => {
                let mut value = u16::from(digit - b'0');
                let mut count = 1;
                while count < 3 && input.get(index).is_some_and(u8::is_ascii_digit) {
                    value = value * 10 + u16::from(input[index] - b'0');
                    index += 1;
                    count += 1;
                }
                if value > 255 {
                    return None;
                }
                output.push(value as u8);
            }
            _ => return None,
        }
    }
    Some(output)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    #[test]
    fn live_native_lazy_pool_keeps_all_records_and_multireturns_across_vm_boundaries() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use full_moon::visitors::Visitor;
        large_stack(|| {
            let values=(0..300).map(|i|format!("'OWNED_UNIQUE_LITERAL_{i:04}_abcdefghijklmnopqrstuvwxyz_0123456789'")).collect::<Vec<_>>().join(",");
            let source=format!(r#"local function native(--[[!luaris:function:vm:none]])
 local values={{{values}}} local sum=0 for i=1,#values do sum=sum+#values[i] end
 return sum,nil,false,values[1],values[300],nil
end
local sum,hole,flag,first,last,trailing=native()
assert(sum==18900 and hole==nil and flag==false and trailing==nil)
return select('#',native()),sum,hole,flag,first,last,trailing"#);
            struct Factories(usize);
            impl Visitor for Factories {
                fn visit_function_body(&mut self,body:&FunctionBody) {
                    let Some(full_moon::ast::LastStmt::Return(ret))=body.block().last_stmt() else {return;};
                    if ret.returns().len()==3 && ret.returns().iter().next().is_some_and(|value|matches!(value,Expression::TableConstructor(table) if luaris_ast::provenance::is_generated_data_table(table))) {self.0+=1;}
                }
            }
            for lua51 in [false,true] {
                let expected=execute(&source,lua51);
                for implementation in [VmImplementation::Mixed,VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,
                    VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                    let _source_map=luaris_ast::source_map::Scope::enter(&source);
                    let _scope=luaris_ast::provenance::build_scope(&source);
                    let ast=SharedStringPool::new(73).apply(luaris_ast::source_map::mark_original(parse(&source).unwrap()));
                    let mut factories=Factories(0);factories.visit_ast(&ast);
                    assert!(factories.0>0,"fixture must cross the lazy factory threshold");
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast));
                    assert!(!output.contains("OWNED_UNIQUE_LITERAL_"),"native regions retain encryption/{implementation:?}/{lua51}");
                    assert_eq!(execute(&output,lua51),expected,"live native pool/{implementation:?}/{lua51}");
                }
            }
        });
    }

    #[test]
    fn only_unused_lazy_domains_retire_and_native_callers_keep_their_ciphertext() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use full_moon::visitors::Visitor;
        large_stack(|| {
            let values=(0..300).map(|i|format!("'CUSTOMER_LITERAL_{i:04}_PRIVATE'")).collect::<Vec<_>>().join(",");
            let customer=format!("local function customer() local t={{{values}}} return t[1],t[300],#t end local a,b,n=customer() return a,b,n,native() ");
            let native="local function native() return 'REQUIRED_NATIVE_LITERAL' end ";
            let original=format!("{native}{customer}");
            let _scope=luaris_ast::provenance::build_scope(&customer);
            let helper=luaris_ast::provenance::mark_generated_kernels(parse(native).unwrap());
            let ast=parse(&format!("{}{customer}",print(&helper))).unwrap();
            let mut ast=SharedStringPool::new(73).apply(ast);
            ast=crate::mba::MbaConfigured {seed:73,config:crate::mba::MbaConfig {threshold:1.0}}.apply(ast);
            for seed in [1,7,1337] {ast=crate::numbers::NumbersToExpressionsConfigured {seed,config:crate::numbers::NumbersToExpressionsConfig {threshold:1.0,internal_threshold:0.8,hoist:true}}.apply(ast);}
            ast=crate::constant_array::ConstantArray::with_config(73,crate::constant_array::ConstantArrayConfig {threshold:1.0,strings_only:true,..Default::default()}).unwrap().apply(ast);
            struct Factories(usize);
            impl Visitor for Factories {
                fn visit_function_body(&mut self,body:&FunctionBody) {
                    let Some(full_moon::ast::LastStmt::Return(ret))=body.block().last_stmt() else{return;};
                    if ret.returns().len()==3 && ret.returns().iter().next().is_some_and(|value|matches!(value,Expression::TableConstructor(table) if luaris_ast::provenance::is_generated_data_table(table))) {self.0+=1;}
                }
            }
            let mut before=Factories(0);before.visit_ast(&ast);assert!(before.0>=2);
            for lua51 in [false,true] {for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                let protected=BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast.clone());
                let mut after=Factories(0);after.visit_ast(&protected);
                assert!(after.0>=1 && after.0<before.0,"{implementation:?}/{lua51}: {} -> {}",before.0,after.0);
                let output=print(&protected);assert!(!output.contains("CUSTOMER_LITERAL_0000_PRIVATE") && !output.contains("REQUIRED_NATIVE_LITERAL"));
                assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),crate::onyx_vm::language::tests::execute(&original,lua51),"{implementation:?}/{lua51}");
            }}
        });
    }

    #[test]
    fn hoisted_string_origins_survive_numeric_passes_and_remain_sealed_in_all_vms() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use full_moon::visitors::Visitor;
        large_stack(|| {
            let source="return function(n) local total=0 for i=1,n do total=total+#'typed-hoisted-string' end return total end";
            let _scope=luaris_ast::provenance::build_scope(source);
            let mut ast=SharedStringPool::with_config(73,SharedStringPoolConfig {inline_threshold:0}).unwrap().apply(parse(source).unwrap());
            struct Count(usize);
            impl Visitor for Count {fn visit_expression(&mut self,value:&Expression) {
                if luaris_ast::provenance::literal_reconstruction_source(value).as_deref()==Some("'typed-hoisted-string'") {self.0+=1;}
            }}
            let mut before=Count(0);before.visit_ast(&ast);assert_eq!(before.0,1,"one invocation-local materialization");
            ast=crate::mba::MbaConfigured {seed:73,config:crate::mba::MbaConfig {threshold:1.0}}.apply(ast);
            for seed in [1,7,1337] {ast=crate::numbers::NumbersToExpressionsConfigured {seed,config:crate::numbers::NumbersToExpressionsConfig {
                threshold:1.0,internal_threshold:0.8,hoist:true,
            }}.apply(ast);}
            let mut after=Count(0);after.visit_ast(&ast);assert_eq!(after.0,1);
            let driver=|output:&str|format!("local function boot(...) {output} end return boot()(3)");
            for lua51 in [false,true] {
                let expected=crate::onyx_vm::language::tests::execute(&driver(source),lua51);
                assert_eq!(crate::onyx_vm::language::tests::execute(&driver(&print(&ast)),lua51),expected,"ordinary/{lua51}");
                for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,
                    VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast.clone()));
                    assert!(!output.contains("typed-hoisted-string"),"{implementation:?}/{lua51}");
                    assert_eq!(crate::onyx_vm::language::tests::execute(&driver(&output),lua51),expected,"{implementation:?}/{lua51}");
                }
            }
        });
    }

    #[test]
    fn typed_decoder_origins_survive_mba_three_numeric_passes_and_vm_lowering() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::{self,Body,Prototype};
        use full_moon::visitors::Visitor;
        large_stack(|| {
            let source="return 'typed-literal-after-three-numeric-passes'";
            let _scope=luaris_ast::provenance::build_scope(source);
            let ast=SharedStringPool::with_config(73,SharedStringPoolConfig {inline_threshold:0}).unwrap().apply(parse(source).unwrap());
            struct Origin {marker:String}
            impl Visitor for Origin {
                fn visit_expression(&mut self,value:&Expression) {
                    if luaris_ast::provenance::literal_reconstruction_source(value).as_deref()!=Some("'typed-literal-after-three-numeric-passes'") {return;}
                    let Expression::Parentheses {contained,..}=value else {panic!()};
                    self.marker=contained.tokens().0.trailing_trivia().find(|token|token.to_string().contains("!luaris:literal:")).unwrap().to_string();
                }
            }
            let mut origin=Origin {marker:String::new()};origin.visit_ast(&ast);assert!(!origin.marker.is_empty());
            let mut ast=crate::mba::MbaConfigured {seed:73,config:crate::mba::MbaConfig {threshold:1.0}}.apply(ast);
            for seed in [1,7,1337] {
                ast=crate::numbers::NumbersToExpressionsConfigured {seed,config:crate::numbers::NumbersToExpressionsConfig {
                    threshold:1.0,internal_threshold:0.8,hoist:true,
                }}.apply(ast);
            }
            let mut restored=Origin {marker:String::new()};restored.visit_ast(&ast);assert_eq!(restored.marker,origin.marker);
            let ordinary=print(&ast);assert!(!ordinary.contains("'typed-literal-after-three-numeric-passes'"));
            assert!(ordinary.matches("!luaris:literal:").count()>1,"parent must contain transformed typed numeric children");
            let control=parse(&ordinary.replace(&origin.marker,"")).unwrap();
            fn metrics(p:&Prototype)->(usize,usize) {
                let (mut instructions,mut calls)=(0,0);
                if let Body::Graph(graph)=&p.body {for instruction in graph.blocks.iter().flat_map(|block|&block.instructions) {
                    instructions+=1;calls+=usize::from(matches!(instruction.operation,language::Operation::Call {..}|language::Operation::BoundCall {..}));
                }}
                for child in &p.children {let (a,b)=metrics(child);instructions+=a;calls+=b;}
                (instructions,calls)
            }
            for lua51 in [false,true] {
                let candidate=language::compile_block(ast.nodes(),lua51).unwrap();
                let reference=language::compile_block(control.nodes(),lua51).unwrap();
                let (candidate_ops,candidate_calls)=metrics(&candidate.root);let (reference_ops,reference_calls)=metrics(&reference.root);
                // A fused decoder call and its sealed constant can each occupy
                // one IR node; the removed call and typed payload are the proof.
                assert!(candidate_calls<reference_calls,"lowered operations {candidate_ops}/{reference_ops}, calls {candidate_calls}/{reference_calls}");
                let literal="'typed-literal-after-three-numeric-passes'";
                assert!(candidate.root.constants.iter().any(|value|value==literal),"verified origin must become a sealed-pool literal");
                assert!(!reference.root.constants.iter().any(|value|value==literal),"negative control must retain runtime reconstruction");
                assert_eq!(language::tests::execute(&ordinary,lua51),language::tests::execute(source,lua51));
                for implementation in [VmImplementation::Onyx,VmImplementation::Iolite] {
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast.clone()));
                    assert!(!output.contains("typed-literal-after-three-numeric-passes"),"VM output must retain sealed literals");
                    assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(source,lua51),"{implementation:?}/{lua51}");
                }
            }
        });
    }

    #[test]
    fn issued_decoder_calls_become_sealed_byte_literals_in_all_vms() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::{self,Body};
        large_stack(|| {
            let source=r#"return 'sealed-customer-value','binary\000\255','',[[long
value]]"#;
            let _scope=luaris_ast::provenance::build_scope(source);
            let mut visitor=DomainVisitor::new(73,0,Default::default());visitor.push_domain();
            let rewritten=visitor.visit_ast(parse(source).unwrap());
            assert!(!print(&rewritten).contains("sealed-customer-value"));
            let program=language::compile_block(rewritten.nodes(),false).unwrap();
            assert_eq!(program.root.constants,vec!["'sealed-customer-value'","'binary\\000\\255'","''","[[long\nvalue]]"]);
            let Body::Graph(graph)=program.root.body else {panic!()};
            assert_eq!(graph.blocks.iter().flat_map(|block|&block.instructions).filter(|instruction|matches!(instruction.operation,language::Operation::Constant(_))).count(),4);
            assert!(!graph.blocks.iter().flat_map(|block|&block.instructions).any(|instruction|matches!(instruction.operation,language::Operation::Call {..}|language::Operation::BoundCall {..})));
            let pool=SharedStringPool {seed:73,config:SharedStringPoolConfig {inline_threshold:0},lua51:false};
            let source=format!("local function values() {source} end local function bytes(s) local out={{}} for i=1,#s do out[#out+1]=string.byte(s,i) end return table.concat(out,',') end local a,b,c,d=values() return bytes(a),bytes(b),bytes(c),bytes(d)");
            let ast=pool.apply(parse(&source).unwrap());
            assert!(!print(&ast).contains("sealed-customer-value"),"native output retains encryption");
            for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl,VmImplementation::Mixed] {
                for lua51 in [false,true] {
                    let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(ast.clone()));
                    assert!(!output.contains("sealed-customer-value"),"sealed output must not expose source literals");
                    assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(&source,lua51),"{implementation:?}/{lua51}");
                }
            }
        });
    }

    #[test]
    fn dense_literal_indices_deduplicate_and_read_binary_utf8_and_empty_in_both_pool_modes() {
        use crate::onyx_vm::language::tests::execute;
        for count in [4,300] {
            let mut visitor=DomainVisitor::new(73,0,Default::default());visitor.push_domain();
            let frame=visitor.frames.last_mut().unwrap();
            let values:Vec<&[u8]>=vec![b"a","lambda:\u{03bb}".as_bytes(),b"binary\0\xff",b""];
            for (index,value) in values.iter().enumerate() {assert_eq!(frame.intern(value),index+1);}
            for value in 4..count {frame.intern(format!("padding-{value}").as_bytes());}
            for (index,value) in values.iter().enumerate() {assert_eq!(frame.intern(value),index+1);}
            assert_eq!(frame.locations.len(),count);
            let prelude=render_pool_prelude(&visitor.names,&visitor.frames);
            let calls=(1..=4).map(|index|format!("{}(1,{index})",visitor.names.accessor)).collect::<Vec<_>>();
            let expected=values.iter().map(|value|lua_bytes(value)).collect::<Vec<_>>();
            let checks=calls.iter().zip(&expected).map(|(call,value)|format!("assert({call}=={value}) ")).collect::<String>();
            let source=format!("{prelude}\nfor i=1,50 do {checks} end return true");
            for lua51 in [false,true] {
                assert_eq!(execute(&source,lua51),execute("return true",lua51),"{count}/{lua51}");
            }
        }
    }

    fn large_stack<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(test)
            .unwrap()
            .join()
            .unwrap()
    }

    #[test]
    fn string_call_arguments_and_field_names_are_sealed() {
        const SOURCE: &str = "local t = {}\n\
            print \"call sugar secret\"\n\
            print [[long sugar secret]]\n\
            local function f() return t.InsideFunction end\n\
            for i = 1, 3 do print(t.InsideLoop) end\n\
            return t.RemoteEventName, t.ab, f\n";
        let build = |lua51| {
            large_stack(move || {
                print(&StringEncrypt::for_target(7, lua51).apply(parse(SOURCE).unwrap()))
            })
        };
        for out in [build(false), build(true)] {
            assert!(!out.contains("call sugar secret"), "{out}");
            assert!(!out.contains("long sugar secret"), "{out}");
            assert!(!out.contains("RemoteEventName"), "{out}");
            // Names at or under the inline threshold keep their cheap dot form.
            assert!(out.contains("t.ab"), "{out}");
            // Function bodies keep dot access: the VM seals those names itself.
            assert!(out.contains(".InsideFunction"), "{out}");
        }
        // A Luau top-level loop reads the sealed name from one cached local.
        // Lua 5.1 keeps the dot form there; see `SharedStringPool::for_lua51`.
        let luau = build(false);
        assert!(!luau.contains("InsideLoop"), "{luau}");
        let cached = luau.split("print(t[").nth(1).and_then(|rest| rest.split(']').next());
        let cached = cached.expect("the loop indexes with a cached local").trim().to_owned();
        assert!(luau.contains(&format!("local {cached}=")), "{luau}");
        assert!(build(true).contains("t.InsideLoop"));
    }

    #[test]
    fn top_level_table_keys_are_sealed_except_in_wide_tables() {
        let wide = (0..65)
            .map(|index| format!("WideKey{index} = {index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!(
            "local small = {{ ConstructorKey = 1, ab = 2, nested = {{ InnerKeyName = 3 }} }}\n\
             local function f() return {{ InsideFunctionKey = 4 }} end\n\
             local wide = {{ {wide}, inner = {{ WideInnerKey = 5 }} }}\n\
             return small, wide, f\n"
        );
        let out = large_stack(move || {
            print(&StringEncrypt { seed: 7 }.apply(parse(&source).unwrap()))
        });
        assert!(!out.contains("ConstructorKey"), "{out}");
        assert!(!out.contains("InnerKeyName"), "{out}");
        // Short names, function bodies and bulk tables keep their plain keys.
        assert!(out.contains("ab = 2"), "{out}");
        assert!(out.contains("InsideFunctionKey = 4"), "{out}");
        assert!(out.contains("WideKey64 = 64"), "{out}");
        assert!(out.contains("WideInnerKey = 5"), "{out}");
    }

    #[test]
    fn a_loop_without_a_free_cached_local_keeps_its_field_names() {
        // 100 top-level locals leave the root no loop-literal slots.
        let locals = (0..100)
            .map(|index| format!("local v{index} = {index}\n"))
            .collect::<String>();
        let source = format!(
            "{locals}local t = {{}}\nprint(t.OutsideLoop)\nfor i = 1, 3 do print(t.InsideLoop) end\n"
        );
        let out = large_stack(move || {
            print(&StringEncrypt { seed: 7 }.apply(parse(&source).unwrap()))
        });
        assert!(!out.contains("OutsideLoop"), "{out}");
        assert!(out.contains("t.InsideLoop"), "{out}");
    }

    #[test]
    fn bulk_top_level_field_names_stop_being_sealed_at_the_budgets() {
        let build = |source: String| {
            large_stack(move || print(&StringEncrypt { seed: 7 }.apply(parse(&source).unwrap())))
        };
        let distinct = (0..FIELD_NAME_BUDGET + 20)
            .map(|index| format!("t.Distinct{index:04} = {index}\n"))
            .collect::<String>();
        let out = build(format!("local t = {{}}\n{distinct}"));
        assert!(!out.contains("Distinct0000"), "first name must be sealed");
        assert_eq!(out.matches("t.Distinct").count(), 20);

        let repeated = "t.Repeated = 1\n".repeat(FIELD_SITE_BUDGET + 30);
        let out = build(format!("local t = {{}}\n{repeated}"));
        assert_eq!(out.matches("t.Repeated").count(), 30);
    }

    #[test]
    fn decoder_handles_escapes_utf8_binary_and_long_strings() {
        let ast = parse(
            r#"return "a\000\x42\u{1F642}", [[
long]]"#,
        )
        .unwrap();
        let mut found = Vec::new();
        struct Read<'a>(&'a mut Vec<Vec<u8>>);
        impl VisitorMut for Read<'_> {
            fn visit_expression_end(&mut self, expression: Expression) -> Expression {
                if let Some(value) = expression_string_bytes(&expression) {
                    self.0.push(value);
                }
                expression
            }
        }
        Read(&mut found).visit_ast(ast);
        assert_eq!(found[0], b"a\0B\xF0\x9F\x99\x82");
        assert_eq!(found[1], b"long");
    }

    #[test]
    fn emits_one_encrypted_deduplicated_pool() {
        let source = "print(\"hello world\")\nprint(\"hello world\")\nprint('other value')";
        let output =
            large_stack(move || print(&SharedStringPool::new(8).apply(parse(source).unwrap())));
        assert!(!output.contains("hello world"));
        assert!(!output.contains("other value"));
        // Only the record codec trims partial words; there is no bulk pool decoder.
        assert_eq!(output.matches("string.sub").count(), 1);
        let parse_output = output.clone();
        assert!(
            large_stack(move || parse(&parse_output).is_ok()),
            "must reparse: {output}"
        );
    }

    #[test]
    fn authenticated_ciphertext_stays_opaque_while_customer_literals_are_protected() {
        large_stack(|| {
            let ciphertext = [0u8, 255, 17, 65].repeat(256);
            let literal = lua_bytes(&ciphertext);
            let source = format!("-- authenticated ciphertext is not a source directive\nreturn {literal},'ordinary customer plaintext'");
            let _scope = luaris_ast::provenance::build_scope(&source);
            luaris_ast::provenance::register_authenticated_ciphertext(&ciphertext);
            let split = crate::split_strings::SplitStrings::with_config(7, Default::default()).unwrap();
            let pool = SharedStringPool::new(8);
            let output = luaris_ast::run(&source, &[&split, &pool]).unwrap();
            assert!(output.contains(&literal), "generated ciphertext was fragmented or resealed");
            assert!(!output.contains("ordinary customer plaintext"));
            // Arbitrary data does not gain this treatment in a separate build.
            {
                let _another = luaris_ast::provenance::build_scope(&source);
                let transformed = print(&split.apply(parse(&source).unwrap()));
                assert!(!transformed.contains(&literal));
            }
        });
    }

    #[test]
    fn seed_is_deterministic_and_polymorphic() {
        let (a, b, c) = large_stack(|| {
            let ast = parse("return 'a long pooled value', 'another pooled value'").unwrap();
            (
                print(&SharedStringPool::new(7).apply(ast.clone())),
                print(&SharedStringPool::new(7).apply(ast.clone())),
                print(&SharedStringPool::new(8).apply(ast)),
            )
        });
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn lexical_functions_receive_distinct_string_domains() {
        large_stack(|| {
            let ast = parse(
                "local function left() return 'left-domain-secret' end\nlocal function right() return 'right-domain-secret' end\nprint(left(),right())",
            )
            .unwrap();
            let mut visitor = DomainVisitor::new(0x51_71_91, 0, all_identifier_texts(&ast));
            visitor.push_domain();
            let _ = visitor.visit_ast(ast);
            visitor.domains.push(visitor.frames.pop().unwrap());
            let populated = visitor
                .domains
                .iter()
                .filter(|domain| !domain.locations.is_empty())
                .collect::<Vec<_>>();
            assert_eq!(populated.len(), 2);
            assert_ne!(populated[0].id, populated[1].id);
            assert_ne!(populated[0].seed, populated[1].seed);
            assert_ne!(populated[0].locations, populated[1].locations);
        });
    }

    #[test]
    fn validates_inline_threshold() {
        assert!(SharedStringPool::with_config(
            1,
            SharedStringPoolConfig {
                inline_threshold: 17
            }
        )
        .is_err());
    }
}
