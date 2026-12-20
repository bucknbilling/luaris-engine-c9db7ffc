//! Seeded byte-correct string splitting with all three legacy reconstruction
//! families: direct concatenation, table.concat, and authenticated fragment chains.

use luaris_ast::{print, Transform};
use full_moon::ast::{Ast, Expression};
use full_moon::visitors::VisitorMut;

use crate::namegen::NameGen;
use crate::rng::Rng;
use crate::scope::all_identifier_texts;
use crate::string_encrypt::{expression_string_bytes, lua_bytes};
use crate::util::{graft_trailing, parse_expr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitConcatenationType {
    Strcat,
    Table,
    Custom,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitCustomFunctionType {
    Global,
    Local,
    Inline,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SplitStringsConfig {
    pub threshold: f64,
    pub min_length: usize,
    pub max_length: usize,
    pub concatenation_type: SplitConcatenationType,
    pub custom_function_type: SplitCustomFunctionType,
    pub custom_local_functions_count: usize,
}

impl Default for SplitStringsConfig {
    fn default() -> Self {
        Self {
            threshold: 1.0,
            min_length: 5,
            max_length: 5,
            concatenation_type: SplitConcatenationType::Custom,
            custom_function_type: SplitCustomFunctionType::Global,
            custom_local_functions_count: 1,
        }
    }
}

impl SplitStringsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !self.threshold.is_finite() || !(0.0..=1.0).contains(&self.threshold) {
            return Err("threshold must be between 0 and 1".to_owned());
        }
        if !(1..=64).contains(&self.min_length) {
            return Err("minLength must be between 1 and 64".to_owned());
        }
        if self.max_length < self.min_length || self.max_length > 128 {
            return Err("maxLength must be between minLength and 128".to_owned());
        }
        if !(1..=8).contains(&self.custom_local_functions_count) {
            return Err("customLocalFunctionsCount must be between 1 and 8".to_owned());
        }
        Ok(())
    }
}

pub struct SplitStrings;

pub struct ConfiguredSplitStrings {
    seed: u64,
    config: SplitStringsConfig,
}

impl SplitStrings {
    pub fn with_config(
        seed: u64,
        config: SplitStringsConfig,
    ) -> Result<ConfiguredSplitStrings, String> {
        config.validate()?;
        Ok(ConfiguredSplitStrings { seed, config })
    }
}

impl Transform for SplitStrings {
    fn name(&self) -> &'static str {
        "split_strings"
    }

    fn apply(&self, ast: Ast) -> Ast {
        ConfiguredSplitStrings {
            seed: 0x53_50_4c_49_54,
            config: SplitStringsConfig::default(),
        }
        .apply(ast)
    }
}

impl Transform for ConfiguredSplitStrings {
    fn name(&self) -> &'static str {
        "split_strings"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let ast = crate::util::parenthesize_string_calls(ast);
        let mut names = NameGen::new(self.seed ^ 0x53_50_4c_49_54, all_identifier_texts(&ast));
        let helper_count = match (
            self.config.concatenation_type,
            self.config.custom_function_type,
        ) {
            (SplitConcatenationType::Custom, SplitCustomFunctionType::Local) => {
                self.config.custom_local_functions_count
            }
            (SplitConcatenationType::Custom, SplitCustomFunctionType::Global) => 1,
            (SplitConcatenationType::Table, _) => 1,
            _ => 0,
        };
        let helpers: Vec<String> = (0..helper_count).map(|_| names.fresh()).collect();
        let pool_name = names.fresh();
        let mut rewrite = SplitRewriter {
            rng: Rng::new(self.seed ^ 0x43_48_55_4e_4b),
            config: &self.config,
            helpers: &helpers,
            pool_name: &pool_name,
            pools: Vec::new(),
            used: false,
            generated_functions: Vec::new(),
        };
        let ast = rewrite.visit_ast(ast);
        if !rewrite.used {
            return ast;
        }

        let mut declarations = match self.config.concatenation_type {
            SplitConcatenationType::Strcat => String::new(),
            SplitConcatenationType::Table => {
                format!("local {}=table.concat\n", helpers[0])
            }
            SplitConcatenationType::Custom
                if self.config.custom_function_type != SplitCustomFunctionType::Inline =>
            {
                helpers
                    .iter()
                    .map(|helper| format!("local {helper}={}", custom_function_source()))
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            }
            SplitConcatenationType::Custom => String::new(),
        };
        if !rewrite.pools.is_empty() {
            let data_marker=luaris_ast::provenance::generated_data_table_marker();
            // The fresh ciphertext constructor is owned code, not customer bytecode.
            let factory=format!(
                "local {pool_name}=(function() return {{{data_marker}{}}} end)()\n",
                rewrite.pools.join(",")
            );
            declarations.push_str(&print(&luaris_ast::provenance::mark_generated_kernels(
                luaris_ast::parse(&factory).expect("owned fragment data constructor must parse")
            )));
        }
        let body = print(&ast);
        luaris_ast::parse(&format!("{declarations}{body}"))
            .expect("generated string fragments must parse; refusing to omit protection")
    }
}

fn custom_function_source() -> String {
    // Traverse a bounded, keyed chain. There is no plaintext chunk table or
    // inverse permutation for a Prometheus reconstructor to concatenate.
    let source = r#"(function(byte,char,concat,fail) return function(t)
local slot,count,state,records=t[1],t[2],t[3],t[4]
local output={}
local cursor=0
for n=1,count do
 local record=records[slot]
 if not record then fail("LUARIS_FRAGMENT_CHAIN",0) end
 local payload,salt=record[1],record[3]
 local successor=(record[2]-state-salt-slot)%16777213
 local tag=(state+salt+successor*31)%65521
 local key=(state+slot+salt)%256
 for p=1,#payload do
  key=(key*109+p*17+salt)%256
  local value=(byte(payload,p)-key)%256
  cursor=cursor+1 output[cursor]=char(value)
  tag=(tag*131+value+p)%65521
 end
 if tag~=record[4] then fail("LUARIS_FRAGMENT_CHAIN",0) end
 state=(tag+state*73+slot)%65521
 slot=successor
end
if slot~=0 then fail("LUARIS_FRAGMENT_CHAIN",0) end
return concat(output)
end end)(string.byte,string.char,table.concat,error)"#;
    let ast =
        luaris_ast::parse(&format!("return {source}")).expect("owned fragment kernel must parse");
    print(&luaris_ast::provenance::mark_generated_kernels(ast))
        .strip_prefix("return ")
        .expect("kernel expression return")
        .to_owned()
}

struct SplitRewriter<'a> {
    rng: Rng,
    config: &'a SplitStringsConfig,
    helpers: &'a [String],
    pool_name: &'a str,
    pools: Vec<String>,
    used: bool,
    generated_functions: Vec<bool>,
}

impl SplitRewriter<'_> {
    fn selected(&mut self) -> bool {
        if self.config.threshold <= 0.0 {
            false
        } else if self.config.threshold >= 1.0 {
            true
        } else {
            (self.rng.next() as f64) / (u64::MAX as f64) <= self.config.threshold
        }
    }

    fn chunks(&mut self, value: &[u8]) -> Option<Vec<Vec<u8>>> {
        let span = self.config.max_length - self.config.min_length + 1;
        let mut chunks = Vec::new();
        let mut index = 0;
        while index < value.len() {
            let length = self.config.min_length + self.rng.next() as usize % span;
            let end = (index + length).min(value.len());
            chunks.push(value[index..end].to_vec());
            index = end;
        }
        (chunks.len() > 1).then_some(chunks)
    }

    fn render(&mut self, chunks: &[Vec<u8>]) -> String {
        match self.config.concatenation_type {
            SplitConcatenationType::Strcat => chunks
                .iter()
                .map(|chunk| lua_bytes(chunk))
                .collect::<Vec<_>>()
                .join(".."),
            SplitConcatenationType::Table => format!(
                "{}({{{}}})",
                self.helpers[0],
                chunks
                    .iter()
                    .map(|chunk| lua_bytes(chunk))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            SplitConcatenationType::Custom => {
                let mut used = std::collections::HashSet::new();
                let slots = (0..chunks.len())
                    .map(|_| loop {
                        let slot = 1 + self.rng.next() % 16_777_212;
                        if used.insert(slot) {
                            break slot;
                        }
                    })
                    .collect::<Vec<_>>();
                let initial = 1 + self.rng.next() % 65520;
                let mut state = initial;
                let mut records = Vec::new();
                for (index, chunk) in chunks.iter().enumerate() {
                    let slot = slots[index];
                    let successor = slots.get(index + 1).copied().unwrap_or(0);
                    let salt = 1 + self.rng.next() % 65520;
                    let mut tag = (state + salt + successor * 31) % 65521;
                    let mut key = (state + slot + salt) % 256;
                    let luaris = chunk
                        .iter()
                        .enumerate()
                        .map(|(p, byte)| {
                            let position = p as u64 + 1;
                            key = (key * 109 + position * 17 + salt) % 256;
                            tag = (tag * 131 + u64::from(*byte) + position) % 65521;
                            byte.wrapping_add(key as u8)
                        })
                        .collect::<Vec<_>>();
                    let link = (successor + state + salt + slot) % 16_777_213;
                    luaris_ast::provenance::register_fragment_ciphertext(&luaris);
                    records.push(format!(
                        "[{slot}]={{{},{link},{salt},{tag}}}",
                        lua_bytes(&luaris)
                    ));
                    state = (tag + state * 73 + slot) % 65521;
                }
                self.rng.shuffle(&mut records);
                // Retain only the sealed fragments. Repeated invocations do
                // not reconstruct the same ciphertext through inner literal
                // decoders; every traversal still validates every fragment.
                self.pools.push(format!(
                    "{{{},{},{initial},{{{}}}}}",
                    slots[0],
                    chunks.len(),
                    records.join(",")
                ));
                let argument = format!("{}[{}]", self.pool_name, self.pools.len());
                match self.config.custom_function_type {
                    SplitCustomFunctionType::Inline => {
                        format!("({})({argument})", custom_function_source())
                    }
                    SplitCustomFunctionType::Global => {
                        format!("{}({argument})", self.helpers[0])
                    }
                    SplitCustomFunctionType::Local => {
                        let index = self.rng.next() as usize % self.helpers.len();
                        format!("{}({argument})", self.helpers[index])
                    }
                }
            }
        }
    }
}

impl VisitorMut for SplitRewriter<'_> {
    fn visit_function_body(&mut self, body: full_moon::ast::FunctionBody) -> full_moon::ast::FunctionBody {
        let generated = self.generated_functions.last().copied().unwrap_or(false)
            || luaris_ast::provenance::is_generated_kernel(&body);
        self.generated_functions.push(generated);
        body
    }

    fn visit_function_body_end(&mut self, body: full_moon::ast::FunctionBody) -> full_moon::ast::FunctionBody {
        self.generated_functions.pop().expect("split function provenance frame");
        body
    }

    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        if self.generated_functions.last().copied().unwrap_or(false) { return expression; }
        let Some(value) = expression_string_bytes(&expression) else {
            return expression;
        };
        if luaris_ast::provenance::is_authenticated_ciphertext(&value)
            || luaris_ast::provenance::is_fragment_ciphertext(&value) {
            return expression;
        }
        let Some(chunks) = self.chunks(&value) else {
            return expression;
        };
        if !self.selected() {
            return expression;
        }
        let Expression::String(token) = &expression else {
            return expression;
        };
        let mut source = self.render(&chunks);
        if self.config.concatenation_type == SplitConcatenationType::Strcat {
            // Keep the literal's precedence under length and other operators.
            source = format!("({source})");
        }
        let replacement = parse_expr(&source).expect("generated fragment access must parse");
        let (replacement, trailing) = crate::util::separate_literal_replacement(replacement, token);
        self.used = true;
        graft_trailing(replacement, trailing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::parse;

    #[test]
    fn strcat_keeps_the_literal_grouped_under_length_and_arithmetic() {
        let source = r#"local n=0; n=n+#"a\000🙂bcdef"; return n, "abcdefghijk"..7"#;
        let config = SplitStringsConfig {
            min_length: 2,
            max_length: 3,
            concatenation_type: SplitConcatenationType::Strcat,
            ..SplitStringsConfig::default()
        };
        let output = luaris_ast::run(source, &[&SplitStrings::with_config(7, config).unwrap()]).unwrap();
        assert!(!output.contains("abcdefghijk"));
        for lua51 in [true, false] {
            assert_eq!(crate::onyx_vm::language::tests::execute(&output, lua51),
                       crate::onyx_vm::language::tests::execute(source, lua51));
        }
    }

    #[test]
    fn minified_literals_after_keywords_do_not_fuse_with_the_replacement() {
        // Minified input: no space between `or`/`and`/`return`/`in` and the literal.
        let source = r#"local a=nil local b=a or"abcdefghijklmnop" local c=b and"qrstuvwxyzABCDEF" if not c then return"GHIJKLMNOPQRSTUV"end return"WXYZ0123456789ab"..c"#;
        for concatenation_type in [SplitConcatenationType::Strcat, SplitConcatenationType::Table, SplitConcatenationType::Custom] {
            let config = SplitStringsConfig { min_length: 2, max_length: 3, concatenation_type, ..SplitStringsConfig::default() };
            let output = luaris_ast::run(source, &[&SplitStrings::with_config(11, config).unwrap()]).unwrap();
            assert!(!output.contains("abcdefghijklmnop"), "{output}");
            for lua51 in [true, false] {
                assert_eq!(crate::onyx_vm::language::tests::execute(&output, lua51),
                           crate::onyx_vm::language::tests::execute(source, lua51));
            }
        }
    }

    #[test]
    fn authenticated_fragment_pools_survive_numeric_passes_and_mixed_vm_lowering() {
        use full_moon::visitors::{Visit,Visitor};
        use crate::{bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation},
            constant_array::{ConstantArray,ConstantArrayConfig},mba::{MbaConfigured,MbaConfig},
            numbers::{NumbersToExpressionsConfigured,NumbersToExpressionsConfig},
            string_encrypt::{SharedStringPool,SharedStringPoolConfig}};
        struct Data(Vec<String>);
        impl Visitor for Data {
            fn visit_table_constructor(&mut self, table:&full_moon::ast::TableConstructor) {
                if luaris_ast::provenance::is_generated_data_table(table) {self.0.push(table.to_string());}
            }
        }
        fn data(ast:&Ast)->Vec<String> {let mut data=Data(Vec::new());ast.nodes().visit(&mut data);data.0}
        let source="local user={--[[!luaris:data:0]]123456} local text='FRAGMENT_CUSTOMER_SECRET_0123456789_abcdefghijklmnopqrstuvwxyz' return user[1],text=='FRAGMENT_CUSTOMER_SECRET_0123456789_abcdefghijklmnopqrstuvwxyz'";
        let _scope=luaris_ast::provenance::build_scope(source);
        let ast=SplitStrings::with_config(73,SplitStringsConfig {
            threshold:1.0,min_length:2,max_length:4,custom_function_type:SplitCustomFunctionType::Local,..Default::default()
        }).unwrap().apply(parse(source).unwrap());
        assert_eq!(data(&ast).len(),1,"only freshly sealed fragment data receives the capability");
        struct Factories(usize);
        impl Visitor for Factories {
            fn visit_function_body(&mut self,body:&full_moon::ast::FunctionBody) {
                if luaris_ast::provenance::is_generated_kernel(body) {
                    if let Some(full_moon::ast::LastStmt::Return(ret))=body.block().last_stmt() {
                        if ret.returns().iter().any(|value|matches!(value,Expression::TableConstructor(table) if luaris_ast::provenance::is_generated_data_table(table))) {self.0+=1;}
                    }
                }
            }
        }
        let mut factories=Factories(0);ast.nodes().visit(&mut factories);
        assert_eq!(factories.0,1,"fresh fragment data has one owned constructor");
        let ast=SharedStringPool::with_config(73,SharedStringPoolConfig {inline_threshold:3}).unwrap().apply(ast);
        let sealed=data(&ast);
        let mut ast=MbaConfigured {seed:73,config:MbaConfig {threshold:1.0}}.apply(ast);
        for seed in [1,7,1337] {
            ast=NumbersToExpressionsConfigured {seed,config:NumbersToExpressionsConfig {threshold:1.0,internal_threshold:0.18,hoist:true}}.apply(ast);
        }
        ast=ConstantArray::with_config(73,ConstantArrayConfig {threshold:1.0,strings_only:true,..Default::default()}).unwrap().apply(ast);
        let preserved=data(&ast);
        assert!(sealed.iter().all(|table|preserved.contains(table)));
        assert!(!print(&ast).contains("{--[[!luaris:data:0]]123456}"),"a customer marker cannot exempt its literal");
        for lua51 in [false,true] {
            let output=print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation:VmImplementation::Mixed,lua51,..Default::default()}).apply(ast.clone()));
            assert!(!output.contains("FRAGMENT_CUSTOMER_SECRET"));
            assert_eq!(crate::onyx_vm::language::tests::execute(&output,lua51),crate::onyx_vm::language::tests::execute(source,lua51));
        }
    }

    #[test]
    fn repeated_custom_split_preserves_issued_helpers_and_sealed_fragments() {
        let source = "local function f() return 'owned original source literal with many fragments' end return f()";
        let _scope = luaris_ast::provenance::build_scope(source);
        let config = SplitStringsConfig { threshold: 1.0, min_length: 3, max_length: 5, ..Default::default() };
        let first = SplitStrings::with_config(51, config.clone()).unwrap().apply(parse(source).unwrap());
        let expected = print(&first);
        assert!(!expected.contains("owned original source literal"));
        let repeated = SplitStrings::with_config(73, config).unwrap().apply(first);
        assert_eq!(print(&repeated), expected);
    }

    #[test]
    fn fragment_provenance_never_exempts_the_shared_pool_and_expires_with_its_build() {
        let value = b"owned fragment ciphertext";
        {
            let _scope = luaris_ast::provenance::build_scope("return 7");
            luaris_ast::provenance::register_fragment_ciphertext(value);
            assert!(luaris_ast::provenance::is_fragment_ciphertext(value));
            assert!(!luaris_ast::provenance::is_authenticated_ciphertext(value));
        }
        assert!(!luaris_ast::provenance::is_fragment_ciphertext(value));
    }

    #[test]
    fn source_comment_cannot_exempt_customer_literals_from_splitting() {
        let source = "local function f() --[[!luaris:kernel:0]]\nreturn 'customer literal must remain protected' end return f()";
        let _scope = luaris_ast::provenance::build_scope(source);
        let output = SplitStrings::with_config(51, SplitStringsConfig { threshold: 1.0, ..Default::default() })
            .unwrap().apply(parse(source).unwrap());
        assert!(!print(&output).contains("customer literal must remain protected"));
    }

    fn output(config: SplitStringsConfig) -> String {
        print(
            &SplitStrings::with_config(7, config)
                .unwrap()
                .apply(parse(r#"return "a\000🙂bcdefghijklmnop""#).unwrap()),
        )
    }

    #[test]
    fn emits_every_concatenation_family() {
        let config = SplitStringsConfig {
            min_length: 2,
            max_length: 3,
            concatenation_type: SplitConcatenationType::Strcat,
            ..SplitStringsConfig::default()
        };
        assert!(output(config.clone()).contains(".."));
        assert!(output(SplitStringsConfig {
            concatenation_type: SplitConcatenationType::Table,
            ..config.clone()
        })
        .contains("table.concat"));
        assert!(output(SplitStringsConfig {
            concatenation_type: SplitConcatenationType::Custom,
            custom_function_type: SplitCustomFunctionType::Inline,
            ..config
        })
        .contains("function"));
    }

    #[test]
    fn local_helper_count_changes_output() {
        let config = SplitStringsConfig {
            min_length: 1,
            max_length: 2,
            custom_function_type: SplitCustomFunctionType::Local,
            custom_local_functions_count: 3,
            ..SplitStringsConfig::default()
        };
        let text = output(config);
        assert!(text.matches("local ").count() >= 3, "{text}");
        assert!(full_moon::parse(&text).is_ok());
    }

    #[test]
    fn threshold_zero_is_identity_and_seed_is_stable() {
        let config = SplitStringsConfig {
            threshold: 0.0,
            ..SplitStringsConfig::default()
        };
        let original = r#"return "abcdefghijk""#;
        let text = print(
            &SplitStrings::with_config(1, config)
                .unwrap()
                .apply(parse(original).unwrap()),
        );
        assert_eq!(text, original);

        let configured = SplitStrings::with_config(99, SplitStringsConfig::default()).unwrap();
        let a = print(&configured.apply(parse(original).unwrap()));
        let configured = SplitStrings::with_config(99, SplitStringsConfig::default()).unwrap();
        let b = print(&configured.apply(parse(original).unwrap()));
        assert_eq!(a, b);
    }

    #[test]
    fn rejects_invalid_ranges() {
        let config = SplitStringsConfig {
            max_length: 4,
            min_length: 5,
            ..SplitStringsConfig::default()
        };
        assert!(config.validate().is_err());
    }
}
