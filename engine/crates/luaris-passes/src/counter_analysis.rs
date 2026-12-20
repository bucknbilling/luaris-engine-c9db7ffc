//! BLA-inspired shared-state decoys for Lua 5.1 and Luau. Checkpoints are
//! woven into customer functions before encryption and virtualization.
//! This raises analysis cost; it does not prove an analyzer cannot recover code.

use crate::{namegen::NameGen, rng::Rng, scope::all_identifier_texts};
use full_moon::{
    ast::{Ast, Expression, FunctionBody, NumericFor, GenericFor, While, Repeat},
    visitors::VisitorMut,
};
use luaris_ast::Transform;

pub struct CounterAnalysis {
    pub seed: u64,
}

impl Transform for CounterAnalysis {
    fn name(&self) -> &'static str {
        "counter_analysis"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let mut names = NameGen::new(self.seed ^ 0xB1A0_2026, all_identifier_texts(&ast));
        let checkpoint = names.fresh();
        let mut rng = Rng::new(self.seed ^ 0xB1A0_5EA1);
        let seal = 1 + rng.next() % 1_000_003;
        let mut rows = Vec::new();
        let mut expected = Vec::new();
        let mut witnesses = Vec::new();
        let (mut binding_low,mut binding_high)=(0u64,0u64);
        // Bounded independent of input size, including large multi-bundle builds.
        for family in [
            "ABI_DISPATCH",
            "STATE_TRANSITION",
            "SYMBOL_OFFSETS",
            "CACHE_EPOCH",
            "ATTESTATION_SLOT",
            "CANARY_MANIFEST",
        ] {
            let row = format!("{family}:{:016x}:{:016x}", rng.next(), rng.next());
            let digest = row
                .bytes()
                .fold(0u64, |h, b| (h * 33 + b as u64) % 1_000_003);
            let witness=row.bytes().fold(0u64,|h,b|(h*65_599+u64::from(b))%1_000_003);
            binding_low=(binding_low*33+digest)%1_000_003;
            binding_high=(binding_high*257+witness)%1_000_003;
            rows.push(format!("\"{row}\""));
            expected.push(digest.to_string());
            witnesses.push(witness.to_string());
        }
        let salts: Vec<u64> = (0..8).map(|_| 1 + rng.next() % 65_521).collect();
        let functions = salts
            .iter()
            .map(|salt| format!("function(x)return(x+{salt})%1000003 end"))
            .collect::<Vec<_>>()
            .join(",");
        let salt_table = salts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let prelude = format!(
            r#"
local {checkpoint}=(function()
local rows={{{rows}}} local expected={{{expected}}} local witnesses={{{witnesses}}}
local byte,fail=string.byte,error
local routes={{{functions}}} local salts={{{salt_table}}}
local state={seal} local cursor=0
local function hash(s)local h,g=0,0 for i=1,#s do local b=byte(s,i) h=(h*33+b)%1000003 g=(g*65599+b)%1000003 end return h,g end
local low,high=0,0
for i=1,#rows do local h,g=hash(rows[i]) if h~=expected[i] or g~=witnesses[i] then fail("Luaris integrity check failed",0) end low=(low*33+h)%1000003 high=(high*257+g)%1000003 end
local binding=high*1000003+low+1
return function(tag,encoded)
cursor=cursor+1
if cursor==64 then
cursor=0 local row=state%#rows+1
local h,g=hash(rows[row])
if h~=expected[row] or g~=witnesses[row] then fail("Luaris integrity check failed",0) end
end
state=(state*33+tag)%1000003
local index=state%#routes+1
local nextstate=routes[index](state)
if nextstate~=(state+salts[index])%1000003 then fail("Luaris integrity check failed",0) end
state=nextstate
if encoded~=nil then if tag%2==0 then return encoded-binding else return encoded+binding end end
return {seal}
end end)()
{checkpoint}({seal})
"#,
            rows = rows.join(","),
            expected = expected.join(",")
            ,witnesses=witnesses.join(",")
        );
        #[derive(Default)]
        struct Frame { bound:bool, loops:usize }
        struct Weave {
            checkpoint: String,
            next: u64,
            binding:i64,
            frames:Vec<Frame>,
        }
        impl VisitorMut for Weave {
            fn visit_function_body(&mut self,body:FunctionBody)->FunctionBody {self.frames.push(Frame::default());body}
            fn visit_expression_end(&mut self,expression:Expression)->Expression {
                let frame=self.frames.last_mut().expect("constant binding frame");
                if frame.bound||frame.loops>0{return expression;}
                let Expression::Number(token)=&expression else{return expression;};
                // Integer arithmetic would erase the subtype of literals like -0.0.
                let Some(value)=crate::numbers::parse_unsigned_integer(&token.token().to_string())
                    .filter(|&n| n<=i32::MAX as u64) else{return expression;};
                frame.bound=true;self.next=self.next.wrapping_add(1);let tag=self.next%1_000_003;
                let encoded=value as i64+if tag%2==0{self.binding}else{-self.binding};
                let replacement=crate::util::parse_expr(&format!("{}({tag},{encoded})",self.checkpoint)).expect("bound integer expression");
                crate::util::graft_parsed_trivia(replacement,token.leading_trivia().cloned().collect(),token.trailing_trivia().cloned().collect())
            }
            fn visit_numeric_for(&mut self,node:NumericFor)->NumericFor{self.frames.last_mut().unwrap().loops+=1;node}
            fn visit_numeric_for_end(&mut self,node:NumericFor)->NumericFor{self.frames.last_mut().unwrap().loops-=1;node}
            fn visit_generic_for(&mut self,node:GenericFor)->GenericFor{self.frames.last_mut().unwrap().loops+=1;node}
            fn visit_generic_for_end(&mut self,node:GenericFor)->GenericFor{self.frames.last_mut().unwrap().loops-=1;node}
            fn visit_while(&mut self,node:While)->While{self.frames.last_mut().unwrap().loops+=1;node}
            fn visit_while_end(&mut self,node:While)->While{self.frames.last_mut().unwrap().loops-=1;node}
            fn visit_repeat(&mut self,node:Repeat)->Repeat{self.frames.last_mut().unwrap().loops+=1;node}
            fn visit_repeat_end(&mut self,node:Repeat)->Repeat{self.frames.last_mut().unwrap().loops-=1;node}
            fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
                self.frames.pop().expect("constant binding frame");
                self.next = self.next.wrapping_add(1);
                let prefix =
                    luaris_ast::parse(&format!("{}({})\n", self.checkpoint, self.next % 1_000_003))
                        .expect("checkpoint parses");
                let statements = prefix
                    .nodes()
                    .stmts_with_semicolon()
                    .map(|(s, t)| (s.clone(), t.clone()))
                    .collect();
                let block = crate::util::prepend_block_statements(body.block().clone(), statements);
                body.with_block(block)
            }
        }
        let woven = Weave {
            checkpoint,
            next: seal,
            binding:(binding_high*1_000_003+binding_low+1)as i64,
            frames:vec![Frame::default()],
        }
        .visit_ast(ast);
        crate::util::prepend_chunk_prelude(woven, &prelude).update_positions()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    #[test]
    fn preserves_floating_literal_spellings() {
        let source = "local function f() return -0.0, 42.0, 1e2, 73 end return f()";
        let output = print(&CounterAnalysis { seed: 42 }.apply(parse(source).unwrap()));
        let customer = output.rsplit("local function f()").next().unwrap();
        assert!(customer.contains("return -0.0, 42.0, 1e2,"));
        assert!(!customer.contains(", 73 end"));
    }

    #[test]
    fn deterministic_bounded_and_woven_into_nested_functions() {
        let source="local function f(...) local function g(x)return x end return g(select('#',...)),... end return f(1,nil,3)";
        let emit = |seed| print(&CounterAnalysis { seed }.apply(parse(source).unwrap()));
        let output = emit(42);
        assert_eq!(output, emit(42));
        assert_ne!(output, emit(43));
        assert!(parse(&output).is_ok());
        assert!(output.len() < 5000);
        assert!(output.contains("CANARY_MANIFEST:"));
        // Every original body has a live checkpoint, even a return-only closure.
        assert!(output.contains("1000003"));
        let function_body = output.rsplit("local function g(x)").next().unwrap();
        assert!(!function_body.starts_with("return x"));
    }
}
