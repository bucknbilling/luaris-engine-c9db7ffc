//! Portable mixed Boolean arithmetic for explicitly selected expressions.
//! Evaluate the user's value/context once. Integer transformations are exact;
//! fractions, signed zero, infinities, NaN and non-numeric results are retained.
use full_moon::ast::{
    Ast, BinOp, Call, Expression, Field, FunctionArgs, Prefix, Suffix, UnOp, Var,
};
use full_moon::node::Node;
use full_moon::visitors::{Visit, VisitMut, Visitor, VisitorMut};
const SALT: u64 = 0x5245_5752_5445;

struct Settings {
    rounds: usize,
    context: Vec<String>,
}
fn label(e: &Expression) -> Option<String> {
    match e {
        Expression::Var(Var::Name(n)) => Some(n.token().to_string().to_ascii_lowercase()),
        Expression::String(s) => crate::string_encrypt::token_string_bytes(s)
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.to_ascii_lowercase()),
        _ => None,
    }
}
fn settings(e: Option<&Expression>) -> Settings {
    let mut preset = "extreme".to_owned();
    let mut budget = "medium".to_owned();
    let mut context = Vec::new();
    if let Some(e) = e {
        if let Expression::TableConstructor(t) = e {
            let mut seen = std::collections::HashSet::new();
            for field in t.fields().iter() {
                let Field::NameKey { key, value, .. } = field else {
                    super::reject_macro(
                        "REWRITE options must be named preset, budget or context fields",
                    );
                };
                let name = key.token().to_string();
                if !seen.insert(name.clone()) {
                    super::reject_macro("REWRITE options must not be duplicated");
                }
                match name.as_str() {
                    "preset" => {
                        preset = label(value).unwrap_or_else(|| {
                            super::reject_macro(
                                "REWRITE preset must be fast, standard, strong or extreme",
                            )
                        })
                    }
                    "budget" => {
                        budget = label(value).unwrap_or_else(|| {
                            super::reject_macro("REWRITE budget must be small, medium or large")
                        })
                    }
                    "context" => {
                        if value.to_string().trim() == "nil" {
                            continue;
                        }
                        let Expression::TableConstructor(t) = value.as_ref() else {
                            super::reject_macro(
                                "REWRITE context must be a list of numeric variable names",
                            );
                        };
                        for field in t.fields().iter() {
                            match field {
                                Field::NoKey(Expression::Var(Var::Name(n))) => {
                                    context.push(n.to_string())
                                }
                                _ => super::reject_macro(
                                    "REWRITE context must be a list of numeric variable names",
                                ),
                            }
                        }
                        if context.len() > 32 {
                            super::reject_macro("REWRITE supports at most 32 context variables");
                        }
                    }
                    _ => super::reject_macro(
                        "REWRITE options must be named preset, budget or context fields",
                    ),
                }
            }
        } else {
            preset = label(e).unwrap_or_else(|| {
                super::reject_macro("REWRITE expects an options table or a preset name")
            });
        }
    }
    let rounds = match preset.as_str() {
        "fast" => 1,
        "standard" => 2,
        "strong" => 3,
        "extreme" => 4,
        _ => super::reject_macro("REWRITE preset must be fast, standard, strong or extreme"),
    };
    let cap = match budget.as_str() {
        "small" => 1,
        "medium" => 2,
        "large" => 4,
        _ => super::reject_macro("REWRITE budget must be small, medium or large"),
    };
    Settings {
        rounds: rounds.min(cap),
        context,
    }
}
struct Unsupported(bool);
impl Visitor for Unsupported {
    fn visit_expression(&mut self, e: &Expression) {
        if let Expression::BinaryOperator { binop, .. } = e {
            self.0 |= matches!(
                binop.tokens().next().unwrap().token().to_string().trim(),
                "/" | "//" | "%" | "^"
            );
        }
        self.0 |= matches!(e, Expression::Function(_));
    }
}
struct Rewriter {
    seed: u64,
    type_name: String,
    error_name: String,
    bit_name: String,
    integer_name: String,
    uses_bits: bool,
    used: bool,
}

struct Bitwise<'a> {
    helper: &'a str,
    used: bool,
}
impl VisitorMut for Bitwise<'_> {
    fn visit_expression_end(&mut self, expression: Expression) -> Expression {
        let replacement = match &expression {
            Expression::UnaryOperator {
                unop: UnOp::Tilde(_),
                expression,
            } => Some(format!("{}(0,({expression}))", self.helper)),
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let op = match binop {
                    BinOp::Ampersand(_) => Some(1),
                    BinOp::Pipe(_) => Some(2),
                    BinOp::Tilde(_) => Some(3),
                    BinOp::DoubleLessThan(_) => Some(4),
                    BinOp::DoubleGreaterThan(_) => Some(5),
                    _ => None,
                };
                op.map(|op| format!("{}({op},({lhs}),({rhs}))", self.helper))
            }
            _ => None,
        };
        let Some(replacement) = replacement else {
            return expression;
        };
        self.used = true;
        let (leading, trailing) = expression.surrounding_trivia();
        crate::util::graft_trivia(
            crate::util::parse_expr(&replacement).expect("portable bitwise call must parse"),
            leading.into_iter().cloned().collect(),
            trailing.into_iter().cloned().collect(),
        )
    }
}

fn bit_helper(name: &str, integer_name: &str, type_name: &str, error_name: &str) -> String {
    // The two advertised targets use doubles. Define portable unsigned 32-bit
    // operations explicitly instead of borrowing another host's 64-bit rules.
    format!(
        r#"local {integer_name}=function(v)
if {type_name}(v)~="number" or v~=v or v%1~=0 or v<=-9007199254740992 or v>=9007199254740992 then {error_name}("LUARIS_REWRITE_BITWISE_INTEGER",0) end
return v
end
local {name}=function(op,a,b)
a={integer_name}(a)%4294967296
if op==0 then return 4294967295-a end
b={integer_name}(b)
if op>=4 then
if b<0 then op=9-op b=-b end
if b>=32 then return 0 end
if op==4 then return (a*2^b)%4294967296 end
local v=a/2^b return v-v%1
end
b=b%4294967296
local value,weight=0,1
for i=1,32 do
local aa,bb=a%2,b%2
local part
if op==1 then part=aa*bb elseif op==2 then part=aa+bb-aa*bb else part=(aa+bb)%2 end
value=value+part*weight
a=(a-aa)/2 b=(b-bb)/2 weight=weight*2
end
return value
end
"#
    )
}
impl VisitorMut for Rewriter {
    fn visit_expression_end(&mut self, e: Expression) -> Expression {
        let Expression::FunctionCall(c) = &e else {
            return e;
        };
        if !matches!(c.prefix(),Prefix::Name(n) if matches!(n.token().to_string().as_str(),"LUARIS_REWRITE"|"LPH_REWRITE"))
        {
            return e;
        }
        let suffixes = c.suffixes().collect::<Vec<_>>();
        let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
            suffixes.as_slice()
        else {
            super::reject_macro(
                "REWRITE requires a parenthesized expression and optional settings",
            );
        };
        let args = arguments.iter().collect::<Vec<_>>();
        if !(1..=2).contains(&args.len()) {
            super::reject_macro("REWRITE requires an expression and optional settings");
        }
        let options = settings(args.get(1).copied());
        let mut bits = Bitwise {
            helper: &self.bit_name,
            used: false,
        };
        let value = args[0].clone().visit_mut(&mut bits);
        self.uses_bits |= bits.used;
        self.used = true;
        let ty = &self.type_name;
        let mut source=format!("(function(v{}) if {ty}(v)~=\"number\" or v==0 or v%1~=0 or v< -2147483648 or v>2147483647 then return v end ",
            (0..options.context.len()).map(|i|format!(",c{i}")).collect::<String>());
        for round in 0..options.rounds {
            self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let mask = self.seed % 65535 + 1;
            source.push_str(&format!("do local a=v+2147483648 local b={mask} "));
            for i in 0..options.context.len() {
                source.push_str(&format!("if {ty}(c{i})==\"number\" and c{i}> -9007199254740992 and c{i}<9007199254740992 then b=(b+c{i}-c{i}%1)%4294967296 end "));
            }
            // v + bias + mask = xor(v+bias,mask) + 2*and(v+bias,mask).
            // Integer parity is portable to Lua 5.1 and never invokes metamethods.
            source.push_str("local saved=b local x=0 local both=0 local weight=1 for bit=1,32 do local aa=a%2 local bb=b%2 x=x+((aa+bb)%2)*weight both=both+aa*bb*weight a=(a-aa)/2 b=(b-bb)/2 weight=weight*2 end ");
            // Alternate the algebraic reconstruction to avoid one fixed spelling.
            source.push_str(if round % 2 == 0 {
                "v=(x+2*both)-saved-2147483648 end "
            } else {
                "v=(both+both+x)-(saved+2147483648) end "
            });
        }
        source.push_str(&format!(
            "return v end)(({}){})",
            value,
            options
                .context
                .iter()
                .map(|s| format!(",({s})"))
                .collect::<String>()
        ));
        let (leading, trailing) = e.surrounding_trivia();
        crate::util::graft_trivia(
            crate::util::parse_expr(&source).expect("owned MBA expression must parse"),
            leading.into_iter().cloned().collect(),
            trailing.into_iter().cloned().collect(),
        )
    }
}
pub(super) fn rewrite(ast: Ast) -> Ast {
    let mut reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("LUARIS_REWRITE") && !reserved.contains("LPH_REWRITE") {
        reject_remaining_bits(&ast);
        return ast;
    }
    struct Validate;
    impl Visitor for Validate {
        fn visit_function_call(&mut self, call: &full_moon::ast::FunctionCall) {
            if !matches!(call.prefix(),Prefix::Name(n) if matches!(n.token().to_string().as_str(),"LUARIS_REWRITE"|"LPH_REWRITE"))
            {
                return;
            }
            let suffixes = call.suffixes().collect::<Vec<_>>();
            if let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                arguments, ..
            }))] = suffixes.as_slice()
            {
                if let Some(target) = arguments.iter().next() {
                    let mut unsupported = Unsupported(false);
                    target.visit(&mut unsupported);
                    if unsupported.0 {
                        super::reject_macro("REWRITE does not accept division, floor division, modulo, exponentiation or function definitions");
                    }
                }
            }
        }
    }
    Validate.visit_ast(&ast);
    reserved.extend(
        [
            "v", "a", "b", "saved", "x", "both", "weight", "bit", "aa", "bb",
        ]
        .map(str::to_owned),
    );
    reserved.extend((0..32).map(|i| format!("c{i}")));
    let mut names = crate::namegen::NameGen::new(SALT, reserved);
    let mut visitor = Rewriter {
        seed: SALT,
        type_name: names.fresh(),
        error_name: names.fresh(),
        bit_name: names.fresh(),
        integer_name: names.fresh(),
        uses_bits: false,
        used: false,
    };
    let ast = visitor.visit_ast(ast);
    reject_remaining_bits(&ast);
    if !visitor.used {
        return ast;
    }
    let mut stmts = ast
        .nodes()
        .stmts_with_semicolon()
        .cloned()
        .collect::<Vec<_>>();
    let at = usize::from(
        stmts
            .first()
            .is_some_and(|(s, _)| super::is_attributes_call(s)),
    );
    stmts.insert(
        at,
        (
            crate::util::parse_stmt(&format!("local {}=type\n", visitor.type_name)).unwrap(),
            None,
        ),
    );
    if visitor.uses_bits {
        let helper = luaris_ast::parse(&format!(
            "local {}=error\n{}",
            visitor.error_name,
            bit_helper(
                &visitor.bit_name,
                &visitor.integer_name,
                &visitor.type_name,
                &visitor.error_name
            )
        ))
        .expect("portable bitwise helper must parse");
        stmts.splice(
            at + 1..at + 1,
            helper.nodes().stmts_with_semicolon().cloned(),
        );
    }
    let block = ast.nodes().clone().with_stmts(stmts);
    luaris_ast::parse(&luaris_ast::print(&ast.with_nodes(block))).expect("MBA output must parse")
}

pub(super) fn reject_remaining_bits(ast: &Ast) {
    struct Remaining;
    impl Visitor for Remaining {
        fn visit_expression(&mut self, expression: &Expression) {
            if matches!(
                expression,
                Expression::BinaryOperator {
                    binop: BinOp::Ampersand(_)
                        | BinOp::Pipe(_)
                        | BinOp::Tilde(_)
                        | BinOp::DoubleLessThan(_)
                        | BinOp::DoubleGreaterThan(_),
                    ..
                } | Expression::UnaryOperator {
                    unop: UnOp::Tilde(_),
                    ..
                }
            ) {
                super::reject_macro("Bitwise operator syntax must be inside LUARIS_REWRITE or LPH_REWRITE for Luau and Lua 5.1 targets");
            }
        }
    }
    Remaining.visit_ast(ast);
}
#[cfg(test)]
mod tests {
    use super::*;
    fn apply(s: &str) -> String {
        let s = s.to_owned();
        let result = std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || luaris_ast::print(&rewrite(luaris_ast::parse(&s).unwrap())))
            .unwrap()
            .join();
        match result {
            Ok(out) => out,
            Err(error) => std::panic::resume_unwind(error),
        }
    }
    fn run(source: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "luaris-mba-{}-{:?}.luau",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, source).unwrap();
        let output = std::process::Command::new("luau.exe")
            .arg(&path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(path);
        assert!(
            output.status.success(),
            "{}\n{source}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
    #[test]
    fn settings_and_context_drive_real_mba() {
        let fast =
            apply("local k=9 print(LPH_REWRITE(4242,{preset='fast',budget='large',context={k}}))");
        let strong = apply("print(LUARIS_REWRITE(4242,{preset=strong,budget=large}))");
        assert!(!fast.contains("LPH_REWRITE(") && fast.contains("for bit=1,32"));
        assert!(strong.len() > fast.len());
        assert_eq!(run(&fast), "4242");
        assert_eq!(run(&strong), "4242");
    }
    #[test]
    fn preserves_boundaries_nonintegers_and_single_evaluation() {
        let source="local calls=0 local function value(v) calls+=1 return v end local context=-13 for _,v in {-2147483648,-1,0,1,2147483647,2147483648,0.25,math.huge,-math.huge} do assert(LUARIS_REWRITE(value(v),{context={context},preset=extreme,budget=large})==v) end local t={} assert(LUARIS_REWRITE(value(t))==t) local zero=-0.0 assert(1/LUARIS_REWRITE(zero)==1/zero) local nan=0/0 assert(LUARIS_REWRITE(nan)~=LUARIS_REWRITE(nan)) print(calls)";
        assert_eq!(run(&apply(source)), "10");
    }
    #[test]
    fn bitwise_operators_preserve_precedence_shifts_and_single_evaluation() {
        let source = r#"
local type,error,bit32=nil,nil,nil
local goto=7
local function identity<T>(value:T):T return value end
assert(LUARIS_REWRITE(identity<<number>>(goto) & 3)==3)
assert(LUARIS_REWRITE((identity)<<number>>(goto) & 3)==3)
local t={identity}
assert(LUARIS_REWRITE(t[1]<<number>>(goto) & 3)==3)
assert(LUARIS_REWRITE(goto & 3)==3)
assert(LUARIS_REWRITE(goto | 8)==15)
assert(LUARIS_REWRITE(goto ~ 3)==4)
assert(LUARIS_REWRITE(~0)==4294967295)
assert(LUARIS_REWRITE(-1 >> 1)==2147483647)
assert(LUARIS_REWRITE(1 << 31)==2147483648)
assert(LUARIS_REWRITE(1 << 32)==0)
assert(LUARIS_REWRITE(8 << -1)==4)
assert(LUARIS_REWRITE(8 >> -1)==16)
assert(LUARIS_REWRITE(1 | 2 & 4)==1)
assert(LUARIS_REWRITE((~0 ~ 3) & 255)==252)
local a,b,c=7,2,1
assert(LUARIS_REWRITE((a<<b)>>(c))==14)
local log=''
local function value(tag,v) log=log..tag return v,nil end
assert(LUARIS_REWRITE(value('a',7) & value('b',3))==3 and log=='ab')
local ok,message=pcall(function() return LUARIS_REWRITE(1.5 & 2) end)
assert(not ok and message:find('LUARIS_REWRITE_BITWISE_INTEGER',1,true))
ok=pcall(function() return LUARIS_REWRITE({} & 2) end) assert(not ok)
ok=pcall(function() return LUARIS_REWRITE(1 << math.huge) end) assert(not ok)
print('bits-ok')
"#;
        assert_eq!(run(&apply(source)), "bits-ok");
    }
    #[test]
    fn portable_bitwise_matches_native_bit32_at_integer_boundaries() {
        let source = r#"
local values={0,1,7,-1,-2147483648,2147483647,4294967295,4294967296,9007199254740991}
for _,a in ipairs(values) do
assert(LUARIS_REWRITE(~a)==bit32.bnot(a))
for _,b in ipairs(values) do
assert(LUARIS_REWRITE(a & b)==bit32.band(a,b))
assert(LUARIS_REWRITE(a | b)==bit32.bor(a,b))
assert(LUARIS_REWRITE(a ~ b)==bit32.bxor(a,b))
end
for _,b in ipairs({-40,-32,-31,-1,0,1,31,32,40}) do
assert(LUARIS_REWRITE(a << b)==bit32.lshift(a,b))
assert(LUARIS_REWRITE(a >> b)==bit32.rshift(a,b))
end
end
print('oracle-ok')
"#;
        assert_eq!(run(&apply(source)), "oracle-ok");
    }
    #[test]
    fn rejects_unsupported_operators_and_unknown_options() {
        for source in [
            "return LPH_REWRITE(1/2)",
            "return LPH_REWRITE(1,{preset=typo})",
            "return LPH_REWRITE(1,{context={f()}})",
            "return LPH_REWRITE(1,{budget=huge})",
            "return 7 & 3",
            "return LUARIS_REWRITE(7) | 3",
        ] {
            assert!(
                std::panic::catch_unwind(|| apply(source)).is_err(),
                "{source}"
            );
        }
    }
    #[test]
    fn leaves_unmarked_source_untouched() {
        let source = "local x=1000+7\n";
        assert_eq!(apply(source), source);
    }
}
