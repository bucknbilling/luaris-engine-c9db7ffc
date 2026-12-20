use super::*;
use std::fmt::Write;

fn v(value: ValueId) -> String {
    format!("v[{}]", value.0)
}
fn tuple(value: TupleId) -> String {
    v(value.0)
}
fn list(values: &[ValueId]) -> String {
    values.iter().copied().map(v).collect::<Vec<_>>().join(",")
}
fn quote(value: &str) -> String {
    crate::string_encrypt::lua_bytes(value.as_bytes())
}

/// Test-only independent execution of the typed CFG, not an Onyx-tape replay.
fn reference(program: &Program) -> String {
    fn emit(proto: &Prototype, factories: &mut Vec<String>) -> usize {
        let id = factories.len() + 1;
        factories.push(String::new());
        let children = proto
            .children
            .iter()
            .map(|child| emit(child, factories))
            .collect::<Vec<_>>();
        if let Body::External(ast) = &proto.body {
            let mut capture = "__neutral_external_capture".to_owned();
            let names = crate::scope::all_identifier_texts(ast);
            while names.contains(&capture) {
                capture.push('_');
            }
            let bindings = proto
                .free_names
                .iter()
                .enumerate()
                .map(|(index, name)| (name.clone(), format!("{capture}[{}][1]", index + 1)))
                .collect();
            let ast = crate::global_proxy::rewrite_free_bindings(ast.clone(), &bindings, 73);
            factories[id - 1] = format!(
                "F[{id}]=function({capture}) {} end\n",
                luaris_ast::print(&ast)
            );
            return id;
        }
        let Body::Graph(graph) = &proto.body else {
            unreachable!()
        };
        let mut out=format!("F[{id}]=function(up) return function(...) local incoming=pack(...) local s,v={{}},{{}} local args=pack(unpack(incoming,{} ,incoming.n))\n",proto.parameters+1);
        for index in 1..=proto.parameters {
            writeln!(
                out,
                "s[{index}]={}",
                if proto.cells.contains(&SlotId(index)) {
                    format!("{{incoming[{index}]}}")
                } else {
                    format!("incoming[{index}]")
                }
            )
            .unwrap();
        }
        writeln!(
            out,
            "local k={{{}}}\nlocal dispatch\ndispatch=function(pc,a,active) while true do",
            proto.constants.join(",")
        )
        .unwrap();
        for (index, block) in graph.blocks.iter().enumerate() {
            writeln!(
                out,
                "{} pc=={index} then",
                if index == 0 { "if" } else { "elseif" }
            )
            .unwrap();
            for (index, value) in block.parameters.iter().enumerate() {
                writeln!(out, "{}=a[{}]", v(*value), index + 1).unwrap();
            }
            for instruction in &block.instructions {
                let value = match &instruction.operation {
                    Operation::Constant(id) => format!("k[{}]", id.0),
                    Operation::Nil => "nil".into(),
                    Operation::ReadSlot { slot, storage } => format!(
                        "s[{}]{}",
                        slot.0,
                        if *storage == Storage::Cell { "[1]" } else { "" }
                    ),
                    Operation::WriteSlot {
                        slot,
                        storage,
                        value,
                    } => {
                        writeln!(
                            out,
                            "s[{}]{}={}",
                            slot.0,
                            if *storage == Storage::Cell { "[1]" } else { "" },
                            v(*value)
                        )
                        .unwrap();
                        continue;
                    }
                    Operation::DeclareCell { slot, value } => {
                        writeln!(out, "s[{}]={{{}}}", slot.0, v(*value)).unwrap();
                        continue;
                    }
                    Operation::TupleWriteSlot { slot, storage, tuple: source, index } => {
                        writeln!(out,"do local binding={}[{index}] s[{}]{}=binding end",tuple(*source),slot.0,if *storage==Storage::Cell{"[1]"}else{""}).unwrap();
                        continue;
                    }
                    Operation::TupleDeclareCell { slot, tuple: source, index } => {
                        writeln!(out,"do local binding={}[{index}] s[{}]={{binding}} end",tuple(*source),slot.0).unwrap();
                        continue;
                    }
                    Operation::ReadCapture(id) => format!("up[{}][1]", id.0),
                    Operation::WriteCapture { capture, value } => {
                        writeln!(out, "up[{}][1]={}", capture.0, v(*value)).unwrap();
                        continue;
                    }
                    Operation::ReadGlobal(id) => format!("env[k[{}]]", id.0),
                    Operation::ConstantWriteSlot {slot,storage,constant} => {
                        writeln!(out,"s[{}]{}=k[{}]",slot.0,if *storage==Storage::Cell {"[1]"}else{""},constant.0).unwrap();continue;
                    },
                    Operation::ConstantDeclareCell {slot,constant} => {
                        writeln!(out,"s[{}]={{k[{}]}}",slot.0,constant.0).unwrap();continue;
                    },
                    Operation::Binary {
                        operator,
                        left,
                        right,
                    } => {
                        let a = v(*left);
                        let b = v(*right);
                        let op = match operator {
                            Binary::Add => "+",
                            Binary::Subtract => "-",
                            Binary::Multiply => "*",
                            Binary::Divide => "/",
                            Binary::Modulo => "%",
                            Binary::Power => "^",
                            Binary::Equal => "==",
                            Binary::NotEqual => "~=",
                            Binary::Less => "<",
                            Binary::LessEqual => "<=",
                            Binary::Greater => ">",
                            Binary::GreaterEqual => ">=",
                            Binary::Concat => "..",
                            Binary::FloorDivide => "/",
                            Binary::Index => "",
                        };
                        let expr = if *operator==Binary::Index {format!("({a}[{b}])")}else{format!("({a}{op}{b})")};
                        if *operator == Binary::FloorDivide {
                            format!("math.floor({expr})")
                        } else {
                            expr
                        }
                    }
                    Operation::BinaryFused {
                        operator,
                        left,
                        right,
                        order,
                    } => {
                        let operand = |value: BinaryOperand| match value {
                            BinaryOperand::Value(value) => v(value),
                            BinaryOperand::Constant(id) => format!("k[{}]", id.0),
                            BinaryOperand::Integer(value)=>value.to_string(),
                            BinaryOperand::Local(slot) => format!("s[{}]", slot.0),
                        };
                        let sources = [operand(*left), operand(*right)];
                        let order = match order {
                            BinaryOrder::LeftFirst => [0, 1],
                            BinaryOrder::RightFirst => [1, 0],
                        };
                        for index in order {
                            writeln!(out, "local __neutral_b{}={}", index + 1, sources[index])
                                .unwrap();
                        }
                        let op = match operator {
                            Binary::Add => "+",
                            Binary::Subtract => "-",
                            Binary::Multiply => "*",
                            Binary::Divide | Binary::FloorDivide => "/",
                            Binary::Modulo => "%",
                            Binary::Power => "^",
                            Binary::Equal => "==",
                            Binary::NotEqual => "~=",
                            Binary::Less => "<",
                            Binary::LessEqual => "<=",
                            Binary::Greater => ">",
                            Binary::GreaterEqual => ">=",
                            Binary::Concat => "..",
                            Binary::Index => "",
                        };
                        let expr = if *operator==Binary::Index {"(__neutral_b1[__neutral_b2])".into()}else{format!("(__neutral_b1{op}__neutral_b2)")};
                        if *operator == Binary::FloorDivide {
                            format!("math.floor({expr})")
                        } else {
                            expr
                        }
                    }
                    Operation::ArithmeticRecipe(recipe) => {
                        let reference = |id: u8| {
                            if (id as usize) < recipe.code.input_count() {
                                v(recipe.inputs[id as usize])
                            } else {
                                format!(
                                    "__neutral_recipe{}",
                                    id as usize - recipe.code.input_count() + 1
                                )
                            }
                        };
                        writeln!(out, "do").unwrap();
                        for index in 0..recipe.code.step_count() {
                            let step = recipe.code.step(index).unwrap();
                            let value = match step.operation {
                                RecipeOp::Constant => {
                                    format!("k[{}]", recipe.immediates[step.left as usize])
                                }
                                RecipeOp::Integer=>recipe.immediates[step.left as usize].to_string(),
                                RecipeOp::Local => {
                                    format!("s[{}]", recipe.immediates[step.left as usize])
                                }
                                RecipeOp::Capture => {
                                    format!("up[{}][1]", recipe.immediates[step.left as usize])
                                }
                                RecipeOp::Unary(operator) => format!(
                                    "({}{})",
                                    match operator {
                                        Unary::Negate => "-",
                                        Unary::Not => "not ",
                                        Unary::Length => "#",
                                    },
                                    reference(step.left)
                                ),
                                RecipeOp::Binary(operator) => {
                                    let op = match operator {
                                        Binary::Add => "+",
                                        Binary::Subtract => "-",
                                        Binary::Multiply => "*",
                                        Binary::Divide | Binary::FloorDivide => "/",
                                        Binary::Modulo => "%",
                                        Binary::Power => "^",
                                        Binary::Equal => "==",
                                        Binary::NotEqual => "~=",
                                        Binary::Less => "<",
                                        Binary::LessEqual => "<=",
                                        Binary::Greater => ">",
                                        Binary::GreaterEqual => ">=",
                                        Binary::Concat => "..",
                                        Binary::Index => "",
                                    };
                                    let value = if operator==Binary::Index {format!("({}[{}])",reference(step.left),reference(step.right))}else{format!(
                                        "({}{op}{})",
                                        reference(step.left),
                                        reference(step.right)
                                    )};
                                    if operator == Binary::FloorDivide {
                                        format!("math.floor({value})")
                                    } else {
                                        value
                                    }
                                }
                            };
                            writeln!(out, "local __neutral_recipe{}={value}", index + 1).unwrap();
                        }
                        writeln!(
                            out,
                            "{}=__neutral_recipe{} end",
                            v(instruction.result.unwrap()),
                            recipe.code.step_count()
                        )
                        .unwrap();
                        continue;
                    }
                    Operation::Unary { operator, value } => format!(
                        "({}{})",
                        match operator {
                            Unary::Negate => "-",
                            Unary::Not => "not ",
                            Unary::Length => "#",
                        },
                        v(*value)
                    ),
                    Operation::NewTable(_) => "{}".into(),
                    Operation::Index { table, key } => format!("{}[{}]", v(*table), v(*key)),
                    Operation::SetIndexFused {table,key,value,order} => {
                        let operand=|value:BinaryOperand|match value {
                            BinaryOperand::Value(value)=>v(value),BinaryOperand::Constant(id)=>format!("k[{}]",id.0),
                            BinaryOperand::Integer(value)=>value.to_string(),BinaryOperand::Local(slot)=>format!("s[{}]",slot.0),
                        };
                        let sources=[operand(*key),operand(*value)];writeln!(out,"do").unwrap();
                        for index in match order {BinaryOrder::LeftFirst=>[0,1],BinaryOrder::RightFirst=>[1,0]} {
                            writeln!(out,"local __neutral_write{}={}",index+1,sources[index]).unwrap();
                        }
                        writeln!(out,"{}[__neutral_write1]=__neutral_write2 end",v(*table)).unwrap();continue;
                    }
                    Operation::SetIndex { table, key, value } => {
                        writeln!(out, "{}[{}]={}", v(*table), v(*key), v(*value)).unwrap();
                        continue;
                    }
                    Operation::EmptyTuple => "pack()".into(),
                    Operation::Pack { fixed, tail } => {
                        format!("append(pack({}),{})", list(fixed), tuple(*tail))
                    }
                    Operation::TupleGet { tuple: t, index } => format!("{}[{index}]", tuple(*t)),
                    Operation::Varargs => "args".into(),
                    Operation::AppendTuple {
                        table,
                        first,
                        tuple: t,
                    } => {
                        writeln!(
                            out,
                            "for j=1,{}.n do {}[{}+j-1]={}[j] end",
                            tuple(*t),
                            v(*table),
                            first,
                            tuple(*t)
                        )
                        .unwrap();
                        continue;
                    }
                    Operation::Call {
                        callee,
                        arguments,
                        results,
                    } => {
                        let call = format!(
                            "{}({})",
                            v(*callee),
                            match arguments {
                                Arguments::Fixed(values) => list(values),
                                Arguments::Tuple(t) =>
                                    format!("unpack({},1,{}.n)", tuple(*t), tuple(*t)),
                            }
                        );
                        match results {
                            CallResults::Tuple => format!("pack({call})"),
                            CallResults::One => call,
                            CallResults::None => {
                                writeln!(out, "{call}").unwrap();
                                continue;
                            }
                        }
                    }
                    Operation::PrepareMethod { receiver, key } => {
                        format!("pack({}[k[{}]],{})", v(*receiver), key.0, v(*receiver))
                    }
                    Operation::BoundCall {callee,leading,arguments,results} => {
                        let binding=|binding:&CallBinding|match binding {CallBinding::Value(value)=>v(*value),CallBinding::Slot(slot,storage)=>format!("s[{}]{}",slot.0,if *storage==Storage::Cell {"[1]"}else{""}),CallBinding::Capture(capture)=>format!("up[{}][1]",capture.0)};
                        let arguments=leading.iter().map(binding)
                            .chain(arguments.iter().map(|id|format!("k[{}]",id.0))).collect::<Vec<_>>().join(",");
                        let call=format!("{}({arguments})",binding(callee));
                        match results {CallResults::Tuple=>format!("pack({call})"),CallResults::One=>call,CallResults::None=>{writeln!(out,"{call}").unwrap();continue;}}
                    }
                    Operation::MethodCall {
                        receiver,
                        key,
                        arguments,
                        results,
                    } => {
                        let receiver = v(*receiver);
                        let (callee, receiver) = match key {
                            Some(key) => (format!("{receiver}[k[{}]]", key.0), receiver),
                            None => (format!("{receiver}[1]"), format!("{receiver}[2]")),
                        };
                        let call = format!(
                            "{callee}({receiver},unpack({},1,{}.n))",
                            tuple(*arguments),
                            tuple(*arguments)
                        );
                        match results {
                            CallResults::Tuple => format!("pack({call})"),
                            CallResults::One => call,
                            CallResults::None => {
                                writeln!(out, "{call}").unwrap();
                                continue;
                            }
                        }
                    }
                    Operation::Closure(child) => {
                        let cap = proto.children[child.0 - 1]
                            .captures
                            .iter()
                            .map(|route| match route {
                                CaptureRoute::ParentCell(slot) => format!("s[{}]", slot.0),
                                CaptureRoute::ParentUpvalue(slot) => format!("up[{}]", slot.0),
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        format!("F[{}]({{{cap}}})", children[child.0 - 1])
                    }
                    Operation::Interpolate { format, arguments } => format!(
                        "string.format({}{})",
                        v(*format),
                        if arguments.is_empty() {
                            String::new()
                        } else {
                            format!(",{}", list(arguments))
                        }
                    ),
                    Operation::ForPrepare(slot) => {
                        writeln!(out,"for j={},{} do s[j]=tonumber(s[j]) if not s[j] then error('invalid numeric for control',0) end end",slot.0,slot.0+2).unwrap();
                        continue;
                    }
                    Operation::ForCheck(slot) => format!(
                        "((s[{}]>0 and s[{}]<=s[{}]) or (not(s[{}]>0) and s[{}]<=s[{}]))",
                        slot.0 + 2,
                        slot.0,
                        slot.0 + 1,
                        slot.0 + 2,
                        slot.0 + 1,
                        slot.0
                    ),
                    Operation::ForAdvance(slot) => {
                        writeln!(out, "s[{}]=s[{}]+s[{}]", slot.0, slot.0, slot.0 + 2).unwrap();
                        continue;
                    }
                };
                writeln!(
                    out,
                    "{}={value}",
                    v(instruction
                        .result
                        .expect("value-producing semantic operation"))
                )
                .unwrap();
            }
            fn jump(out: &mut String, edge: &Edge) {
                let args = format!("pack({})", list(&edge.arguments));
                match edge.target {
                    Target::Continue(id) => {
                        writeln!(out, "return 'continue',{},{}", id.0, args).unwrap()
                    }
                    Target::Break(id) => writeln!(out, "return 'break',{},{}", id.0, args).unwrap(),
                    Target::Block(id) => {
                        if !edge.unwind.is_empty() {
                            let condition = edge
                                .unwind
                                .iter()
                                .map(|id| format!("active=={}", id.0))
                                .collect::<Vec<_>>()
                                .join(" or ");
                            writeln!(
                                out,
                                "if {condition} then return 'block',{},{} end",
                                id.0, args
                            )
                            .unwrap();
                        }
                        writeln!(out, "pc={} a={args}", id.0).unwrap();
                    }
                }
            }
            match &block.terminator {
                Terminator::Jump(edge) => jump(&mut out, edge),
                Terminator::Branch {
                    condition,
                    truthy,
                    falsy,
                } => {
                    writeln!(out, "if {} then", v(*condition)).unwrap();
                    jump(&mut out, truthy);
                    out.push_str("else\n");
                    jump(&mut out, falsy);
                    out.push_str("end\n");
                }
                Terminator::Return(values) => writeln!(
                    out,
                    "return 'return',nil,{}",
                    match values {
                        ReturnValues::None => "pack()".into(),
                        ReturnValues::One(value) => format!("pack({})", v(*value)),
                        ReturnValues::Tuple(t) => tuple(*t),
                    }
                )
                .unwrap(),
                Terminator::Iterate {
                    region,
                    iterator,
                    bindings,
                    body,
                    after,
                } => {
                    let r = &graph.regions[region.0];
                    let names = (1..=r.arity)
                        .map(|i| format!("x{i}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    writeln!(out,"do local iter={} local escaped local exitargs=pack({}) for {names} in unpack(iter,1,iter.n) do",tuple(*iterator),list(&after.arguments)).unwrap();
                    writeln!(out, "{}=pack({names})", v(*bindings)).unwrap();
                    let Target::Block(entry) = body.target else {
                        panic!("iterator body block")
                    };
                    writeln!(
                        out,
                        "local kind,target,values=dispatch({},pack({}),{})",
                        entry.0,
                        list(&body.arguments),
                        region.0
                    )
                    .unwrap();
                    writeln!(out,"if kind=='break' and target=={} then exitargs=values break elseif kind~='continue' or target~={} then escaped=pack(kind,target,values) break end end",region.0,region.0).unwrap();
                    let Target::Block(exit) = after.target else {
                        panic!("iterator exit block")
                    };
                    writeln!(out,"if escaped then return unpack(escaped,1,escaped.n) end pc={} a=exitargs end",exit.0).unwrap();
                }
            }
        }
        out.push_str("else error('invalid reference CFG',0) end end end\n");
        writeln!(out,"local kind,_,values=dispatch({},pack(),nil) assert(kind=='return') return unpack(values,1,values.n) end end",graph.entry.0).unwrap();
        factories[id - 1] = out;
        id
    }
    let mut factories = Vec::new();
    let root = emit(&program.root, &mut factories);
    let mut out="local pack=function(...) return {n=select('#',...),...} end local unpack=unpack or table.unpack local env=(getfenv and getfenv()) or _ENV or _G local function append(a,b) for i=1,b.n do a[a.n+i]=b[i] end a.n=a.n+b.n return a end local F={}\n".to_owned();
    out.push_str(&factories.join("\n"));
    out.push_str("local up={}\n");
    for (index, name) in program.root.free_names.iter().enumerate() {
        writeln!(out,"up[{}]=setmetatable({{}},{{__index=function(_,key) assert(key==1) return env[{}] end,__newindex=function(_,key,value) assert(key==1) env[{}]=value end}})",index+1,quote(name),quote(name)).unwrap();
    }
    writeln!(out, "return F[{root}](up)(...)").unwrap();
    out
}

pub(crate) fn execute(source: &str, lua51: bool) -> String {
    use std::{
        fs,
        process::Command,
        sync::atomic::{AtomicU64, Ordering},
    };
    static ID: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "luaris-neutral-{}-{}.lua",
        std::process::id(),
        ID.fetch_add(1, Ordering::Relaxed)
    ));
    let script=format!("local pack=function(...) return {{n=select('#',...),...}} end local function run(...)\n{source}\nend local values=pack(run()) for i=1,values.n do local value=values[i] print(type(value),tostring(value)) end print('N',values.n)\n");
    fs::write(&path, script).unwrap();
    let command = if lua51 {
        std::env::var("LUARIS_LUA51")
            .expect("real Lua5.1 required for neutral IR differential tests")
    } else {
        "luau.exe".into()
    };
    let output = Command::new(command)
        .arg(&path)
        .output()
        .expect("semantic runtime");
    let _ = fs::remove_file(path);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .replace("\r\n", "\n")
}

pub(crate) const CASES:&[(&str,&str)]=&[
    ("empty",""),("nil_false","return nil,false,nil"),("arithmetic","return (11+4)*3-7%3"),("power","return 2^3^2,-2^2"),("concat","return 'a' .. 3 .. 'b'"),
    ("truthiness","local a=0 if a then return true else return false end"),("and_value","return false and 1,7 and 9"),("or_value","return nil or 3,false or 4,0 or 5"),("short_effects","local n=0 local function f() n=n+1 return 9 end local a=false and f() local b=true or f() return a,b,n"),("if_else","local n=3 if n<2 then return 1 elseif n==3 then return 2 else return 3 end"),
    ("while","local n=0 while n<8 do n=n+1 end return n"),("repeat","local n=0 repeat n=n+1 until n==4 return n"),("numeric_for","local n=0 for i=1,10 do n=n+i end return n"),("negative_for","local n=0 for i=7,1,-2 do n=n+i end return n"),("visible_for","local n=0 for i=1,4 do n=n+i i=99 end return n"),
    ("for_break","local n=0 for i=1,9 do if i==4 then break end n=n+i end return n"),("while_break","local n=0 while true do n=n+1 if n==4 then break end end return n"),("repeat_scope","local n=0 repeat local x=n+1 n=x until x==3 return n"),("parallel","local a,b=1,2 a,b=b,a return a,b"),("missing_results","local a,b,c=7 return a,b,c"),
    ("extra_rhs","local n=0 local function f() n=n+1 return 4 end local a=3,f() return a,n"),("table_fields","local t={a=3,[7]=9,2,4} return t.a,t[7],t[1],t[2]"),("table_alias","local a={} local b=a b.x=9 return a==b,a.x"),("frozen_address","local a,b={x=1},{x=2} local t=a t.x,t=9,b return a.x,b.x,t==b"),("array_expand","local function f() return 2,nil,false end local t={1,f()} return t[1],t[2],t[3],t[4]"),
    ("empty_call","local function f() end return f()"),("fixed_call","local function f(a,b) return a+b end return f(3,4)"),("tuple_call","local function f() return 1,nil,false,nil end local a,b,c,d=f() return a,b,c,d"),("nested_expand","local function f(...) return ... end return f(7,f(2,nil,false))"),("parenthesized_call","local function f() return 1,2 end return (f()),3"),
    ("method","local t={x=5} function t:f(y) return self.x+y end return t:f(7)"),("method_chain","local t={} function t:f() return self end function t:g(x) return x end return t:f():g(9)"),("recursive","local function f(n) if n==0 then return 1 end return n*f(n-1) end return f(6)"),("recursive_declaration","local f f=function(n) if n==0 then return 0 end return f(n-1)+1 end return f(4)"),("capture_write","local n=0 local function add(x) n=n+x end add(3) add(4) return n"),
    ("shared_capture","local n=0 local function a() n=n+1 end local function b() return n end a() a() return b()"),("escaped_capture","local function make(x) return function(y) x=x+y return x end end local a=make(3) local b=make(7) return a(2),b(1),a(4)"),("loop_cells","local fs={} for i=1,3 do fs[i]=function() return i end end return fs[1](),fs[2](),fs[3]()"),("shadow_capture","local x=3 local function a() return x end do local x=7 local function b() return x end x=b() end return a()"),("reentry","local n=0 local function f(callback) n=n+1 if callback then callback() end return n end return f(function() f() end)"),
    ("generic_triple","local n=0 for k,v in ipairs({2,3,5}) do n=n+k*v end return n"),("generic_break","local n=0 for k,v in ipairs({2,3,5}) do if k==3 then break end n=n+v end return n"),("generic_return","for k,v in ipairs({2,3}) do if k==2 then return v,nil,false end end return 9"),("generic_nested","local n=0 for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do n=n+v*w end end return n"),("generic_cells","local fs={} for k,v in ipairs({4,5,6}) do fs[k]=function() return k,v end end return fs[1](),fs[3]()"),
    ("metamethod_add","local n=0 local mt={__add=function(a,b) n=n+1 return a.x+b.x end} local a=setmetatable({x=3},mt) local b=setmetatable({x=7},mt) return a+b,n"),("metamethod_index","local n=0 local t=setmetatable({},{__index=function(_,k) n=n+1 return k end}) return t.x,t.y,n"),("metamethod_store","local n=0 local t=setmetatable({},{__newindex=function(_,k,v) n=n+v end}) t.x=3 t.y=4 return n"),("fault_prefix","local n=0 local ok=pcall(function() n=1 local ignored=nil+1 n=2 end) return ok,n"),("nonstring_error","local ok,value=pcall(function() error(17,0) end) return ok,value"),
    ("suspension","local function f(x) coroutine.yield(x,nil,false) return x+1 end local c=coroutine.create(function() return f(7) end) local a,b,c1,d=coroutine.resume(c) local e,f1=coroutine.resume(c) return a,b,c1,d,e,f1"),("captured_suspend","local n=0 local function f() n=n+1 coroutine.yield(n) n=n+1 return n end local c=coroutine.create(f) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e,n"),
];

#[test]
fn fifty_two_owned_programs_replay_typed_cfg_in_both_real_runtimes() {
    assert_eq!(CASES.len(), 52);
    for lua51 in [false, true] {
        for (name, source) in CASES {
            let ast = luaris_ast::parse(source).unwrap();
            let program = compile_block(ast.nodes(), lua51)
                .unwrap_or_else(|error| panic!("{name}/{lua51}: {error}"));
            assert_eq!(
                execute(&reference(&program), lua51),
                execute(source, lua51),
                "{name}/{lua51}"
            );
        }
    }
}

#[test]
fn luau_regions_generalized_iteration_and_typed_expressions_replay() {
    let cases=[
        "local n=0 for i=1,6 do if i%2==0 then continue end n+=i end return n",
        "local n,x=0,0 while x<6 do x+=1 if x%2==0 then continue end n+=x end return n",
        "local n,x=0,0 repeat x+=1 if x%2==0 then continue end n+=x until x==6 return n",
        "local n=0 for k,v in ipairs({2,3,5,7}) do if k==2 then continue end n+=v end return n",
        "local n=0 for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do if j==2 then break end n+=v*w end end return n",
        "for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do if k==2 then return v*w,nil,false end end end",
        "local t=setmetatable({4,5},{__iter=function(t) return next,t end,__metatable='hidden'}) local n=0 for k,v in t do n+=k*v end return n",
        "local it=setmetatable({},{__call=function(_,state,key) key=(key or 0)+1 if key<=3 then return key,key*2 end end}) local n=0 for k,v in it,nil,nil do n+=v end return n",
        "local function f() local n=0 for k,v in ipairs({2,3}) do coroutine.yield(k,nil,v) n+=v end return n end local c=coroutine.create(f) local a,b,h,d=coroutine.resume(c) local e,f1,g,h1=coroutine.resume(c) local i,j=coroutine.resume(c) return a,b,h,d,e,f1,g,h1,i,j",
        "local function f(x:number,...:number):...number return x,... end return f(3,4,5)",
        "local t={x=7} return (t::any).x",
        "local x=3 return if x>2 then 7 else 9",
        "local x=3 local s=`value {x} {false}` return s",
        "local function id<T>(x:T):T return x end return id(7)",
        "local n=0 local t=setmetatable({},{__index=function(_,key) n+=1 return function(self,x) return n,x end end}) local function arg() n+=10 return 4 end return t:f(arg())",
        "local fs={} for k,v in ipairs({2,3}) do if k==1 then fs[k]=function() v+=1 return v end else fs[k]=function() return v end end end return fs[1](),fs[1](),fs[2]()",
    ];
    for source in cases {
        let ast = luaris_ast::parse(source).unwrap();
        let program =
            compile_block(ast.nodes(), false).unwrap_or_else(|error| panic!("{error}: {source}"));
        assert_eq!(
            execute(&reference(&program), false),
            execute(source, false),
            "{source}"
        );
    }
}

fn raw(code: Vec<(u8, i64)>) -> OnyxProgram {
    OnyxProgram {
        literal_usage:Default::default(),
        source_lines: vec![0; code.len()],
        code,
        constants: vec!["1".into()],
        locals: 4,
        parameters: 0,
        has_vararg: true,
        free_names: vec![],
        capture_access: vec![],
        children: vec![],
        captures: vec![],
        cell_slots: vec![],
        external: None,
        external_factory: None,
        intense_structure: false,
        language_policy: None,
        language_profile: None,
    }
}

#[test]
fn verifier_rejects_twenty_malformed_instruction_and_control_cases() {
    let cases = vec![
        vec![],
        vec![(ADD, 0)],
        vec![(JMP, 0)],
        vec![(JMP, 99)],
        vec![(JMP, -1)],
        vec![(PUSHK, 0), (RETONE, 0)],
        vec![(PUSHK, 2), (RETONE, 0)],
        vec![(PUSHL, 0), (RETONE, 0)],
        vec![(PUSHL, 5), (RETONE, 0)],
        vec![(GETUP, 1), (RETONE, 0)],
        vec![(CLOSURE, 1), (RETONE, 0)],
        vec![(PUSHK, 1)],
        vec![(PUSHNIL, 0), (PACK, 2), (RET, 0)],
        vec![(PUSHNIL, 0), (FIRST, 1), (RETONE, 0)],
        vec![(PUSHK, 1), (JMPIFNOT, 4), (PUSHK, 1), (EMPTY, 0), (RET, 0)],
        vec![(PUSHK, 1), (ITERATE, 1), (RETONE, 0)],
        vec![
            (PUSHK, 1),
            (ITERATE, 0),
            (JMP, 5),
            (RETONE, 0),
            (EMPTY, 0),
            (RET, 0),
        ],
        vec![(PUSHK, 1), (ITERATE, 1), (JMP, 99), (RETONE, 0)],
        vec![
            (JMP, 4),
            (ITERATE, 1),
            (JMP, 7),
            (STOREL, 1),
            (JMP, 2),
            (EMPTY, 0),
            (RET, 0),
        ],
        vec![
            (PUSHK, 1),
            (ITERATE, 1),
            (JMP, 7),
            (PUSHK, 1),
            (JMP, 2),
            (EMPTY, 0),
            (RET, 0),
        ],
    ];
    assert_eq!(cases.len(), 20);
    for (index, code) in cases.into_iter().enumerate() {
        assert!(
            normalize::prototype(raw(code)).is_err(),
            "malformed case {index}"
        );
    }
}

#[test]
fn metadata_checks_reject_invalid_cells_captures_parameters_and_varargs() {
    for cells in [vec![0], vec![-1], vec![5], vec![1, 1]] {
        let mut source = raw(vec![(EMPTY, 0), (RET, 0)]);
        source.cell_slots = cells;
        assert!(normalize::prototype(source).is_err());
    }
    for route in [0, i64::MIN] {
        let mut source = raw(vec![(EMPTY, 0), (RET, 0)]);
        source.captures = vec![route];
        assert!(normalize::prototype(source).is_err());
    }
    let mut source = raw(vec![(EMPTY, 0), (RET, 0)]);
    source.parameters = 5;
    assert!(normalize::prototype(source).is_err());
    let mut source = raw(vec![(VARARGS, 0), (RET, 0)]);
    source.has_vararg = false;
    assert!(normalize::prototype(source).is_err());
    let mut source = raw(vec![(FORPREP, 1), (EMPTY, 0), (RET, 0)]);
    source.cell_slots = vec![2];
    assert!(normalize::prototype(source).is_err());
    let mut source = raw(vec![(EMPTY, 0), (RET, 0)]);
    source.source_lines.pop();
    assert!(normalize::prototype(source).is_err());
}

#[test]
fn child_cells_and_explicit_external_policies_remain_live() {
    use full_moon::visitors::VisitorMut;
    struct Boundary(Option<crate::function_profiles::FunctionVm>);
    impl VisitorMut for Boundary {
        fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
            match self.0 {
                Some(vm) => crate::function_profiles::annotate_vm(body, vm),
                None => crate::function_profiles::annotate(
                    body,
                    crate::function_profiles::FunctionPreset::Onyx,
                ),
            }
        }
    }
    let source = "local x=3 local function child(y) x=x+y return x end return child(4),child(5),x";
    use crate::function_profiles::FunctionVm;
    for policy in [
        Some(FunctionVm::None),
        Some(FunctionVm::Opal),
        Some(FunctionVm::Onyx),
        Some(FunctionVm::Quartz),
        None,
    ] {
        let ast = Boundary(policy).visit_ast(luaris_ast::parse(source).unwrap());
        let program = compile_block(ast.nodes(), false).unwrap();
        assert!(matches!(program.root.children[0].body, Body::External(_)));
        assert_eq!(
            program.root.children[0].requested_vm,
            Some(policy.unwrap_or(FunctionVm::Onyx))
        );
        assert!(!program.root.cells.is_empty());
        assert_eq!(execute(&reference(&program), false), execute(source, false));
    }
}

#[test]
fn method_resolution_order_and_nested_iteration_loop_exits_match_each_target() {
    let source="local n=0 local t=setmetatable({},{__index=function(_,key) n=n+1 return function(self,x) return n,x end end}) local function arg() n=n+10 return 4 end return t:f(arg())";
    for lua51 in [false, true] {
        let ast = luaris_ast::parse(source).unwrap();
        let program = compile_block(ast.nodes(), lua51).unwrap();
        assert_eq!(execute(&reference(&program), lua51), execute(source, lua51));
    }
    for source in [
        "local n=0 for k,v in ipairs({2,3}) do for i=1,4 do if i==2 then break end n=n+v end end return n",
        "local n=0 for k,v in ipairs({2,3}) do local i=0 while i<4 do i=i+1 if i==2 then break end n=n+v end end return n",
        "local n=0 for k,v in ipairs({2,3}) do repeat n=n+v break until false end return n",
    ] {for lua51 in [false,true]{let ast=luaris_ast::parse(source).unwrap();let program=compile_block(ast.nodes(),lua51).unwrap();assert_eq!(execute(&reference(&program),lua51),execute(source,lua51));}}
}

#[test]
fn explicit_generic_calls_erase_type_arguments_before_runtime() {
    let source = "local function id<T>(x:T):T return x end return id<<number>>(7)";
    let ast = luaris_ast::parse(source).unwrap();
    for lua51 in [false, true] {
        let program = compile_block(ast.nodes(), lua51).unwrap();
        assert_eq!(
            execute(&reference(&program), lua51),
            execute("local function id(x) return x end return id(7)", lua51)
        );
    }
}

#[test]
fn numeric_loop_operands_keep_hoisted_floats_and_sealed_integer_immediates() {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
    use luaris_ast::Transform;
    for literal in ["7","7.0"] {
    let source=format!("local total=0 for i=1,4 do total=total+{literal} end return total");
    let ast=luaris_ast::parse(&source).unwrap();
    let program=compile_block(ast.nodes(),false).unwrap();
    let Body::Graph(graph)=&program.root.body else {panic!()};
    if literal=="7.0" {
    let id=ConstantId(program.root.constants.iter().position(|value|value==literal).unwrap()+1);
    let reads=|instruction:&Instruction|matches!(instruction.operation,Operation::Constant(at)|Operation::ConstantWriteSlot {constant:at,..}|Operation::ConstantDeclareCell {constant:at,..} if at==id);
    assert_eq!(graph.blocks.iter().flat_map(|block|&block.instructions).filter(|instruction|reads(instruction)).count(),1);
    assert!(graph.blocks[0].instructions.iter().any(reads));
    } else {
        assert!(!program.root.constants.iter().any(|value|value==literal));
        assert!(graph.blocks.iter().flat_map(|block|&block.instructions).any(|instruction|matches!(instruction.operation,Operation::BinaryFused {right:BinaryOperand::Integer(7),..})));
    }
    for lua51 in [false,true] {
        assert_eq!(execute(&reference(&program),lua51),execute(&source,lua51));
        let source=format!("local function run(n) local total=0 for i=1,n do total=total+{literal} end return total end return run(4),run(0),run(8)");
        for implementation in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl,VmImplementation::Mixed] {
            let output=luaris_ast::print(&BytecodeVm::with_config(73,BytecodeVmConfig {implementation,lua51,..Default::default()}).apply(luaris_ast::parse(&source).unwrap()));
            assert_eq!(execute(&output,lua51),execute(&source,lua51),"{implementation:?}/{lua51}/{literal}");
        }
    }
    }
}

#[test]
fn neutral_extraction_leaves_existing_onyx_fusion_and_source_origins_intact() {
    let source = "local x=7\nlocal function f(y)\n return x+y\nend\nreturn f(3)\n";
    let _scope = luaris_ast::source_map::Scope::enter(source);
    let ast = luaris_ast::source_map::mark_original(luaris_ast::parse(source).unwrap());
    let before = super::super::compile_block(ast.nodes()).unwrap();
    let before_code = before.code.clone();
    let before_output = super::super::emit_chunk(&before, 73);
    let program = compile_block(ast.nodes(), false).unwrap();
    let Body::Graph(graph) = &program.root.body else {
        unreachable!()
    };
    assert!(graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| instruction.source_line == 5));
    let Body::Graph(child) = &program.root.children[0].body else {
        unreachable!()
    };
    assert!(child
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| instruction.source_line == 3));
    let after = super::super::compile_block(ast.nodes()).unwrap();
    assert_eq!(after.code, before_code);
    assert_eq!(super::super::emit_chunk(&after, 73), before_output);
}

#[test]
fn straight_chains_allocate_values_linearly_before_export() {
    for depth in [16, 256, 4096] {
        let mut code = vec![(PUSHK, 1); depth];
        code.extend([(EMPTY, 0), (PACK, depth as i64), (RET, 0)]);
        let prototype = normalize::prototype(raw(code)).unwrap();
        let Body::Graph(graph) = prototype.body else {
            unreachable!()
        };
        assert_eq!(graph.blocks.len(), 1);
        assert_eq!(graph.value_count, depth + 2);
        assert!(graph.blocks[0].parameters.is_empty());
        assert_eq!(graph.blocks[0].instructions.len(), depth + 2);
    }
    let proto =
        normalize::prototype(raw(vec![(PUSHK, 1), (ANDJMP, 4), (PUSHK, 1), (RETONE, 0)])).unwrap();
    let Body::Graph(graph) = proto.body else {
        unreachable!()
    };
    assert_eq!(graph.blocks.len(), 3);
    assert_eq!(
        graph
            .blocks
            .iter()
            .filter(|block| !block.parameters.is_empty())
            .count(),
        1
    );
}
