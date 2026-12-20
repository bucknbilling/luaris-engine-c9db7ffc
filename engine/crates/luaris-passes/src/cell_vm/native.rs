//! Compile-time Lua primitive generation. Target machines own their instruction
//! records, decoders, allocators and state; there is no shared opcode executor.
use crate::onyx_vm::language::{
    Arguments, Binary, BinaryOperand, BinaryOperandKind, BinaryOrder, CallBinding, CallResults, Instruction,
    Operation, RecipeCode, RecipeOp, Storage, Unary, ValueId,
};
#[cfg(test)]
mod tests;

pub(crate) type EmitError = String;
thread_local! {
    static NATIVE_FLOOR_DIVIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Luau builds keep `//` (and its `__idiv` metamethod); Lua 5.1 has no such
/// operator. The VM pass selects this once per build on its compiler thread.
pub(crate) fn set_native_floor_divide(enabled: bool) {
    NATIVE_FLOOR_DIVIDE.with(|flag| flag.set(enabled));
}
pub(crate) fn native_floor_divide() -> bool {
    NATIVE_FLOOR_DIVIDE.with(std::cell::Cell::get)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallBindingKind {Value,Slot(Storage),Capture}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KernelKind {
    Constant,
    Nil,
    ReadSlot(Storage),
    WriteSlot(Storage),
    DeclareCell,
    ConstantWriteSlot(Storage),
    ConstantDeclareCell,
    TupleWriteSlot(Storage),
    TupleDeclareCell,
    ReadCapture,
    WriteCapture,
    ReadGlobal,
    Binary(Binary),
    BinaryFused {
        operator: Binary,
        left: BinaryOperandKind,
        right: BinaryOperandKind,
        order: BinaryOrder,
    },
    ArithmeticRecipe(RecipeCode),
    Unary(Unary),
    NewTable,
    Index,
    SetIndex,
    BoundCall(CallBindingKind,Option<CallBindingKind>,usize,CallResults),
    SetIndexFused {key:BinaryOperandKind,value:BinaryOperandKind,order:BinaryOrder},
    EmptyTuple,
    Pack(usize),
    TupleGet,
    Varargs,
    AppendTuple,
    CallFixed(usize, CallResults),
    CallTuple(CallResults),
    PrepareMethod,
    MethodCall {
        prepared: bool,
        results: CallResults,
    },
    Closure,
    Interpolate(usize),
    ForPrepare,
    ForCheck,
    ForAdvance,
}
#[derive(Clone, Debug)]
pub(crate) struct Kernel {
    pub kind: KernelKind,
    pub inputs: Vec<ValueId>,
    pub immediates: Vec<i64>,
    pub output: Option<ValueId>,
    pub source_line: usize,
}

impl Kernel {
    pub(crate) fn from_instruction(instruction: Instruction) -> Self {
        use Operation::*;
        let (kind, inputs, immediates) = match instruction.operation {
            Constant(id) => (KernelKind::Constant, vec![], vec![id.0 as i64]),
            ConstantWriteSlot {slot,storage,constant} => (KernelKind::ConstantWriteSlot(storage),vec![],vec![slot.0 as i64,constant.0 as i64]),
            ConstantDeclareCell {slot,constant} => (KernelKind::ConstantDeclareCell,vec![],vec![slot.0 as i64,constant.0 as i64]),
            Nil => (KernelKind::Nil, vec![], vec![]),
            ReadSlot { slot, storage } => {
                (KernelKind::ReadSlot(storage), vec![], vec![slot.0 as i64])
            }
            WriteSlot {
                slot,
                storage,
                value,
            } => (
                KernelKind::WriteSlot(storage),
                vec![value],
                vec![slot.0 as i64],
            ),
            DeclareCell { slot, value } => {
                (KernelKind::DeclareCell, vec![value], vec![slot.0 as i64])
            }
            TupleWriteSlot { slot, storage, tuple, index } => (
                KernelKind::TupleWriteSlot(storage), vec![tuple.0], vec![slot.0 as i64, index as i64],
            ),
            TupleDeclareCell { slot, tuple, index } => (
                KernelKind::TupleDeclareCell, vec![tuple.0], vec![slot.0 as i64, index as i64],
            ),
            ReadCapture(id) => (KernelKind::ReadCapture, vec![], vec![id.0 as i64]),
            WriteCapture { capture, value } => (
                KernelKind::WriteCapture,
                vec![value],
                vec![capture.0 as i64],
            ),
            ReadGlobal(id) => (KernelKind::ReadGlobal, vec![], vec![id.0 as i64]),
            Binary {
                operator,
                left,
                right,
            } => (KernelKind::Binary(operator), vec![left, right], vec![]),
            BinaryFused {
                operator,
                left,
                right,
                order,
            } => {
                let mut inputs = Vec::new();
                let mut immediates = Vec::new();
                for operand in [left, right] {
                    match operand {
                        BinaryOperand::Value(value) => inputs.push(value),
                        BinaryOperand::Constant(id) => immediates.push(id.0 as i64),
                        BinaryOperand::Integer(value)=>immediates.push(value),
                        BinaryOperand::Local(slot) => immediates.push(slot.0 as i64),
                    }
                }
                (
                    KernelKind::BinaryFused {
                        operator,
                        left: left.kind(),
                        right: right.kind(),
                        order,
                    },
                    inputs,
                    immediates,
                )
            }
            ArithmeticRecipe(recipe) => (
                KernelKind::ArithmeticRecipe(recipe.code),
                recipe.inputs[..recipe.code.input_count()].to_vec(),
                recipe.immediates[..recipe.code.immediate_count()].to_vec(),
            ),
            Unary { operator, value } => (KernelKind::Unary(operator), vec![value], vec![]),
            NewTable(shape) => (KernelKind::NewTable, vec![], vec![shape]),
            Index { table, key } => (KernelKind::Index, vec![table, key], vec![]),
            SetIndex { table, key, value } => {
                (KernelKind::SetIndex, vec![table, key, value], vec![])
            }
            BoundCall {callee,leading,arguments,results} => {
                let mut metadata=Vec::new();let mut inputs=Vec::new();
                let mut bind=|binding|match binding {
                    CallBinding::Value(value)=>{inputs.push(value);CallBindingKind::Value},
                    CallBinding::Slot(slot,storage)=>{metadata.push(slot.0 as i64);CallBindingKind::Slot(storage)},
                    CallBinding::Capture(capture)=>{metadata.push(capture.0 as i64);CallBindingKind::Capture},
                };
                let callee=bind(callee);let leading=leading.map(bind);
                metadata.extend(arguments.iter().map(|id|id.0 as i64));
                (KernelKind::BoundCall(callee,leading,arguments.len(),results),inputs,metadata)
            }
            SetIndexFused {table,key,value,order} => {
                let (mut inputs,mut immediates)=(vec![table],Vec::new());
                let [key,value]=[key,value].map(|operand|match operand {
                    BinaryOperand::Value(id)=>{inputs.push(id);BinaryOperandKind::Value},
                    BinaryOperand::Constant(id)=>{immediates.push(id.0 as i64);BinaryOperandKind::Constant},
                    BinaryOperand::Integer(value)=>{immediates.push(value);BinaryOperandKind::Integer},
                    BinaryOperand::Local(slot)=>{immediates.push(slot.0 as i64);BinaryOperandKind::Local},
                });
                (KernelKind::SetIndexFused {key,value,order},inputs,immediates)
            }
            EmptyTuple => (KernelKind::EmptyTuple, vec![], vec![]),
            Pack { mut fixed, tail } => {
                let count = fixed.len();
                fixed.push(tail.0);
                (KernelKind::Pack(count), fixed, vec![])
            }
            TupleGet { tuple, index } => (KernelKind::TupleGet, vec![tuple.0], vec![index as i64]),
            Varargs => (KernelKind::Varargs, vec![], vec![]),
            AppendTuple {
                table,
                first,
                tuple,
            } => (
                KernelKind::AppendTuple,
                vec![table, tuple.0],
                vec![first as i64],
            ),
            Call {
                callee,
                arguments,
                results,
            } => match arguments {
                Arguments::Fixed(mut args) => {
                    let count = args.len();
                    args.insert(0, callee);
                    (KernelKind::CallFixed(count, results), args, vec![])
                }
                Arguments::Tuple(args) => {
                    (KernelKind::CallTuple(results), vec![callee, args.0], vec![])
                }
            },
            PrepareMethod { receiver, key } => (
                KernelKind::PrepareMethod,
                vec![receiver],
                vec![key.0 as i64],
            ),
            MethodCall {
                receiver,
                key,
                arguments,
                results,
            } => (
                KernelKind::MethodCall {
                    prepared: key.is_none(),
                    results,
                },
                vec![receiver, arguments.0],
                key.map(|key| vec![key.0 as i64]).unwrap_or_default(),
            ),
            Closure(child) => (KernelKind::Closure, vec![], vec![child.0 as i64]),
            Interpolate {
                format,
                mut arguments,
            } => {
                let count = arguments.len();
                arguments.insert(0, format);
                (KernelKind::Interpolate(count), arguments, vec![])
            }
            ForPrepare(slot) => (KernelKind::ForPrepare, vec![], vec![slot.0 as i64]),
            ForCheck(slot) => (KernelKind::ForCheck, vec![], vec![slot.0 as i64]),
            ForAdvance(slot) => (KernelKind::ForAdvance, vec![], vec![slot.0 as i64]),
        };
        Self {
            kind,
            inputs,
            immediates,
            output: instruction.result,
            source_line: instruction.source_line,
        }
    }
}

impl KernelKind {
    pub(crate) fn shape(self) -> (usize, usize, bool) {
        use KernelKind::*;
        match self {
            Constant | ReadSlot(_) | ReadCapture | ReadGlobal | Closure | ForCheck | NewTable => (0, 1, true),
            Nil | EmptyTuple | Varargs => (0, 0, true),
            WriteSlot(_) | DeclareCell | WriteCapture => (1, 1, false),
            TupleWriteSlot(_) | TupleDeclareCell => (1, 2, false),
            ConstantWriteSlot(_) | ConstantDeclareCell => (0,2,false),
            Binary(_) | Index => (2, 0, true),
            BinaryFused { left, right, .. } => {
                let inputs = usize::from(left == BinaryOperandKind::Value)
                    + usize::from(right == BinaryOperandKind::Value);
                (inputs, 2 - inputs, true)
            }
            ArithmeticRecipe(code) => (code.input_count(), code.immediate_count(), true),
            CallTuple(results) => (2, 0, results != CallResults::None),
            Unary(_) => (1, 0, true),
            SetIndex => (3, 0, false),
            BoundCall(callee,leading,count,results) => {
                let values=usize::from(callee==CallBindingKind::Value)+usize::from(leading==Some(CallBindingKind::Value));
                (values,count+1+usize::from(leading.is_some())-values,results!=CallResults::None)
            },
            SetIndexFused {key,value,..} => (1+usize::from(key==BinaryOperandKind::Value)+usize::from(value==BinaryOperandKind::Value),usize::from(key!=BinaryOperandKind::Value)+usize::from(value!=BinaryOperandKind::Value),false),
            Pack(count) => (count + 1, 0, true),
            TupleGet | PrepareMethod => (1, 1, true),
            AppendTuple => (2, 1, false),
            CallFixed(count, results) => (count + 1, 0, results != CallResults::None),
            MethodCall { prepared, results } => {
                (2, usize::from(!prepared), results != CallResults::None)
            }
            Interpolate(count) => (count + 1, 0, true),
            ForPrepare | ForAdvance => (0, 1, false),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NativeNames {
    pub locals: String,
    pub captures: String,
    pub constants: String,
    pub varargs: String,
    pub pack: String,
    pub unpack: String,
    pub check: String,
    pub own: String,
    pub closure: String,
    pub number: String,
    pub numeric: String,
    pub type_of: String,
    pub floor: String,
    pub interpolate: String,
    pub fail: String,
    pub cell: String,
    pub stop: String,
    pub environment: String,
    /// Dedicated owned bank for this recursive driver frame, never global.
    pub input_bank: Option<String>,
    /// Clear a dedicated decoder buffer after capturing inputs/immediates,
    /// before any native operation may call, allocate, raise or yield.
    pub after_inputs: Option<String>,
}
impl Default for NativeNames {
    fn default() -> Self {
        Self {
            locals: "__cv_L".into(),
            captures: "__cv_U".into(),
            constants: "__cv_K".into(),
            varargs: "__cv_A".into(),
            pack: "__cv_P".into(),
            unpack: "__cv_UN".into(),
            check: "__cv_G".into(),
            own: "__cv_O".into(),
            closure: "__cv_C".into(),
            number: "__cv_N".into(),
            numeric: "__cv_NUMFOR".into(),
            type_of: "__cv_T".into(),
            floor: "__cv_FL".into(),
            interpolate: "__cv_S".into(),
            fail: "__cv_F".into(),
            cell: "__cv_CE".into(),
            stop: "__cv_STOP".into(),
            environment: "__cv_ENV".into(),
            input_bank: None,
            after_inputs: None,
        }
    }
}

pub(crate) fn bindings(n: &NativeNames) -> String {
    format!("local {},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}=ctx.L,ctx.U,ctx.K,ctx.varargs,ctx.pack,ctx.unpack,ctx.check,ctx.own,ctx.childFactory,ctx.number,ctx.numeric,ctx.type,ctx.floor,ctx.interpolate,ctx.fail,ctx.cell,ctx.STOP,ctx.environment\n",n.locals,n.captures,n.constants,n.varargs,n.pack,n.unpack,n.check,n.own,n.closure,n.number,n.numeric,n.type_of,n.floor,n.interpolate,n.fail,n.cell,n.stop,n.environment)
}

pub(crate) fn guard(n: &NativeNames) -> String {
    format!("if not {}() then return {} end\n", n.check, n.stop)
}
fn call_result(results: CallResults, call: String, pack: &str, out: &mut String) -> String {
    match results {
        CallResults::Tuple => format!("{pack}({call})"),
        CallResults::One => call,
        CallResults::None => {
            out.push_str(&call);
            out.push('\n');
            String::new()
        }
    }
}

fn binary_expression(operator: Binary, left: &str, right: &str, floor: &str) -> String {
    if operator==Binary::Index {return format!("({left}[{right}])");}
    if operator==Binary::FloorDivide && native_floor_divide() {return format!("({left}//{right})");}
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
        Binary::Index => unreachable!(),
    };
    let expression = format!("({left}{op}{right})");
    if operator == Binary::FloorDivide {
        format!("{floor}({expression})")
    } else {
        expression
    }
}

/// Inputs and immediates are evaluated once in frontend order. The output is
/// committed only after the post-operation owner check. STOP is private control.
pub(crate) fn emit(
    kind: &KernelKind,
    inputs: &[String],
    immediates: &[String],
    output: Option<&str>,
    n: &NativeNames,
) -> Result<String, EmitError> {
    use std::fmt::Write;
    let (input_count, immediate_count, produces) = kind.shape();
    if let KernelKind::ArithmeticRecipe(code) = kind {
        code.validate()?;
    }
    if inputs.len() != input_count
        || immediates.len() != immediate_count
        || (!produces && output.is_some())
    {
        return Err("native kernel operand/output shape mismatch".into());
    }
    let mut out = String::from("do\n");
    out.push_str(&guard(n));
    let wide = inputs.len() > 32;
    if wide {
        match &n.input_bank {
            Some(bank) => writeln!(out, "local __cv_inputs={bank}").unwrap(),
            None => writeln!(out, "local __cv_inputs={}({{}})", n.own).unwrap(),
        };
        out.push_str(&guard(n));
    }
    for (index, value) in inputs.iter().enumerate() {
        if wide {
            writeln!(out, "__cv_inputs[{}]={value}", index + 1).unwrap();
        } else {
            writeln!(out, "local __cv_i{}={value}", index + 1).unwrap();
        }
    }
    for (index, value) in immediates.iter().enumerate() {
        writeln!(out, "local __cv_m{}={value}", index + 1).unwrap();
    }
    out.push_str(&guard(n));
    if let Some(cleanup) = &n.after_inputs {
        out.push_str(cleanup);
        out.push('\n');
        out.push_str(&guard(n));
    }
    let body_start = out.len();
    let g = guard(n);
    let l = &n.locals;
    let u = &n.captures;
    let k = &n.constants;
    let p = &n.pack;
    let un = &n.unpack;
    let expression=match *kind {
        KernelKind::Constant=>format!("{k}(__cv_m1)"),KernelKind::Nil=>"nil".into(),
        KernelKind::ReadSlot(storage)=>format!("{l}[__cv_m1]{}",if storage==Storage::Cell{"[1]"}else{""}),
        KernelKind::WriteSlot(storage)=>{out.push_str(&g);writeln!(out,"{l}[__cv_m1]{}=__cv_i1",if storage==Storage::Cell{"[1]"}else{""}).unwrap();String::new()},
        KernelKind::DeclareCell=>{writeln!(out,"local __cv_r={}(__cv_i1)",n.cell).unwrap();out.push_str(&g);writeln!(out,"{l}[__cv_m1]=__cv_r").unwrap();String::new()},
        KernelKind::ConstantWriteSlot(storage)=>{
            writeln!(out,"local __cv_binding={k}(__cv_m2)").unwrap();
            out.push_str(&g);out.push_str(&g);
            writeln!(out,"{l}[__cv_m1]{}=__cv_binding",if storage==Storage::Cell {"[1]"}else{""}).unwrap();String::new()
        },
        KernelKind::ConstantDeclareCell=>{
            writeln!(out,"local __cv_binding={k}(__cv_m2)").unwrap();
            out.push_str(&g);out.push_str(&g);
            writeln!(out,"local __cv_r={}(__cv_binding)",n.cell).unwrap();out.push_str(&g);
            writeln!(out,"{l}[__cv_m1]=__cv_r").unwrap();String::new()
        },
        KernelKind::TupleWriteSlot(storage)=>{
            out.push_str("local __cv_binding=__cv_i1[__cv_m2]\n");
            out.push_str(&g); // Original extraction's post-read checkpoint.
            out.push_str(&g); // Original slot write's pre-commit checkpoint.
            writeln!(out,"{l}[__cv_m1]{}=__cv_binding",if storage==Storage::Cell{"[1]"}else{""}).unwrap();
            String::new()
        },
        KernelKind::TupleDeclareCell=>{
            out.push_str("local __cv_binding=__cv_i1[__cv_m2]\n");
            out.push_str(&g);
            writeln!(out,"local __cv_r={}(__cv_binding)",n.cell).unwrap();
            out.push_str(&g);
            writeln!(out,"{l}[__cv_m1]=__cv_r").unwrap();
            String::new()
        },
        KernelKind::ReadCapture=>format!("{u}[__cv_m1][1]"),KernelKind::WriteCapture=>{writeln!(out,"{u}[__cv_m1][1]=__cv_i1").unwrap();String::new()},
        KernelKind::BoundCall(callee,leading,count,results)=>{
            let (mut inputs,mut immediates)=(0,0);
            let mut binding_expression=|binding|match binding {
                CallBindingKind::Value=>{inputs+=1;format!("__cv_i{inputs}")},
                CallBindingKind::Slot(storage)=>{immediates+=1;format!("{l}[__cv_m{immediates}]{}",if storage==Storage::Cell {"[1]"}else{""})},
                CallBindingKind::Capture=>{immediates+=1;format!("{u}[__cv_m{immediates}][1]")},
            };
            let callee_expression=binding_expression(callee);
            let leading_expression=leading.map(&mut binding_expression);
            writeln!(out,"local __cv_callee={callee_expression}").unwrap();if callee!=CallBindingKind::Value {out.push_str(&g);out.push_str(&g);}
            if let Some(binding)=leading {
                writeln!(out,"local __cv_leading={}",leading_expression.unwrap()).unwrap();if binding!=CallBindingKind::Value {out.push_str(&g);out.push_str(&g);}
            }
            for index in 0..count {
                writeln!(out,"local __cv_arg{}={k}(__cv_m{})",index+1,index+1+immediates).unwrap();out.push_str(&g);out.push_str(&g);
            }
            let arguments=leading.iter().map(|_|"__cv_leading".to_owned()).chain((1..=count).map(|index|format!("__cv_arg{index}"))).collect::<Vec<_>>().join(",");
            call_result(results,format!("__cv_callee({arguments})"),p,&mut out)
        },
        KernelKind::ReadGlobal=>{writeln!(out,"local __cv_key={k}(__cv_m1)").unwrap();out.push_str(&g);format!("{}[__cv_key]",n.environment)},
        KernelKind::Binary(operator)=>binary_expression(operator,"__cv_i1","__cv_i2",&n.floor),
        KernelKind::BinaryFused { operator, left, right, order } => {
            let mut inputs=0; let mut immediates=0;
            let expressions=[left,right].map(|kind| match kind {
                BinaryOperandKind::Value => { inputs+=1;format!("__cv_i{inputs}") },
                BinaryOperandKind::Constant => { immediates+=1;format!("{k}(__cv_m{immediates})") },
                BinaryOperandKind::Integer => { immediates+=1;format!("{}(__cv_m{immediates})",n.floor) },
                BinaryOperandKind::Local => { immediates+=1;format!("{l}[__cv_m{immediates}]") },
            });
            let order=match order { BinaryOrder::LeftFirst=>[0,1], BinaryOrder::RightFirst=>[1,0] };
            for index in order {
                writeln!(out,"local __cv_b{}={}",index+1,expressions[index]).unwrap();
                out.push_str(&g);
            }
            binary_expression(operator,"__cv_b1","__cv_b2",&n.floor)
        },
        KernelKind::SetIndexFused {key,value,order} => {
            let (mut inputs,mut immediates)=(1,0);
            let expressions=[key,value].map(|kind|match kind {
                BinaryOperandKind::Value=>{inputs+=1;format!("__cv_i{inputs}")},
                BinaryOperandKind::Constant=>{immediates+=1;format!("{k}(__cv_m{immediates})")},
                BinaryOperandKind::Integer=>{immediates+=1;format!("{}(__cv_m{immediates})",n.floor)},
                BinaryOperandKind::Local=>{immediates+=1;format!("{l}[__cv_m{immediates}]")},
            });
            for index in match order {BinaryOrder::LeftFirst=>[0,1],BinaryOrder::RightFirst=>[1,0]} {
                writeln!(out,"local __cv_b{}={}",index+1,expressions[index]).unwrap();
                if [key,value][index]==BinaryOperandKind::Constant {out.push_str(&g);out.push_str(&g);}
            }
            out.push_str("__cv_i1[__cv_b1]=__cv_b2\n");String::new()
        },
        KernelKind::ArithmeticRecipe(code) => {
            let reference=|id:u8|if (id as usize)<code.input_count(){format!("__cv_i{}",id as usize+1)}else{format!("__cv_recipe{}",id as usize-code.input_count()+1)};
            for index in 0..code.step_count() {
                let step=code.step(index)?;
                let value=match step.operation {
                    RecipeOp::Constant=>format!("{k}(__cv_m{})",step.left as usize+1),
                    RecipeOp::Integer=>format!("{}(__cv_m{})",n.floor,step.left as usize+1),
                    RecipeOp::Local=>format!("{l}[__cv_m{}]",step.left as usize+1),
                    RecipeOp::Capture=>format!("{u}[__cv_m{}][1]",step.left as usize+1),
                    RecipeOp::Unary(operator)=>format!("({}{})",match operator{Unary::Negate=>"-",Unary::Not=>"not ",Unary::Length=>"#"},reference(step.left)),
                    RecipeOp::Binary(operator)=>binary_expression(operator,&reference(step.left),&reference(step.right),&n.floor),
                };
                writeln!(out,"local __cv_recipe{}={value}",index+1).unwrap();
                out.push_str(&g);
            }
            format!("__cv_recipe{}",code.step_count())
        },
        KernelKind::Unary(operator)=>format!("({}__cv_i1)",match operator{Unary::Negate=>"-",Unary::Not=>"not ",Unary::Length=>"#"}),
        // Customer data is NEVER registered for purge. A shape presizes the table as Luau's constructor would.
        KernelKind::NewTable=>"(__cv_m1~=0 and __cv_NT and __cv_NT(__cv_m1) or {})".into(),
        KernelKind::Index=>"__cv_i1[__cv_i2]".into(),KernelKind::SetIndex=>{out.push_str("__cv_i1[__cv_i2]=__cv_i3\n");String::new()},
        KernelKind::EmptyTuple=>format!("{p}()"),
        KernelKind::Pack(count)=>{let fixed=if wide{format!("{un}(__cv_inputs,1,{count})")}else{(1..=count).map(|i|format!("__cv_i{i}")).collect::<Vec<_>>().join(",")};writeln!(out,"local __cv_r={p}({fixed})").unwrap();out.push_str(&g);writeln!(out,"local __cv_tail=__cv_i{} for __cv_j=1,__cv_tail.n do __cv_r[{}+__cv_j]=__cv_tail[__cv_j] end __cv_r.n={}+__cv_tail.n",count+1,count,count).unwrap();"__cv_r".into()},
        KernelKind::TupleGet=>"__cv_i1[__cv_m1]".into(),KernelKind::Varargs=>n.varargs.clone(),
        // table.move sizes the array part to the tuple, keeping nil holes inside `#` as Luau does.
        KernelKind::AppendTuple=>{writeln!(out,"if __cv_MV then __cv_MV(__cv_i2,1,__cv_i2.n,__cv_m1,__cv_i1) else for __cv_j=1,__cv_i2.n do {g} __cv_i1[__cv_m1+__cv_j-1]=__cv_i2[__cv_j] {g} end end").unwrap();String::new()},
        KernelKind::CallFixed(count,results)=>{let args=if wide{format!("{un}(__cv_inputs,2,{})",count+1)}else{(2..=count+1).map(|i|format!("__cv_i{i}")).collect::<Vec<_>>().join(",")};call_result(results,format!("__cv_i1({args})"),p,&mut out)},
        KernelKind::CallTuple(results)=>call_result(results,format!("__cv_i1({un}(__cv_i2,1,__cv_i2.n))"),p,&mut out),
        KernelKind::PrepareMethod=>{writeln!(out,"local __cv_key={k}(__cv_m1)").unwrap();out.push_str(&g);out.push_str("local __cv_method=__cv_i1[__cv_key]\n");out.push_str(&g);format!("{p}(__cv_method,__cv_i1)")},
        KernelKind::MethodCall{prepared,results}=>{
            if prepared {out.push_str("local __cv_receiver=__cv_i1[2] local __cv_method=__cv_i1[1]\n");}
            else {writeln!(out,"local __cv_key={k}(__cv_m1)").unwrap();out.push_str(&g);out.push_str("local __cv_receiver=__cv_i1 local __cv_method=__cv_receiver[__cv_key]\n");}
            out.push_str(&g);call_result(results,format!("__cv_method(__cv_receiver,{un}(__cv_i2,1,__cv_i2.n))"),p,&mut out)
        },
        KernelKind::Closure=>format!("{}(__cv_m1)",n.closure),
        KernelKind::Interpolate(count)=>{let args=if wide{format!("{un}(__cv_inputs,2,{})",count+1)}else{(2..=count+1).map(|i|format!("__cv_i{i}")).collect::<Vec<_>>().join(",")};format!("{}(__cv_i1{}{})",n.interpolate,if count>0{","}else{""},args)},
        KernelKind::ForPrepare => {
            writeln!(out,"local __cv_a,__cv_b,__cv_c if {numeric} then __cv_a,__cv_b,__cv_c={numeric}[1]({l}[__cv_m1],{l}[__cv_m1+1],{l}[__cv_m1+2]) else __cv_a={number}({l}[__cv_m1]) {g} __cv_b={number}({l}[__cv_m1+1]) {g} __cv_c={number}({l}[__cv_m1+2]) {g} if not (__cv_a and __cv_b and __cv_c) then for __cv_j={l}[__cv_m1],{l}[__cv_m1+1],{l}[__cv_m1+2] do break end {fail}('invalid numeric for control',0) end end {g} {l}[__cv_m1]=__cv_a {l}[__cv_m1+1]=__cv_b {l}[__cv_m1+2]=__cv_c", numeric=n.numeric,number=n.number,fail=n.fail).unwrap();
            String::new()
        }
        KernelKind::ForCheck => format!("(({numeric}~=nil and {l}[__cv_m1]~=nil) or ({numeric}==nil and (({l}[__cv_m1+2]>0 and {l}[__cv_m1]<={l}[__cv_m1+1]) or (not({l}[__cv_m1+2]>0) and {l}[__cv_m1+1]<={l}[__cv_m1]))))",numeric=n.numeric),
        KernelKind::ForAdvance => {
            writeln!(out,"local __cv_r if {numeric} then __cv_r={numeric}[2]({l}[__cv_m1],{l}[__cv_m1+1],{l}[__cv_m1+2]) else __cv_r={l}[__cv_m1]+{l}[__cv_m1+2] end {g} {l}[__cv_m1]=__cv_r",numeric=n.numeric).unwrap();
            String::new()
        }
    };
    if produces {
        writeln!(out, "local __cv_result={expression}").unwrap();
        out.push_str(&g);
        if let Some(output) = output {
            writeln!(out, "{output}=__cv_result").unwrap();
        }
    } else {
        out.push_str(&g);
    }
    if wide {
        writeln!(
            out,
            "for __cv_j=1,{} do __cv_inputs[__cv_j]=nil end",
            inputs.len()
        )
        .unwrap();
    }
    out.push_str("end\n");
    if wide {
        // Rewrite only compiler-owned body identifiers, never the supplied
        // input expressions. Avoid one Lua local/register per wide argument.
        let body = out.split_off(body_start);
        let mut begin = 0;
        for (index, character) in body
            .char_indices()
            .chain(std::iter::once((body.len(), ' ')))
        {
            if character.is_ascii_alphanumeric() || character == '_' {
                continue;
            }
            let word = &body[begin..index];
            if let Some(index) = word
                .strip_prefix("__cv_i")
                .and_then(|index| index.parse::<usize>().ok())
            {
                write!(out, "__cv_inputs[{index}]").unwrap();
            } else {
                out.push_str(word);
            }
            if index < body.len() {
                out.push(character);
            }
            begin = index + character.len_utf8();
        }
    }
    Ok(out)
}
