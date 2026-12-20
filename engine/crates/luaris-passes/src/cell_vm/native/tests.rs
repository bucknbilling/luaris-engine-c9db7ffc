use super::*;
use crate::onyx_vm::language::tests::execute;

#[test]
fn bound_calls_snapshot_every_callee_kind_before_yielding_readers_and_keep_exact_results() {
    for callee in [CallBindingKind::Value,CallBindingKind::Slot(Storage::Local),CallBindingKind::Slot(Storage::Cell),CallBindingKind::Capture] {
        for leading in [None,Some(CallBindingKind::Value),Some(CallBindingKind::Slot(Storage::Cell)),Some(CallBindingKind::Capture)] {
            let names=NativeNames::default();let mut inputs=Vec::new();let mut metadata=Vec::new();
            if callee==CallBindingKind::Value {inputs.push("original".into());}else {metadata.push("3".into());}
            if let Some(kind)=leading {if kind==CallBindingKind::Value {inputs.push("argument".into());}else {metadata.push("4".into());}}
            metadata.extend(["11".into(),"13".into()]);
            let emitted=emit(&KernelKind::BoundCall(callee,leading,2,CallResults::Tuple),&inputs,&metadata,Some("result"),&names).unwrap();
            let callee_slot=if callee==CallBindingKind::Slot(Storage::Cell) {"{original}"}else{"original"};
            let arguments=if leading.is_some() {"assert(n==3 and a==argument and b==nil and c==false)"}else{"assert(n==2 and a==nil and b==false)"};
            for revoke in [false,true] {for lua51 in [false,true] {
                let source=format!(r#"{} local argument={{x=7}} local calls=0 local reads=0
local function original(...) local n=select('#',...) local a,b,c=... {arguments} calls=calls+1 return 17,nil,false end
ctx.L[3]={callee_slot} ctx.L[4]={{argument}} ctx.U[3]={{original}} ctx.U[4]={{argument}}
local nested local nesting=false
ctx.K=function(id) reads=reads+1 if id==11 then
 if not nesting then nesting=true local value=nested() assert(value.n==3 and value[1]==17 and value[2]==nil and value[3]==false) nesting=false coroutine.yield('reader') end
 return nil end assert(id==13) return false end
{} nested=function() local result=77 {emitted} return result end
local result=77 local function invoke() {emitted} return result end
local co=coroutine.create(invoke) local ok,value=coroutine.resume(co) assert(ok and value=='reader')
ctx.L[3]={{function() error('REREAD_LOCAL',0) end}} ctx.U[3]={{function() error('REREAD_CAPTURE',0) end}}
ctx.L[4]={{99}} ctx.U[4]={{99}} alive={}
local ok,value=coroutine.resume(co) assert(ok)
if {} then assert(value==STOP and result==77 and calls==1 and reads==3) else assert(result.n==3 and result[1]==17 and result[2]==nil and result[3]==false and calls==2 and reads==4) end
return coroutine.status(co),owned"#,context(),bindings(&names),!revoke,revoke);
                assert_eq!(execute(&source,lua51),execute("return 'dead',0",lua51),"{callee:?}/{leading:?}/{revoke}/{lua51}");
            }}
        }
    }
}

#[test]
fn captured_calls_hold_precomputed_argument_roots_across_decoder_cleanup_and_callbacks() {
    let mut names=NativeNames::default();names.after_inputs=Some("value=nil".into());
    let emitted=emit(&KernelKind::BoundCall(CallBindingKind::Capture,Some(CallBindingKind::Value),2,CallResults::One),&["value".into()],&["3".into(),"11".into(),"13".into()],Some("result"),&names).unwrap();
    for stop in ["","C","A","B","F"] {
        let stopped=!stop.is_empty();let expected=if stopped{&"CABF"[.."CABF".find(stop).unwrap()+1]}else{"CABF"};
        let source=format!(r#"{} local trace='' local value={{x=7}} local weak=setmetatable({{value}},{{__mode='v'}})
local function observe(name) trace=trace..name if collectgarbage then pcall(collectgarbage,'collect') end assert(weak[1]) if name=='{stop}' then alive=false end end
local function original(a,b,c) observe('F') assert(a==weak[1] and a.x==7 and b==11 and c==13) return a.x+b+c end
ctx.U=setmetatable({{}},{{__index=function(_,id) assert(id==3 and value==nil) observe('C') return {{original}} end}})
ctx.K=function(id) observe(id==11 and 'A' or 'B') value={{x=99}} return id end
{} local result=77 local function invoke() {emitted} end local stopped=invoke()==STOP return trace,stopped,result,owned"#,context(),bindings(&names));
        let result=if stopped{77}else{31};
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute(&format!("return '{expected}',{stopped},{result},0"),lua51),"{stop}/{lua51}");}
    }
}

#[test]
fn captured_calls_snapshot_leading_local_cell_or_capture_before_constant_callbacks() {
    for binding in [CallBindingKind::Slot(Storage::Local),CallBindingKind::Slot(Storage::Cell),CallBindingKind::Capture] {
        let names=NativeNames::default();let id=if binding==CallBindingKind::Capture {4}else{5};
        let emitted=emit(&KernelKind::BoundCall(CallBindingKind::Capture,Some(binding),1,CallResults::One),&[],&["3".into(),id.to_string(),"11".into()],Some("result"),&names).unwrap();
        let local_read=if binding==CallBindingKind::Slot(Storage::Cell) {"cell"}else{"7"};
        for stop in ["","C","A","K","F"] {
            let expected=if stop.is_empty() {"CAKF"}else {&"CAKF"[.."CAKF".find(stop).unwrap()+1]};let stopped=!stop.is_empty();
            let source=format!(r#"{} local trace='' local cell={{7}} local function observe(name) trace=trace..name if name=='{stop}' then alive=false end end
local function original(a,b) observe('F') assert(a==7 and b==11) return a+b end
ctx.L=setmetatable({{}},{{__index=function(_,id) assert(id==5) observe('A') return {local_read} end}})
ctx.U=setmetatable({{}},{{__index=function(_,id) if id==3 then observe('C') return {{original}} end assert(id==4) observe('A') return {{7}} end}})
ctx.K=function(id) assert(id==11) observe('K') cell[1]=99 ctx.L[5]=99 ctx.U[4]={{99}} ctx.U[3]={{function() error('REREAD_CAPTURE',0) end}} return 11 end
{} local result=77 local function invoke() {emitted} end local stopped=invoke()==STOP
return trace,stopped,result,owned"#,context(),bindings(&names));
            let expected_result=if stopped{77}else{18};
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute(&format!("return '{expected}',{stopped},{expected_result},0"),lua51),"{binding:?}/{stop}/{lua51}");}
        }
    }
}

#[test]
fn captured_constant_calls_keep_snapshot_reader_order_result_arity_and_denial() {
    for count in [0,1,6,16] {for mode in [CallResults::None,CallResults::One,CallResults::Tuple] {
        let names=NativeNames::default();let mut metadata=vec!["3".into()];metadata.extend((1..=count).map(|id|id.to_string()));
        let result=(mode!=CallResults::None).then_some("result");
        let emitted=emit(&KernelKind::BoundCall(CallBindingKind::Capture,None,count,mode),&[],&metadata,result,&names).unwrap();
        let reads=format!("C{}",(0..count).map(|index|(b'A'+index as u8)as char).collect::<String>());
        for stop in ["","C","A","B","F"] {
            let full=format!("{reads}F");let stopped=!stop.is_empty()&&full.contains(stop);
            let expected=if stopped {&full[..full.find(stop).unwrap()+1]}else{&full};
            let result_check=if stopped || mode==CallResults::None {"result==77".to_owned()}else if mode==CallResults::One {format!("result=={count}")}else{format!("result.n==3 and result[1]=={count} and result[2]==nil and result[3]==false")};
            let source=format!(r#"{} local trace='' local function observe(name) trace=trace..name if name=='{stop}' then alive=false end end
local function original(...) observe('F') assert(select('#',...)=={count}) for i=1,{count} do assert(select(i,...)==i*3) end return {count},nil,false end
ctx.U=setmetatable({{}},{{__index=function(_,id) assert(id==3) observe('C') return {{original}} end}})
ctx.K=function(id) observe(string.char(64+id)) ctx.U[3]={{function() error('REREAD_CAPTURE',0) end}} return id*3 end
{} local result=77 local function invoke() {emitted} end local stopped=invoke()==STOP
assert({result_check}) return trace,stopped,owned"#,context(),bindings(&names));
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute(&format!("return '{expected}',{stopped},0"),lua51),"{count}/{mode:?}/{stop}/{lua51}");}
        }
    }}
}

#[test]
fn fused_table_writes_keep_reader_order_and_stop_before_mutating_after_denial() {
    for key in [BinaryOperandKind::Value,BinaryOperandKind::Constant] {
        for value in [BinaryOperandKind::Value,BinaryOperandKind::Constant] {
            for order in [BinaryOrder::LeftFirst,BinaryOrder::RightFirst] {
                let names=NativeNames::default();let mut inputs=vec!["target".into()];let mut metadata=Vec::new();
                if key==BinaryOperandKind::Value {inputs.push("'PRIVATE_KEY'".into());}else{metadata.push("11".into());}
                if value==BinaryOperandKind::Value {inputs.push("7".into());}else{metadata.push("22".into());}
                let emitted=emit(&KernelKind::SetIndexFused {key,value,order},&inputs,&metadata,None,&names).unwrap();
                let expected=match (key,value,order) {
                    (BinaryOperandKind::Constant,BinaryOperandKind::Constant,BinaryOrder::LeftFirst)=>"KV",
                    (BinaryOperandKind::Constant,BinaryOperandKind::Constant,_)=>"VK",
                    (BinaryOperandKind::Constant,_,_)=>"K",(_,BinaryOperandKind::Constant,_)=>"V",_=>"",
                };
                for stop in ["","K","V"] {
                    let stopped=expected.contains(stop) && !stop.is_empty();
                    let trace=if stopped {&expected[..expected.find(stop).unwrap()+1]}else{expected};
                    let source=format!(r#"{} local trace='' local target=setmetatable({{}},{{__newindex=function(t,k,v) trace=trace..'W' rawset(t,k,v) end}})
ctx.K=function(id) local name=id==11 and 'K' or 'V' trace=trace..name if name=='{stop}' then alive=false end if id==11 then return 'PRIVATE_KEY' end return 7 end
{} local function invoke() {emitted} end local stopped=invoke()==STOP
return trace,stopped,rawget(target,'PRIVATE_KEY'),owned"#,context(),bindings(&names));
                    let reference=if stopped {format!("return '{trace}',true,nil,0")}else{format!("return '{trace}W',false,7,0")};
                    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute(&reference,lua51),"{key:?}/{value:?}/{order:?}/{stop}/{lua51}");}
                }
            }
        }
    }
}

#[test]
fn arithmetic_recipes_guard_every_source_and_operator_before_committing() {
    use crate::onyx_vm::language::RecipeStep;
    let step = |operation, left, right| RecipeStep {
        operation,
        left,
        right,
    };
    let code = RecipeCode::new(
        &[
            step(RecipeOp::Capture, 0, 0),
            step(RecipeOp::Constant, 1, 0),
            step(RecipeOp::Binary(Binary::Add), 0, 1),
            step(RecipeOp::Local, 2, 0),
            step(RecipeOp::Binary(Binary::Multiply), 2, 3),
        ],
        0,
        3,
    )
    .unwrap();
    let mut names = NativeNames::default();
    names.after_inputs = Some("scratch[1]=nil".into());
    let emitted = emit(
        &KernelKind::ArithmeticRecipe(code),
        &[],
        &["41".into(), "2".into(), "3".into()],
        Some("result"),
        &names,
    )
    .unwrap();
    for (stop, expected) in [
        ("", "CKALM"),
        ("C", "C"),
        ("K", "CK"),
        ("A", "CKA"),
        ("L", "CKAL"),
        ("M", "CKALM"),
    ] {
        let source = format!(
            r#"{}
local scratch={{9}} local trace='' local checks=0
local function effect(name) assert(scratch[1]==nil) trace=trace..name if name=='{stop}' then alive=false end end
local mt={{__add=function() effect('A') return setmetatable({{}},{{__mul=function(_,v) effect('M') return 7*v end}}) end}}
ctx.U=setmetatable({{}},{{__index=function(_,id) assert(id==41) effect('C') return {{setmetatable({{}},mt)}} end}})
ctx.K=function(id) assert(id==2) effect('K') return id end
ctx.L=setmetatable({{}},{{__index=function(_,id) assert(id==3) effect('L') return 7 end}})
ctx.check=function() checks=checks+1 return alive end
{} local result=9 local function invoke() {emitted} end
local stopped=invoke()==STOP
assert(trace=='{expected}')
return result,stopped,scratch[1],checks
"#,
            context(),
            bindings(&names)
        );
        let expected_checks = if stop.is_empty() {
            9
        } else {
            4 + "CKALM".find(stop).unwrap()
        };
        let expected = format!(
            "return {},{},nil,{expected_checks}",
            if stop.is_empty() { 49 } else { 9 },
            !stop.is_empty()
        );
        for lua51 in [false, true] {
            assert_eq!(
                execute(&source, lua51),
                execute(&expected, lua51),
                "stop={stop}"
            );
        }
    }
}

#[test]
fn arithmetic_recipe_keeps_yielding_constant_lookup_order_and_nil_errors() {
    use crate::onyx_vm::language::RecipeStep;
    let code = RecipeCode::new(
        &[
            RecipeStep {
                operation: RecipeOp::Local,
                left: 0,
                right: 0,
            },
            RecipeStep {
                operation: RecipeOp::Constant,
                left: 1,
                right: 0,
            },
            RecipeStep {
                operation: RecipeOp::Binary(Binary::Subtract),
                left: 0,
                right: 1,
            },
            RecipeStep {
                operation: RecipeOp::Unary(Unary::Negate),
                left: 2,
                right: 0,
            },
        ],
        0,
        2,
    )
    .unwrap();
    let names = NativeNames::default();
    let emitted = emit(
        &KernelKind::ArithmeticRecipe(code),
        &[],
        &["1".into(), "3".into()],
        Some("result"),
        &names,
    )
    .unwrap();
    let source = format!(
        r#"{} ctx.L[1]=10 ctx.K=function(id) coroutine.yield(id) ctx.L[1]=99 return id end
{} local function invoke() local result {emitted} return result end
local thread=coroutine.create(invoke) local a,b=coroutine.resume(thread) local c,d=coroutine.resume(thread)
return a,b,c,d,coroutine.status(thread),ctx.L[1]
"#,
        context(),
        bindings(&names)
    );
    for lua51 in [false, true] {
        assert_eq!(
            execute(&source, lua51),
            execute("return true,3,true,-7,'dead',99", lua51)
        );
    }
    let source=format!("{} {} local result=19 local function invoke() {emitted} end local ok=pcall(invoke) return ok,result",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return false,19", lua51));
    }
}

#[test]
fn fused_binary_sources_preserve_non_commutative_values_and_source_order() {
    for left in [
        BinaryOperandKind::Value,
        BinaryOperandKind::Local,
        BinaryOperandKind::Constant,
        BinaryOperandKind::Integer,
    ] {
        for right in [
            BinaryOperandKind::Value,
            BinaryOperandKind::Local,
            BinaryOperandKind::Constant,
            BinaryOperandKind::Integer,
        ] {
            let mut inputs = vec![];
            let mut immediates = vec![];
            for (kind, value) in [(left, "10"), (right, "3")] {
                match kind {
                    BinaryOperandKind::Value => inputs.push(value.into()),
                    BinaryOperandKind::Local | BinaryOperandKind::Constant | BinaryOperandKind::Integer => {
                        immediates.push(value.into())
                    }
                }
            }
            for order in [BinaryOrder::LeftFirst, BinaryOrder::RightFirst] {
                let code = emit(
                    &KernelKind::BinaryFused {
                        operator: Binary::Subtract,
                        left,
                        right,
                        order,
                    },
                    &inputs,
                    &immediates,
                    Some("result"),
                    &NativeNames::default(),
                )
                .unwrap();
                let source = format!(
                    "{} ctx.L[10]=10 ctx.L[3]=3 {} local result {code} return result",
                    context(),
                    bindings(&NativeNames::default())
                );
                for lua51 in [false, true] {
                    assert_eq!(execute(&source, lua51), execute("return 7", lua51));
                }
            }
        }
    }
    for (order, expected) in [(BinaryOrder::LeftFirst, 3), (BinaryOrder::RightFirst, 92)] {
        let code = emit(
            &KernelKind::BinaryFused {
                operator: Binary::Subtract,
                left: BinaryOperandKind::Local,
                right: BinaryOperandKind::Constant,
                order,
            },
            &[],
            &["1".into(), "7".into()],
            Some("result"),
            &NativeNames::default(),
        )
        .unwrap();
        let source=format!("{} ctx.L[1]=10 ctx.K=function(index) ctx.L[1]=99 return index end {} local result {code} return result",context(),bindings(&NativeNames::default()));
        for lua51 in [false, true] {
            assert_eq!(
                execute(&source, lua51),
                execute(&format!("return {expected}"), lua51)
            );
        }
    }
}

#[test]
fn fused_constant_guards_clear_decoder_before_lookup_and_deny_revoked_arithmetic() {
    let mut names = NativeNames::default();
    names.after_inputs = Some("scratch[1]=nil".into());
    let code = emit(
        &KernelKind::BinaryFused {
            operator: Binary::Add,
            left: BinaryOperandKind::Value,
            right: BinaryOperandKind::Constant,
            order: BinaryOrder::RightFirst,
        },
        &["value".into()],
        &["3".into()],
        Some("result"),
        &names,
    )
    .unwrap();
    let source = format!(
        r#"{}
local scratch={{11}} local called=0
local value=setmetatable({{}},{{__add=function() called=called+1 return 14 end}})
ctx.K=function() assert(scratch[1]==nil) alive=false return 3 end
{} local result=9 local function invoke() {code} end
assert(invoke()==STOP and called==0) return result,scratch[1]
"#,
        context(),
        bindings(&names)
    );
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return 9,nil", lua51));
    }
    let raised = source
        .replace("alive=false return 3", "error('constant-failure',0)")
        .replace(
            "assert(invoke()==STOP and called==0)",
            "local ok=pcall(invoke) assert(not ok and called==0)",
        );
    for lua51 in [false, true] {
        assert_eq!(execute(&raised, lua51), execute("return 9,nil", lua51));
    }
}

#[test]
fn fused_arithmetic_preserves_metamethod_effects_errors_and_coroutine_reentry() {
    let names = NativeNames::default();
    let code = emit(
        &KernelKind::BinaryFused {
            operator: Binary::Subtract,
            left: BinaryOperandKind::Value,
            right: BinaryOperandKind::Constant,
            order: BinaryOrder::RightFirst,
        },
        &["value".into()],
        &["3".into()],
        Some("result"),
        &names,
    )
    .unwrap();
    let source = format!(
        r#"{}
local trace='' local value=setmetatable({{}},{{__sub=function(a,b) trace=trace..'M' return 20-b end}})
ctx.K=function(index) trace=trace..'K' return index end
{} local result {code} return result,trace
"#,
        context(),
        bindings(&names)
    );
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return 17,'KM'", lua51));
    }
    let yielded = format!(
        r#"{} local value=10 ctx.K=function(index) coroutine.yield(index) return index end
{} local function invoke() local result {code} return result end
local thread=coroutine.create(invoke) local a,b=coroutine.resume(thread) local c,d=coroutine.resume(thread)
return a,b,c,d,coroutine.status(thread)
"#,
        context(),
        bindings(&names)
    );
    for lua51 in [false, true] {
        assert_eq!(
            execute(&yielded, lua51),
            execute("return true,3,true,7,'dead'", lua51)
        );
    }
    let nil_error=format!("{} {} local value=nil local result=19 local function invoke() {code} end local ok=pcall(invoke) return ok,result",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(
            execute(&nil_error, lua51),
            execute("return false,19", lua51)
        );
    }
}

fn context() -> &'static str {
    r#"
local alive=true local owned=0 local STOP={}
local pack=function(...) return {n=select('#',...),...} end
local ctx={L={},U={},K=function(index) return index end,varargs=pack(),pack=pack,unpack=unpack or table.unpack,
 check=function() return alive end,own=function(value) owned=owned+1 return value end,
 childFactory=function() return function() return 7 end end,number=tonumber,type=type,floor=math.floor,interpolate=string.format,
 fail=error,cell=function(value) owned=owned+1 return {value} end,STOP=STOP,environment=_G}
"#
}

#[test]
fn constant_bindings_stop_after_denial_before_slot_or_cell_publication() {
    for kind in [KernelKind::ConstantWriteSlot(Storage::Local),KernelKind::ConstantWriteSlot(Storage::Cell),KernelKind::ConstantDeclareCell] {
        let names=NativeNames::default();
        let emitted=emit(&kind,&[],&["2".into(),"7".into()],None,&names).unwrap();
        let cell=matches!(kind,KernelKind::ConstantWriteSlot(Storage::Cell));
        let declared=matches!(kind,KernelKind::ConstantDeclareCell);
        for stop in ["","K","C"] {
            let source=format!(r#"{} local trace='' local target={{}} local writes=0
local function effect(name) assert(alive) trace=trace..name if name=='{stop}' then alive=false end end
ctx.K=function(id) assert(id==7) effect('K') return 19 end
ctx.cell=function(value) assert(value==19) effect('C') return {{value}} end
local receiver=setmetatable({{}},{{__newindex=function(_,key,value) assert(alive and key=={}) writes=writes+1 target[key]=value end}})
if {cell} then ctx.L[2]=receiver else ctx.L=receiver end
{} local function invoke() {emitted} end local stopped=invoke()==STOP
assert(trace=={}) assert(writes=={}) assert(stopped=={})
if writes==1 then if {declared} then assert(target[2][1]==19) else assert(target[{}]==19) end end
return true"#,context(),if cell {1}else{2},bindings(&names),
                crate::string_encrypt::lua_bytes(if declared&&stop!="K" {b"KC"}else{b"K"}),
                usize::from(stop!="K" && !(declared&&stop=="C")),
                stop=="K" || declared&&stop=="C",if cell {1}else{2});
            for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{kind:?}/{stop}/{lua51}");}
        }
    }
}

#[test]
fn wide_calls_reuse_private_bank_and_preserve_every_argument_and_nil_hole() {
    let mut names = NativeNames::default();
    names.input_bank = Some("scratch".into());
    let mut inputs = vec!["callee".to_owned()];
    inputs.extend((1..=180).map(|i| i.to_string()));
    let emit = emit(
        &KernelKind::CallFixed(180, CallResults::Tuple),
        &inputs,
        &[],
        Some("result"),
        &names,
    )
    .unwrap();
    let source=format!("{} {} local scratch=ctx.own({{}}) local result local function callee(...) return select('#',...),select(1,...),select(180,...),nil,false end\n{emit}{emit}\nassert(owned==1) for i=1,181 do assert(scratch[i]==nil) end return result.n,result[1],result[2],result[3],result[4],result[5]",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(
            execute(&source, lua51),
            execute("return 5,180,1,180,nil,false", lua51)
        );
    }
}

#[test]
fn customer_tables_are_not_owned_and_owner_stop_cannot_commit_call_result() {
    let names = NativeNames::default();
    let table = emit(&KernelKind::NewTable, &[], &["0".into()], Some("result"), &names).unwrap();
    let call = emit(
        &KernelKind::CallFixed(0, CallResults::Tuple),
        &["callee".into()],
        &[],
        Some("result"),
        &names,
    )
    .unwrap();
    let source=format!("{} {} local result {table} assert(type(result)=='table' and owned==0) local before=result local function callee() alive=false return {{7}} end local function invoke() {call} end assert(invoke()==STOP and result==before) return owned,alive",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return 0,false", lua51));
    }
}

#[test]
fn inputs_are_evaluated_once_and_before_any_result_commit() {
    let names = NativeNames::default();
    let code = emit(
        &KernelKind::Binary(Binary::Add),
        &["left()".into(), "right()".into()],
        &[],
        Some("result"),
        &names,
    )
    .unwrap();
    let source=format!("{} {} local result local calls='' local function left() calls=calls..'L' return 3 end local function right() calls=calls..'R' return 4 end {code} return result,calls",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(execute(&source, lua51), execute("return 7,'LR'", lua51));
    }
    let stopped=format!("{} {} local result=9 local function left() alive=false return 3 end local function right() return 4 end local function invoke() {code} end assert(invoke()==STOP) return result",context(),bindings(&names));
    for lua51 in [false, true] {
        assert_eq!(execute(&stopped, lua51), execute("return 9", lua51));
    }
}

#[test]
fn malformed_kernel_shapes_fail_before_emission() {
    let names = NativeNames::default();
    assert!(emit(
        &KernelKind::Binary(Binary::Add),
        &[],
        &[],
        Some("result"),
        &names
    )
    .is_err());
    assert!(emit(
        &KernelKind::WriteSlot(Storage::Cell),
        &["3".into()],
        &["1".into()],
        Some("result"),
        &names
    )
    .is_err());
}

#[test]
fn scalar_and_discarded_calls_avoid_pack_but_keep_effects_and_nil_first_result() {
    for results in [CallResults::Tuple, CallResults::One, CallResults::None] {
        let cases = [
            (KernelKind::CallFixed(0, results), vec!["callee"], vec![]),
            (
                KernelKind::CallTuple(results),
                vec!["callee", "arguments"],
                vec![],
            ),
            (
                KernelKind::MethodCall {
                    prepared: false,
                    results,
                },
                vec!["receiver", "arguments"],
                vec!["1"],
            ),
            (
                KernelKind::MethodCall {
                    prepared: true,
                    results,
                },
                vec!["prepared", "arguments"],
                vec![],
            ),
        ];
        for (kind, inputs, immediates) in cases {
            let names = NativeNames::default();
            let code = emit(
                &kind,
                &inputs.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                &immediates
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
                (results != CallResults::None).then_some("result"),
                &names,
            )
            .unwrap();
            let expected = if results == CallResults::Tuple {
                "assert(result.n==3 and result[1]==nil and result[2]==false and result[3]==7 and packs==1)"
            } else if results == CallResults::One {
                "assert(result==nil and packs==0)"
            } else {
                "assert(result==9 and packs==0)"
            };
            let source=format!("{} local packs=0 local original=ctx.pack ctx.pack=function(...) packs=packs+1 return original(...) end {} local calls=0 local function callee(...) calls=calls+1 return nil,false,7 end local receiver={{[1]=function(self,...) return callee(...) end}} local prepared={{receiver[1],receiver}} local arguments={{n=0}} local result=9 {code} {expected} assert(calls==1) return true",context(),bindings(&names));
            for lua51 in [false, true] {
                assert_eq!(execute(&source, lua51), execute("return true", lua51));
            }
        }
    }
}

#[test]
fn cleanup_revocation_prevents_customer_call_before_any_result_commit() {
    for results in [CallResults::Tuple, CallResults::One, CallResults::None] {
        let names = NativeNames {
            after_inputs: Some("alive=false".into()),
            ..Default::default()
        };
        let code = emit(
            &KernelKind::CallFixed(0, results),
            &["callee".into()],
            &[],
            (results != CallResults::None).then_some("result"),
            &names,
        )
        .unwrap();
        let source=format!("{} {} local calls=0 local result=9 local function callee() calls=calls+1 return 7 end local function run() {code} end assert(run()==STOP and calls==0 and result==9) return true",context(),bindings(&names));
        for lua51 in [false, true] {
            assert_eq!(execute(&source, lua51), execute("return true", lua51));
        }
    }
}

#[test]
fn twenty_four_call_arity_cases_match_native_on_all_five_actual_targets() {
    use crate::{
        cell_vm::{self, Family},
        onyx_vm::language::tests::execute,
    };
    let mut cases=vec![
        ("scalar_nil","local function f() return nil,false,7 end local n=f() return n".to_owned()),
        ("scalar_empty","local function f() end local n=f() return n".into()),
        ("ignored_effect","local n=0 local function f() n=n+1 return nil,false end f() f() return n".into()),
        ("return_prefix","local function f() return nil,false end return f(),true".into()),
        ("multiret","local function f() return nil,false,7,nil end return f()".into()),
        ("multiple_assignment","local function f() return nil,false,7 end local a,b,c=f() return a,b,c".into()),
        ("parenthesized","local function f() return nil,false end return (f())".into()),
        ("tuple_arguments","local function f() return 1,nil,false end local function g(...) return select('#',...),... end return g(f())".into()),
        ("constructor_expansion","local function f() return 1,nil,3 end local t={f()} return t[1],t[2],t[3]".into()),
        ("assignment_scalar","local function f() return 1,2 end local t={} t[1]=f() return t[1]".into()),
        ("method_one_none","local t={n=0} function t:f(v) self.n=self.n+v return nil,false end local n=t:f(3) t:f(4) return n,t.n".into()),
        ("method_lookup_order","local log={} local t=setmetatable({},{__index=function() log[#log+1]='lookup' return function(self,n) return n,nil end end}) local function arg() log[#log+1]='arg' return 3 end local n=t:f(arg()) t:f(arg()) return n,table.concat(log,',')".into()),
        ("callable_table","local n=0 local f=setmetatable({},{__call=function(_,v) n=n+v return nil,false end}) local x=f(3) f(4) return x,n".into()),
        ("result_alias","local t={} local function f() return t,nil end local n=f() return n==t".into()),
        ("vararg_scalar","local function f(...) return ... end local n=f(nil,7) return n".into()),
        ("none_error","local function f() error('OWNED',0) end local ok,value=pcall(function() f() end) return ok,value".into()),
        ("one_error_identity","local marker={} local function f() error(marker,0) end local ok,value=pcall(function() local n=f() return n end) return ok,value==marker".into()),
        ("one_yield","local function f() coroutine.yield('pause') return nil,false end local c=coroutine.create(function() local n=f() return n end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e".into()),
        ("none_yield","local n=0 local function f() coroutine.yield('pause') n=n+1 return 7 end local c=coroutine.create(function() f() return n end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e,n".into()),
        ("recursive_one","local function f(n) if n==0 then return nil,false end local value=f(n-1) return value end return f(3)".into()),
        ("callback_none","local n=0 local function f(callback) callback() return nil,false end local value=f(function() n=n+1 end) return value,n".into()),
        ("ignored_nil_arity","local n=0 local function f(...) n=select('#',...) return nil end f(1,nil,false,nil) return n".into()),
        ("method_returned_capture","local t={} function t:f(n) local x=n return function(v) x=x+v return x,nil end,nil end local f=t:f(3) local n=f(4) f(5) return n,f(0)".into()),
    ];
    let values = (1..=64)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    cases.push(("wide_one_none",format!("local function f(...) return select('#',...),nil,false end local n=f({values}) f({values}) return n")));
    assert_eq!(cases.len(), 24);
    for lua51 in [false, true] {
        for family in [
            Family::Mica,
            Family::Garnet,
            Family::Spinel,
            Family::Iolite,
            Family::Beryl,
        ] {
            for (index, (name, source)) in cases.iter().enumerate() {
                let generated = crate::cell_vm::iolite::tests::protected_with(
                    source,
                    lua51,
                    2000 + index as u64,
                    &|graph, seed| cell_vm::render(family, graph, seed).unwrap(),
                );
                assert_eq!(
                    execute(&generated, lua51),
                    execute(source, lua51),
                    "{family:?}/{lua51}/{name}"
                );
            }
        }
    }
}

#[test]
fn tuple_binding_kernels_keep_tuple_read_cell_allocation_and_commit_order() {
    for kind in [KernelKind::TupleWriteSlot(Storage::Local),KernelKind::TupleWriteSlot(Storage::Cell),KernelKind::TupleDeclareCell] {
        let mut names=NativeNames::default();names.after_inputs=Some("scratch[1]=nil".into());
        let emitted=emit(&kind,&["tuple".into()],&["1".into(),"3".into()],None,&names).unwrap();
        for stop in ["","T","A"] {
            let source=format!(r#"{}
local trace='' local scratch={{9}}
local function effect(name) assert(scratch[1]==nil) trace=trace..name if name=='{stop}' then alive=false end end
local tuple=setmetatable({{}},{{__index=function(_,i) assert(i==3) effect('T') return false end}})
local cell=setmetatable({{}},{{__newindex=function(t,k,v) effect('W') rawset(t,k,v) end}})
ctx.L=setmetatable({{}},{{__index=function() effect('L') return cell end,__newindex=function(t,k,v) effect('S') rawset(t,k,v) end}})
ctx.cell=function(value) effect('A') return {{value}} end
{} local function invoke() {emitted} end local stopped=invoke()==STOP
return trace,stopped,scratch[1],rawget(cell,1),rawget(ctx.L,1)~=nil
"#,context(),bindings(&names));
            let expected=match (kind,stop) {
                (_,"T")=>"return 'T',true,nil,nil,false",
                (KernelKind::TupleDeclareCell,"A")=>"return 'TA',true,nil,nil,false",
                (KernelKind::TupleDeclareCell,_)=>"return 'TAS',false,nil,nil,true",
                (KernelKind::TupleWriteSlot(Storage::Cell),_)=>"return 'TLW',false,nil,false,false",
                _=>"return 'TS',false,nil,nil,true",
            };
            for lua51 in [false,true] {
                assert_eq!(execute(&source,lua51),execute(expected,lua51),"{kind:?}/{stop}/{lua51}");
            }
        }
    }
}

#[test]
fn tuple_binding_kernels_keep_yields_errors_and_fresh_cells_before_commit() {
    let names=NativeNames::default();
    let emitted=emit(&KernelKind::TupleDeclareCell,&["tuple".into()],&["1".into(),"3".into()],None,&names).unwrap();
    for phase in ["tuple","cell"] {
        for revoke in [false,true] {
            let tuple_action=if phase=="tuple" {"coroutine.yield('pause')"} else {""};
            let cell_action=if phase=="cell" {"coroutine.yield('pause')"} else {""};
            let stop=if revoke {"alive=false"} else {""};
            for lua51 in [false,true] {
                // Use each native runtime's own metamethod suspension rules;
                // an unsupported yield must retain its native error.
                let source=format!("{} local tuple=setmetatable({{}},{{__index=function() {tuple_action} return nil end}}) ctx.cell=function(v) {cell_action} return {{v}} end {} local function invoke() {emitted} return 'done' end local co=coroutine.create(invoke) local a,b=coroutine.resume(co) if not a then assert(ctx.L[1]==nil and string.find(tostring(b),'yield',1,true)) return a,false,false,coroutine.status(co) end assert(a and b=='pause' and ctx.L[1]==nil) {stop} local c,d=coroutine.resume(co) return c,d==STOP,ctx.L[1]~=nil,coroutine.status(co)",context(),bindings(&names));
                let reference=source.replace(&emitted,"do local binding=tuple[3] if not ctx.check() then return STOP end local fresh=ctx.cell(binding) if not ctx.check() then return STOP end ctx.L[1]=fresh if not ctx.check() then return STOP end end");
                assert_eq!(execute(&source,lua51),execute(&reference,lua51),"{phase}/{revoke}/{lua51}");
            }
        }
    }
    let source=format!("{} local tuple=setmetatable({{}},{{__index=function() error('TUPLE_ERROR',0) end}}) {} local function invoke() {emitted} end local ok,value=pcall(invoke) return ok,value,ctx.L[1]",context(),bindings(&names));
    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return false,'TUPLE_ERROR',nil",lua51));}
    let source=format!("{} local tuple={{}} {} local function invoke() {emitted} end invoke() local first=ctx.L[1] invoke() return first~=ctx.L[1],next(first)==nil,next(ctx.L[1])==nil",context(),bindings(&names));
    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true,true,true",lua51));}
}
