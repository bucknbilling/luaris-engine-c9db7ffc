use super::*;

#[test]
fn captured_calls_keep_conservative_call_effects() {
    let effects=Operation::BoundCall { callee:CallBinding::Capture(CaptureId(0)),leading:None,arguments:vec![],results:CallResults::None }.effects();
    assert!(effects.allocates && effects.may_call && effects.may_raise && effects.may_yield && effects.writes);
}

fn instruction(result: usize, operation: Operation, line: usize) -> Instruction {
    Instruction {
        result: Some(ValueId(result)),
        operation,
        source_line: line,
    }
}
fn graph(instructions: Vec<Instruction>, values: usize) -> Graph {
    Graph {
        entry: BlockId(0),
        regions: vec![],
        value_count: values,
        blocks: vec![Block {
            parameters: vec![],
            instructions,
            terminator: Terminator::Return(ReturnValues::One(ValueId(values - 1))),
            source_line: 7,
            region: None,
        }],
    }
}
fn local(result: usize, slot: usize, line: usize) -> Instruction {
    instruction(
        result,
        Operation::ReadSlot {
            slot: SlotId(slot),
            storage: Storage::Local,
        },
        line,
    )
}
fn constant(result: usize, line: usize) -> Instruction {
    instruction(result, Operation::Constant(ConstantId(1)), line)
}

#[test]
fn table_writes_keep_sealed_constants_order_source_and_shared_values() {
    for (line,shared) in [(7,false),(8,false),(7,true)] {
        let mut write=instruction(0,Operation::SetIndex {table:ValueId(0),key:ValueId(1),value:ValueId(2)},7);write.result=None;
        let mut g=graph(vec![local(0,1,7),constant(1,7),instruction(2,Operation::Constant(ConstantId(2)),line),write],3);
        g.blocks[0].terminator=Terminator::Return(ReturnValues::One(ValueId(if shared{2}else{0})));
        specialize(&mut g,&["'PRIVATE_KEY'".into(),"'PRIVATE_VALUE'".into()],1,&[]).unwrap();
        if line==7 && !shared {
            assert_eq!(g.blocks[0].instructions.len(),2);
            assert!(matches!(g.blocks[0].instructions[1].operation,Operation::SetIndexFused {
                key:BinaryOperand::Constant(ConstantId(1)),value:BinaryOperand::Constant(ConstantId(2)),order:BinaryOrder::LeftFirst,..
            }));
        } else {assert_eq!(g.blocks[0].instructions.len(),4);assert!(matches!(g.blocks[0].instructions[3].operation,Operation::SetIndex {..}));}
    }
}

#[test]
fn captured_calls_consume_only_contiguous_single_use_constants_and_keep_wide_calls() {
    for count in [0,1,6,16,17] {for mismatch in [false,true] {
        let mut instructions=vec![instruction(0,Operation::ReadCapture(CaptureId(3)),if mismatch {8}else{7})];
        let constants=(0..count).map(|index|format!("'PRIVATE_ARGUMENT_{index}'")).collect::<Vec<_>>();
        for index in 0..count {instructions.push(instruction(index+1,Operation::Constant(ConstantId(index+1)),7));}
        instructions.push(instruction(count+1,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed((1..=count).map(ValueId).collect()),results:CallResults::One},7));
        let mut g=graph(instructions,count+2);specialize(&mut g,&constants,0,&[]).unwrap();
        if count<=16 && !mismatch {
            assert_eq!(g.blocks[0].instructions.len(),1);
            assert!(matches!(&g.blocks[0].instructions[0].operation,Operation::BoundCall {callee:CallBinding::Capture(CaptureId(3)),leading:None,arguments,results:CallResults::One} if arguments.len()==count));
        } else if count<=16 {
            assert_eq!(g.blocks[0].instructions.len(),2);
            assert!(matches!(g.blocks[0].instructions[1].operation,Operation::BoundCall {callee:CallBinding::Value(_),..}));
        } else {assert_eq!(g.blocks[0].instructions.len(),count+2);}
    }}
    let mut g=graph(vec![instruction(0,Operation::ReadCapture(CaptureId(1)),7),instruction(1,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed(vec![]),results:CallResults::One},7)],2);
    g.blocks[0].instructions.push(instruction(2,Operation::Unary {operator:Unary::Not,value:ValueId(0)},7));g.value_count=3;
    specialize(&mut g,&[],0,&[]).unwrap();assert_eq!(g.blocks[0].instructions.len(),3);
}

#[test]
fn captured_calls_keep_one_leading_local_cell_or_capture_and_reject_shared_reads() {
    for binding in [CallBinding::Slot(SlotId(1),Storage::Local),CallBinding::Slot(SlotId(1),Storage::Cell),CallBinding::Capture(CaptureId(4))] {
        for shared in [false,true] {
            let read=match binding {CallBinding::Slot(slot,storage)=>Operation::ReadSlot {slot,storage},CallBinding::Capture(capture)=>Operation::ReadCapture(capture),_=>unreachable!()};
            let mut g=graph(vec![instruction(0,Operation::ReadCapture(CaptureId(3)),7),instruction(1,read,7),constant(2,7),instruction(3,Operation::Constant(ConstantId(2)),7),
                instruction(4,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed(vec![ValueId(1),ValueId(2),ValueId(3)]),results:CallResults::One},7)],5);
            if shared {g.blocks[0].instructions.push(instruction(5,Operation::Unary {operator:Unary::Not,value:ValueId(1)},7));g.value_count=6;}
            specialize(&mut g,&["11".into(),"13".into()],1,&[SlotId(1)]).unwrap();
            if shared {
                assert_eq!(g.blocks[0].instructions.len(),4);
                assert!(matches!(g.blocks[0].instructions[2].operation,Operation::BoundCall {callee:CallBinding::Value(_),leading:Some(CallBinding::Value(_)),..}));
            }else {
                assert_eq!(g.blocks[0].instructions.len(),1);
                assert!(matches!(&g.blocks[0].instructions[0].operation,Operation::BoundCall {callee:CallBinding::Capture(CaptureId(3)),leading:Some(value),arguments,..} if *value==binding && arguments==&vec![ConstantId(1),ConstantId(2)]));
            }
        }
    }
}

#[test]
fn bound_calls_keep_local_cell_and_computed_callee_snapshots_and_existing_values() {
    for storage in [Storage::Local,Storage::Cell] {
        let mut g=graph(vec![instruction(0,Operation::ReadSlot {slot:SlotId(1),storage},7),constant(1,7),instruction(2,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed(vec![ValueId(1)]),results:CallResults::One},7)],3);
        specialize(&mut g,&["11".into()],1,&[SlotId(1)]).unwrap();
        assert_eq!(g.blocks[0].instructions.len(),1);
        assert!(matches!(g.blocks[0].instructions[0].operation,Operation::BoundCall {callee:CallBinding::Slot(SlotId(1),s),..} if s==storage));
    }
    // An indexing callee may invoke a metamethod. Keep it before the
    // argument's call, then fold only the later constant suffix.
    let mut g=graph(vec![instruction(2,Operation::Index {table:ValueId(0),key:ValueId(1)},7),
        instruction(3,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed(vec![]),results:CallResults::One},7),constant(4,7),
        instruction(5,Operation::Call {callee:ValueId(2),arguments:Arguments::Fixed(vec![ValueId(3),ValueId(4)]),results:CallResults::One},7)],6);
    g.blocks[0].parameters=vec![ValueId(0),ValueId(1)];
    specialize(&mut g,&["11".into()],0,&[]).unwrap();
    assert_eq!(g.blocks[0].instructions.len(),3);
    assert!(matches!(g.blocks[0].instructions[0].operation,Operation::Index {..}));
    assert!(matches!(g.blocks[0].instructions[1].operation,Operation::BoundCall {callee:CallBinding::Value(ValueId(0)),leading:None,..}));
    assert!(matches!(g.blocks[0].instructions[2].operation,Operation::BoundCall {callee:CallBinding::Value(_),leading:Some(CallBinding::Value(_)),..}));
    for count in [0,1] {
        let mut g=graph(vec![instruction(2,Operation::Call {callee:ValueId(0),arguments:Arguments::Fixed(if count==0 {vec![]}else{vec![ValueId(1)]}),results:CallResults::One},7)],3);
        g.blocks[0].parameters=vec![ValueId(0),ValueId(1)];
        specialize(&mut g,&[],0,&[]).unwrap();
        assert!(matches!(g.blocks[0].instructions[0].operation,Operation::BoundCall {callee:CallBinding::Value(ValueId(0)),..}));
        assert_eq!(g.blocks[0].instructions.len(),1);
    }
}

#[test]
fn captured_calls_keep_precomputed_shared_arguments_and_their_original_source_lines() {
    for shared in [false,true] {
        let mut g=graph(vec![instruction(0,Operation::ReadCapture(CaptureId(4)),5),instruction(1,Operation::ReadCapture(CaptureId(3)),7),constant(2,7),instruction(3,Operation::Constant(ConstantId(2)),7),
            instruction(4,Operation::Call {callee:ValueId(1),arguments:Arguments::Fixed(vec![ValueId(0),ValueId(2),ValueId(3)]),results:CallResults::One},7)],5);
        if shared {g.blocks[0].instructions.push(instruction(5,Operation::Unary {operator:Unary::Not,value:ValueId(0)},7));g.value_count=6;}
        specialize(&mut g,&["11".into(),"13".into()],0,&[]).unwrap();
        assert_eq!(g.blocks[0].instructions.len(),if shared{3}else{2});
        assert_eq!(g.blocks[0].instructions[0].source_line,5);
        assert!(matches!(g.blocks[0].instructions[0].operation,Operation::ReadCapture(CaptureId(4))));
        assert!(matches!(&g.blocks[0].instructions[1].operation,Operation::BoundCall {callee:CallBinding::Capture(CaptureId(3)),leading:Some(CallBinding::Value(ValueId(0))),arguments,..} if arguments==&vec![ConstantId(1),ConstantId(2)]));
    }
}
fn binary(result: usize, left: usize, right: usize, line: usize) -> Instruction {
    instruction(
        result,
        Operation::Binary {
            operator: Binary::Subtract,
            left: ValueId(left),
            right: ValueId(right),
        },
        line,
    )
}

#[test]
fn index_keys_stay_in_the_sealed_reader_and_keep_order_and_source_boundaries() {
    let key="'PRIVATE_INDEX_KEY'".to_owned();
    let lookup=||instruction(2,Operation::Binary {operator:Binary::Index,left:ValueId(0),right:ValueId(1)},7);
    let mut g=graph(vec![local(0,1,7),constant(1,7),lookup()],3);
    specialize(&mut g,&[key.clone()],1,&[]).unwrap();
    assert_eq!(g.blocks[0].instructions.len(),1);
    assert!(matches!(g.blocks[0].instructions[0].operation,Operation::BinaryFused {
        operator:Binary::Index,left:BinaryOperand::Local(SlotId(1)),
        right:BinaryOperand::Constant(ConstantId(1)),order:BinaryOrder::LeftFirst,
    }));
    for (line,cells) in [(8,vec![]),(7,vec![SlotId(1)])] {
        let mut g=graph(vec![local(0,1,line),constant(1,7),lookup()],3);
        specialize(&mut g,&[key.clone()],1,&cells).unwrap();
        assert!(matches!(g.blocks[0].instructions[0].operation,Operation::ReadSlot {..}));
        assert_eq!(g.blocks[0].instructions.len(),2);
    }
}

#[test]
fn constant_bindings_keep_writes_and_reject_shared_or_different_origin_values() {
    for storage in [None,Some(Storage::Local),Some(Storage::Cell)] {
        for (line,shared) in [(7,false),(8,false),(7,true)] {
            let write=match storage {
                Some(storage)=>Operation::WriteSlot {slot:SlotId(1),storage,value:ValueId(0)},
                None=>Operation::DeclareCell {slot:SlotId(1),value:ValueId(0)},
            };
            let mut g=graph(vec![constant(0,7),Instruction {result:None,operation:write,source_line:line}],1);
            g.blocks[0].terminator=Terminator::Return(if shared {ReturnValues::One(ValueId(0))}else{ReturnValues::None});
            specialize(&mut g,&["'binding-secret'".into()],1,&[]).unwrap();
            assert_eq!(g.blocks[0].instructions.len(),if line==7&&!shared {1}else{2});
            if line==7&&!shared {
                assert!(g.blocks[0].instructions[0].result.is_none());
                assert!(matches!(g.blocks[0].instructions[0].operation,Operation::ConstantWriteSlot {constant:ConstantId(1),..}|Operation::ConstantDeclareCell {constant:ConstantId(1),..}));
            }
        }
    }
}

#[test]
fn only_small_decimal_integer_spellings_enter_instruction_operands() {
    for (source,expected) in [("0",Some(0)),("7",Some(7)),("1000000000",Some(1_000_000_000)),("1000000001",None),("9007199254740993",None),("7.0",None),("1e2",None)] {
        let mut g=graph(vec![local(0,1,7),constant(1,7),binary(2,0,1,7)],3);
        specialize(&mut g,&[source.into()],1,&[]).unwrap();
        let Operation::BinaryFused {right,..}=g.blocks[0].instructions[0].operation else {panic!()};
        match expected {
            Some(value)=>assert_eq!(right,BinaryOperand::Integer(value)),
            None=>assert_eq!(right,BinaryOperand::Constant(ConstantId(1))),
        }
    }
}

#[test]
fn contiguous_single_use_sources_become_sealed_operands_and_values_compact() {
    let mut g = graph(vec![local(0, 1, 7), constant(1, 7), binary(2, 0, 1, 7)], 3);
    specialize(&mut g, &["7".into()], 1, &[]).unwrap();
    assert_eq!(g.value_count, 1);
    assert_eq!(g.blocks[0].instructions.len(), 1);
    assert!(matches!(
        g.blocks[0].instructions[0].operation,
        Operation::BinaryFused {
            left: BinaryOperand::Local(SlotId(1)),
            right: BinaryOperand::Integer(7),
            order: BinaryOrder::LeftFirst,
            ..
        }
    ));
    assert!(matches!(
        g.blocks[0].terminator,
        Terminator::Return(ReturnValues::One(ValueId(0)))
    ));
    let mut reversed = graph(vec![constant(0, 7), local(1, 1, 7), binary(2, 1, 0, 7)], 3);
    specialize(&mut reversed, &["7".into()], 1, &[]).unwrap();
    assert!(matches!(
        reversed.blocks[0].instructions[0].operation,
        Operation::BinaryFused {
            order: BinaryOrder::RightFirst,
            ..
        }
    ));
}

#[test]
fn shared_values_origins_effects_cells_and_non_numeric_constants_are_barriers() {
    let cases = vec![
        graph(vec![local(0, 1, 7), binary(1, 0, 0, 7)], 2),
        graph(vec![local(0, 1, 6), constant(1, 6), binary(2, 0, 1, 7)], 3),
        graph(
            vec![
                local(0, 1, 7),
                instruction(
                    1,
                    Operation::Call {
                        callee: ValueId(0),
                        arguments: Arguments::Fixed(vec![]),
                        results: CallResults::One,
                    },
                    7,
                ),
                binary(2, 0, 1, 7),
            ],
            3,
        ),
        graph(
            vec![
                instruction(
                    0,
                    Operation::ReadSlot {
                        slot: SlotId(1),
                        storage: Storage::Cell,
                    },
                    7,
                ),
                binary(1, 0, 0, 7),
            ],
            2,
        ),
    ];
    for mut g in cases {
        let len = g.blocks[0].instructions.len();
        specialize(&mut g, &["7".into()], 1, &[SlotId(1)]).unwrap();
        assert_eq!(g.blocks[0].instructions.len(), len);
        assert!(!g.blocks[0]
            .instructions
            .iter()
            .any(|i| matches!(i.operation, Operation::BinaryFused { .. })));
    }
    let mut g = graph(vec![local(0, 1, 7), constant(1, 7), binary(2, 0, 1, 7)], 3);
    specialize(&mut g, &["'7'".into()], 1, &[]).unwrap();
    assert_eq!(g.blocks[0].instructions.len(), 3);
    let mut g = graph(vec![constant(0, 7), local(1, 1, 7), binary(2, 0, 1, 7)], 3);
    specialize(&mut g, &["'7'".into()], 1, &[SlotId(1)]).unwrap();
    assert_eq!(g.blocks[0].instructions.len(), 3);
}

#[test]
fn malformed_operands_are_rejected_before_compaction() {
    let mut g = graph(vec![local(0, 1, 7), binary(1, 0, 9, 7)], 2);
    assert!(specialize(&mut g, &[], 1, &[])
        .unwrap_err()
        .reason
        .contains("out of bounds"));
    let mut g = graph(vec![constant(0, 7), local(1, 1, 7), binary(2, 1, 0, 7)], 3);
    assert!(specialize(&mut g, &[], 1, &[])
        .unwrap_err()
        .reason
        .contains("constant"));
}

#[test]
fn numeric_loop_fuses_transfers_without_merging_arithmetic_operations() {
    let ast = luaris_ast::parse(
        "local total=0 for i=1,3 do total=(total+i*7-i%11)%1000003 end return total",
    )
    .unwrap();
    let Body::Graph(g) = compile_block(ast.nodes(), false).unwrap().root.body else {
        panic!()
    };
    let operations = g
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .collect::<Vec<_>>();
    assert_eq!(
        operations
            .iter()
            .filter(|i| matches!(
                i.operation,
                Operation::Binary { .. } | Operation::BinaryFused { .. }
            ))
            .count(),
        5,
        "{g:#?}"
    );
    assert_eq!(
        operations
            .iter()
            .filter_map(|i| match i.operation {
                Operation::BinaryFused { left, right, .. } => Some(
                    usize::from(!matches!(left, BinaryOperand::Value(_)))
                        + usize::from(!matches!(right, BinaryOperand::Value(_)))
                ),
                _ => None,
            })
            .sum::<usize>(),
        4,
        "{g:#?}"
    );
    assert!(operations.iter().filter(|i|matches!(i.operation,Operation::ReadSlot {storage:Storage::Local,..})).any(|read|
        operations.iter().filter(|i|matches!(i.operation,Operation::BinaryFused {left:BinaryOperand::Value(value),..} if Some(value)==read.result)).count()==2
    ),"reuse the same induction-variable snapshot in both arithmetic operations");
    assert!(operations.iter().any(|i| matches!(
        i.operation,
        Operation::ReadSlot {
            storage: Storage::Local,
            ..
        }
    )));
}

fn tuple_binding_graph(storage: Option<Storage>, producer_line: usize, consumer_line: usize) -> Graph {
    let binding=match storage {
        Some(storage)=>Operation::WriteSlot { slot:SlotId(1),storage,value:ValueId(1) },
        None=>Operation::DeclareCell { slot:SlotId(1),value:ValueId(1) },
    };
    Graph { entry:BlockId(0),regions:vec![],value_count:2,blocks:vec![Block {
        parameters:vec![ValueId(0)],instructions:vec![
            instruction(1,Operation::TupleGet { tuple:TupleId(ValueId(0)),index:3 },producer_line),
            Instruction { result:None,operation:binding,source_line:consumer_line },
        ],terminator:Terminator::Return(ReturnValues::None),source_line:7,region:None,
    }] }
}

#[test]
fn adjacent_single_use_tuple_bindings_compact_without_losing_storage_or_index() {
    for storage in [Some(Storage::Local),Some(Storage::Cell),None] {
        let mut g=tuple_binding_graph(storage,7,7);
        specialize(&mut g,&[],1,&[SlotId(1)]).unwrap();
        assert_eq!(g.value_count,1);
        assert_eq!(g.blocks[0].instructions.len(),1);
        let instruction=&g.blocks[0].instructions[0];
        assert!(instruction.result.is_none());
        assert_eq!(instruction.source_line,7);
        match (&instruction.operation,storage) {
            (Operation::TupleWriteSlot { slot,storage:actual,tuple,index },Some(expected))=>{
                assert_eq!((*slot,*actual,*tuple,*index),(SlotId(1),expected,TupleId(ValueId(0)),3));
            },
            (Operation::TupleDeclareCell { slot,tuple,index },None)=>assert_eq!((*slot,*tuple,*index),(SlotId(1),TupleId(ValueId(0)),3)),
            _=>panic!("wrong fused binding"),
        }
    }
}

#[test]
fn tuple_binding_fusion_rejects_other_origins_shared_control_values_and_intervening_ops() {
    let mut cases=vec![tuple_binding_graph(Some(Storage::Local),6,7)];
    let mut returned=tuple_binding_graph(Some(Storage::Local),7,7);
    returned.blocks[0].terminator=Terminator::Return(ReturnValues::One(ValueId(1)));
    cases.push(returned);
    let mut carried=tuple_binding_graph(Some(Storage::Local),7,7);
    carried.blocks[0].terminator=Terminator::Jump(Edge { target:Target::Block(BlockId(0)),arguments:vec![ValueId(1)],unwind:vec![] });
    cases.push(carried);
    let mut intervening=tuple_binding_graph(Some(Storage::Local),7,7);
    intervening.value_count=3;
    intervening.blocks[0].instructions.insert(1,instruction(2,Operation::Nil,7));
    cases.push(intervening);
    for mut g in cases {
        let count=g.blocks[0].instructions.len();
        specialize(&mut g,&[],1,&[]).unwrap();
        assert_eq!(g.blocks[0].instructions.len(),count);
        assert!(g.blocks[0].instructions.iter().any(|i|matches!(i.operation,Operation::TupleGet { .. })));
    }
}

#[test]
fn tuple_bindings_match_native_across_five_machines_for_traces_cells_yields_and_nil_holes() {
    use crate::cell_vm::{self,Family};
    use crate::onyx_vm::language::tests::execute;
    let cases=[
        "local function f() return 7,nil,false end local a,b,c,d=f() return a,b,c,d",
        "local a,b=1,2 a,b=b,a return a,b",
        "local function f() return nil,3 end local a,b=f() local function read() return a,b end a,b=4,nil return read()",
        "local fs={} for k,v in ipairs({4,5,6}) do fs[k]=function() return k,v end end return fs[1](),fs[3]()",
        "local function f(n) if n==0 then return nil,false end local a,b=f(n-1) return (a or 0)+n,b end return f(4)",
        "local function f() coroutine.yield(7,nil,false) return 9,nil end local c=coroutine.create(f) local a,b,h,d=coroutine.resume(c) local e,f1,g=coroutine.resume(c) return a,b,h,d,e,f1,g",
        "local log={} local t=setmetatable({},{__index=function(_,k) log[#log+1]=k return function() return nil,false end end}) local a,b=t.x() return a,b,table.concat(log,',')",
        "local log={} local function f() log[#log+1]='call' error(17,0) end local ok,value=pcall(f) return ok,value,table.concat(log,',')",
    ];
    let config=crate::bytecode_vm::BytecodeVmConfig::default();
    for lua51 in [false,true] {
        for family in [Family::Mica,Family::Garnet,Family::Spinel,Family::Iolite,Family::Beryl] {
            for (index,source) in cases.iter().enumerate() {
                let output=crate::cell_vm::iolite::tests::protected_with(source,lua51,7300+index as u64,&|graph,seed|cell_vm::render_configured(family,graph,seed,&config).unwrap());
                assert_eq!(execute(&output,lua51),execute(source,lua51),"{family:?}/{lua51}/{index}");
            }
        }
    }
}
