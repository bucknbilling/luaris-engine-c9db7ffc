use super::*;

fn instruction(result: Option<usize>, operation: Operation) -> Instruction {
    Instruction {
        result: result.map(ValueId),
        operation,
        source_line: 7,
    }
}
fn graph(instructions: Vec<Instruction>, values: usize, returned: usize) -> Graph {
    Graph {
        entry: BlockId(0),
        regions: vec![],
        value_count: values,
        blocks: vec![Block {
            parameters: vec![],
            instructions,
            terminator: Terminator::Return(ReturnValues::One(ValueId(returned))),
            source_line: 7,
            region: None,
        }],
    }
}
fn read(result: usize, slot: usize) -> Instruction {
    instruction(
        Some(result),
        Operation::ReadSlot {
            slot: SlotId(slot),
            storage: Storage::Local,
        },
    )
}
fn write(slot: usize, value: usize) -> Instruction {
    instruction(
        None,
        Operation::WriteSlot {
            slot: SlotId(slot),
            storage: Storage::Local,
            value: ValueId(value),
        },
    )
}

#[test]
fn aliases_preserve_writes_and_snapshot_identity() {
    let mut g = graph(
        vec![
            instruction(Some(0), Operation::Nil),
            write(1, 0),
            read(1, 1),
            write(2, 1),
            read(2, 2),
        ],
        3,
        2,
    );
    forward(&mut g, &[]).unwrap();
    assert_eq!(g.value_count, 1);
    assert_eq!(g.blocks[0].instructions.len(), 3);
    assert!(matches!(
        g.blocks[0].terminator,
        Terminator::Return(ReturnValues::One(ValueId(0)))
    ));
    assert!(g.blocks[0].instructions[1..].iter().all(|i| matches!(
        i.operation,
        Operation::WriteSlot {
            value: ValueId(0),
            ..
        }
    )));
}

#[test]
fn calls_preserve_uncaptured_bindings_but_slot_writes_and_blocks_invalidate() {
    for operation in [
        Operation::Constant(ConstantId(1)),
        Operation::ReadGlobal(ConstantId(1)),
        Operation::ReadCapture(CaptureId(1)),
        Operation::NewTable(0),
        Operation::Closure(ChildId(1)),
    ] {
        let mut g = graph(
            vec![instruction(Some(0), Operation::Nil), write(1, 0),
                 instruction(Some(1), operation), read(2, 1)],
            3, 2,
        );
        forward(&mut g, &[]).unwrap();
        assert_eq!(g.blocks[0].instructions.len(), 3);
        assert!(matches!(g.blocks[0].terminator,
            Terminator::Return(ReturnValues::One(ValueId(0)))));
    }
    for operation in [
        Operation::ForPrepare(SlotId(1)),
        Operation::ForCheck(SlotId(1)),
        Operation::ForAdvance(SlotId(1)),
        Operation::TupleWriteSlot {
            slot: SlotId(1), storage: Storage::Local,
            tuple: TupleId(ValueId(0)), index: 1,
        },
    ] {
        let mut g = graph(
            vec![
                instruction(Some(0), Operation::Nil),
                write(1, 0),
                instruction(Some(1), operation),
                read(2, 1),
            ],
            3,
            2,
        );
        forward(&mut g, &[]).unwrap();
        assert!(matches!(
            g.blocks[0].instructions.last().unwrap().operation,
            Operation::ReadSlot { .. }
        ));
    }
    let mut g = graph(
        vec![
            instruction(Some(0), Operation::Nil),
            write(1, 0),
            read(1, 1),
        ],
        2,
        1,
    );
    forward(&mut g, &[SlotId(1)]).unwrap();
    assert_eq!(g.blocks[0].instructions.len(), 3);
    let second = Block {
        parameters: vec![],
        instructions: vec![read(1, 1)],
        terminator: Terminator::Return(ReturnValues::One(ValueId(1))),
        source_line: 8,
        region: None,
    };
    let mut g = graph(
        vec![instruction(Some(0), Operation::Nil), write(1, 0)],
        2,
        0,
    );
    g.blocks[0].terminator = Terminator::Jump(Edge {
        target: Target::Block(BlockId(1)),
        arguments: vec![],
        unwind: vec![],
    });
    g.blocks.push(second);
    forward(&mut g, &[]).unwrap();
    assert_eq!(g.blocks[1].instructions.len(), 1);
}

#[test]
fn five_machines_preserve_aliases_calls_captures_and_suspension() {
    use crate::cell_vm::iolite::tests::protected_with;
    use crate::cell_vm::{self, Family};
    use crate::onyx_vm::language::tests::execute;
    let cases=[
        "local x=7 local y=x local z=y return z,nil,false",
        "local x={} local y=x y.n=19 return x==y,x.n",
        "local t={} function t:go(x) return math.floor(x)+1 end return t:go(6.5),string.len('method-key'),nil,false",
        "local x=1 local y=x local function change() x=9 end change() return x,y",
        "local n=0 local function value() n=n+1 return n end local x=value() local y=x local z=value() return x,y,z,n",
        "local x=1 local c=coroutine.create(function() local y=x coroutine.yield(y) x=9 return x end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e,x",
        "local x={n=1} local function mutate(t) t.n=9 end mutate(x) return x.n",
        "local function f() coroutine.yield(3) return 4 end local c=coroutine.create(function() local x=7 local y=f() return x,y end) local a,b=coroutine.resume(c) local d,e,f=coroutine.resume(c) return a,b,d,e,f",
        "local x=1 local y=x x,y=8,9 return x,y",
        "local total=0 for i=1,7 do total=(total+177)*3-19 end return total",
        "local total=0 local function f(x) return x end for i=1,7 do total=total+177+f(177)+1.25 end return total",
    ];
    for family in [
        Family::Mica,
        Family::Garnet,
        Family::Spinel,
        Family::Iolite,
        Family::Beryl,
    ] {
        for source in cases {
            for seed in [73, 334462] {
                for lua51 in [false, true] {
                    let protected = protected_with(source, lua51, seed, &|graph, seed| {
                        cell_vm::render(family, graph, seed).unwrap()
                    });
                    assert_eq!(
                        execute(&protected, lua51),
                        execute(source, lua51),
                        "{family:?}/{seed}/{lua51}"
                    );
                }
            }
        }
    }
}

#[test]
fn integer_loop_operands_fuse_without_activation_hoists() {
    let ast=luaris_ast::parse("local total=0 for i=1,9 do total=total+177 end return total").unwrap();
    let program=compile_block(ast.nodes(),false).unwrap();
    let Body::Graph(graph)=program.root.body else {panic!("expected typed graph")};
    assert!(!program.root.constants.iter().any(|literal|literal=="177"));
    assert!(graph.blocks.iter().flat_map(|block|&block.instructions).any(|i|matches!(i.operation,
        Operation::BinaryFused {left:BinaryOperand::Integer(177),..}
        | Operation::BinaryFused {right:BinaryOperand::Integer(177),..})));
    let source="local total=0 for i=1,9 do total=total+177 print(177) end return total";
    let ast=luaris_ast::parse(source).unwrap();
    let program=compile_block(ast.nodes(),false).unwrap();
    assert!(program.root.constants.iter().any(|literal|literal=="177"));
}
