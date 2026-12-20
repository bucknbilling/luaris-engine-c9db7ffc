use super::*;
const MACHINE: &str = "GARNET";
include!("../physical_tests.rs");
use crate::{
    cell_vm::iolite::tests::protected_with,
    onyx_vm::language::{self, Body},
};
fn protected(source: &str, lua51: bool, seed: u64) -> String {
    protected_with(source, lua51, seed, &|g, s| {
        render(&lower(g, s).unwrap(), s).unwrap()
    })
}
#[test]
fn fifty_two_distinct_programs_execute_the_actual_garnet_machine_in_both_runtimes() {
    for lua51 in [false, true] {
        for (index, (name, source)) in language::tests::CASES.iter().enumerate() {
            assert_eq!(
                language::tests::execute(&protected(source, lua51, 0x31ca + index as u64), lua51),
                language::tests::execute(source, lua51),
                "{name}/{lua51}"
            );
        }
    }
}
#[test]
fn structured_iterations_preserve_nested_control_and_luau_continue() {
    let common=["local n=0 for k,v in ipairs({1,2,3}) do for i=1,3 do if i==2 then break end n=n+v end end return n",
 "for a in ipairs({1,2}) do for b in ipairs({3,4}) do if b==2 then return a,nil,false end end end",
 "local n=0 for a in ipairs({1,2,3}) do local i=0 repeat i=i+1 if i==2 then break end n=n+a until false end return n",
 "local log={} local obj=setmetatable({},{__index=function(_,k) log[#log+1]='lookup' return function(self,a) return a end end}) local function arg() log[#log+1]='arg' return 3 end local v=obj:run(arg()) return table.concat(log,','),v"];
    for lua51 in [false, true] {
        for source in common {
            assert_eq!(
                language::tests::execute(&protected(source, lua51, 17), lua51),
                language::tests::execute(source, lua51)
            );
        }
    }
    let source = "local n=0 for k,v in {2,3,4} do if k==2 then continue end n=n+v end return n";
    assert_eq!(
        language::tests::execute(&protected(source, false, 18), false),
        language::tests::execute(source, false)
    );
}
#[test]
fn decoder_words_are_cleared_before_customer_errors_calls_and_yields() {
    let source="local function run() local a=probe() coroutine.yield(a) return probe() end local c=coroutine.create(run) local ok,a=coroutine.resume(c) local ok2,b=coroutine.resume(c) local err=pcall(function() failprobe() end) return ok,a,ok2,b,err";
    for lua51 in [false, true] {
        let mut generated = protected(source, lua51, 37);
        generated = generated.replace("local code=R[1]", "env.words=R local code=R[1]");
        generated=generated.replace("local U={}\n","local function empty() assert(env.words.n==0) end env.probe=function() empty() return 7 end env.failprobe=function() empty() error('EXPECTED',0) end local U={}\n");
        assert_eq!(
            language::tests::execute(&generated, lua51),
            "boolean\ttrue\nnumber\t7\nboolean\ttrue\nnumber\t7\nboolean\tfalse\nN\t5\n"
        );
    }
}
#[test]
fn revocation_never_commits_call_or_metamethod_results() {
    for lua51 in [false, true] {
        for(source,injection)in [("local s=state s.after=kill() return 7","local state={} env.state=state env.kill=function() alive=false return 42 end"),("local s=state local n=s.trigger s.after=n return n","local state=setmetatable({},{__index=function() alive=false return 42 end}) env.state=state")]{let mut generated=protected(source,lua51,73);generated=generated.replace("local U={}\n",&format!("{injection}\nlocal U={{}}\n"));generated=generated.replace("return F[1](U)(...)","local result=F[1](U)(...) return result,rawget(state,'after')");assert_eq!(language::tests::execute(&generated,lua51),"string\tVM_STOP\nnil\tnil\nN\t2\n");}
    }
}
#[test]
fn wide_exact_tuples_do_not_exceed_lua_register_limits() {
    let values = (1..=180)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let vars = (1..=180)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let cases=[format!("local function f(...) return select('#',...),select(180,...) end return f({values})"),format!("local function f() return {values} end local t={{f()}} return #t,t[1],t[90],t[180]"),format!("local function iter(_,n) if n==nil then return {values} end end local n=0 for {vars} in iter,nil,nil do n=v180 end return n")];
    for lua51 in [false, true] {
        for source in &cases {
            assert_eq!(
                language::tests::execute(&protected(source, lua51, 71), lua51),
                language::tests::execute(source, lua51)
            );
        }
    }
}
#[test]
fn mapped_faults_preserve_instruction_and_iterator_header_origins() {
    for lua51 in [false, true] {
        for (source, line) in [
            ("local a=1\nlocal b=a+2\nreturn nil+b", 3),
            (
                "local a=1\nlocal b=a+2\nfor k,v in false do\n return k,v\nend",
                3,
            ),
        ] {
            let generated = protected(source, lua51, 73).replace(
                "local result=execute(ctx)",
                "local ok,result=pcall(execute,ctx) if not ok then return ctx.line end",
            );
            assert_eq!(
                language::tests::execute(&generated, lua51),
                format!("number\t{line}\nN\t1\n")
            );
        }
    }
}
#[test]
fn output_and_physical_liveness_are_seeded_and_not_a_semantic_stack() {
    let source = "local a,b=1,2 return (a+b)*(a-b)";
    let ast = luaris_ast::parse(source).unwrap();
    let compile = || match language::compile_block(ast.nodes(), false)
        .unwrap()
        .root
        .body
    {
        Body::Graph(g) => g,
        _ => panic!(),
    };
    let a = lower(compile(), 1).unwrap();
    assert!(a
        .blocks
        .iter()
        .flat_map(|b| &b.steps)
        .any(|s| matches!(s, Step::Move { .. } | Step::Alu { .. })));
    assert!(a
        .blocks
        .iter()
        .flat_map(|b| &b.steps)
        .any(|s| matches!(s, Step::Alu { .. })));
    let first = render(&a, 1).unwrap();
    assert_eq!(first, render(&lower(compile(), 1).unwrap(), 1).unwrap());
    assert_ne!(first, render(&lower(compile(), 2).unwrap(), 2).unwrap());
}

#[test]
fn parallel_move_programs_preserve_cycles_fanout_and_nil_without_carriers() {
    use std::collections::BTreeMap;
    let mut rng = crate::rng::Rng::new(1234);
    for n in 1..=24 {
        for trial in 0..100 {
            let pairs = (1..=n)
                .map(|destination| (Register(1 + rng.next() as usize % n), Register(destination)))
                .collect::<Vec<_>>();
            let old = (1..=n)
                .map(|i| (i, (i % 3 != 0).then_some((i * 17 + trial) as i64)))
                .collect::<BTreeMap<_, _>>();
            let temporary = Register(n + 1);
            let program =
                global::parallel(pairs.clone(), (1..=n).map(Register), temporary).unwrap();
            let mut registers = old.clone();
            for m in &program.moves {
                registers.insert(
                    m.destination.0,
                    registers.get(&m.source.0).copied().flatten(),
                );
            }
            for kill in &program.kills {
                registers.remove(&kill.0);
            }
            for (source, destination) in pairs {
                assert_eq!(
                    registers.get(&destination.0).copied().flatten(),
                    old[&source.0],
                    "{n}/{trial}"
                );
            }
            assert!(!registers.contains_key(&temporary.0));
        }
    }
    assert!(global::parallel(
        vec![(Register(1), Register(2)), (Register(3), Register(2))],
        [],
        Register(4)
    )
    .is_err());
    assert!(global::parallel(vec![(Register(4), Register(2))], [], Register(4)).is_err());
    let n = 10_000;
    let program = global::parallel(
        (1..=n)
            .map(|destination| (Register(destination % n + 1), Register(destination)))
            .collect(),
        [],
        Register(n + 1),
    )
    .unwrap();
    assert_eq!(program.moves.len(), n + 1);
    assert_eq!(program.kills, vec![Register(n + 1)]);
}

#[test]
fn actual_cfg_parallel_swap_preserves_nil_in_both_runtimes() {
    use language::{Block, ConstantId, Edge, Instruction, Operation, TupleId};
    let instruction = |id, operation| Instruction {
        result: Some(ValueId(id)),
        operation,
        source_line: 1,
    };
    let graph = Graph {
        entry: BlockId(0),
        value_count: 6,
        regions: vec![],
        blocks: vec![
            Block {
                parameters: vec![],
                instructions: vec![
                    instruction(0, Operation::Constant(ConstantId(1))),
                    instruction(1, Operation::Constant(ConstantId(2))),
                ],
                terminator: Terminator::Jump(Edge {
                    target: Target::Block(BlockId(1)),
                    arguments: vec![ValueId(1), ValueId(0)],
                    unwind: vec![],
                }),
                source_line: 1,
                region: None,
            },
            Block {
                parameters: vec![ValueId(2), ValueId(3)],
                instructions: vec![
                    instruction(4, Operation::EmptyTuple),
                    instruction(
                        5,
                        Operation::Pack {
                            fixed: vec![ValueId(2), ValueId(3)],
                            tail: TupleId(ValueId(4)),
                        },
                    ),
                ],
                terminator: Terminator::Return(ReturnValues::Tuple(TupleId(ValueId(5)))),
                source_line: 1,
                region: None,
            },
        ],
    };
    let plan = lower(graph, 73).unwrap();
    let Control::Jump(edge) = &plan.blocks[0].control else {
        panic!()
    };
    assert!(edge
        .program
        .moves
        .iter()
        .any(|m| m.destination == plan.temporary));
    let generated = render(&plan, 73).unwrap();
    let source=format!("local UN=unpack or table.unpack local function P(...) return {{n=select('#',...),...}} end local execute={generated} local ctx={{L={{}},U={{}},K=function(i) if i==2 then return 4 end end,varargs=P(),pack=P,unpack=UN,check=function() return true end,own=function(t) return t end,type=type,byte=string.byte,fail=error,STOP={{}}}} local result=execute(ctx) return result.n,result[1],result[2]");
    for lua51 in [false, true] {
        assert_eq!(
            language::tests::execute(&source, lua51),
            language::tests::execute("return 2,4,nil", lua51)
        );
    }
}

#[test]
fn sibling_native_loops_reuse_depth_windows_without_block_resets() {
    let source="local n=0 for k,v in ipairs({1,2}) do n=n+v end for k,v in ipairs({3,4}) do n=n+v end for k,v in ipairs({5,6}) do n=n+v end return n";
    let plan = lower(owned_graph(source), 73).unwrap();
    assert_eq!(plan.regions.len(), 3);
    assert_eq!(plan.window_sizes.len(), 2);
    let (driver, _) = render_family(&[(&plan, 73)], 73, &Default::default()).unwrap();
    assert!(driver.contains("GARNET_PARALLEL"));
    assert!(!driver.contains("argumentCount"));
    assert!(!driver.contains("for i=1,capacity do S[i]=nil"));
    assert!(!driver.contains("local S,A,X"));
    for lua51 in [false, true] {
        assert_eq!(
            language::tests::execute(&protected(source, lua51, 73), lua51),
            language::tests::execute(source, lua51)
        );
    }
}

#[test]
fn revocation_during_register_validation_stops_before_destination_commit() {
    for lua51 in [false, true] {
        // A single literal return now uses the terminal register path. Keep
        // this existing test on the generic bank/address-validation path.
        let generated = protected("local value=40 return value+2", lua51, 73);
        assert!(!generated.contains("GARNET_TERMINAL"), "generic validation fixture must stay generic");
        let marker = "local kind=__cv_T(address) if not __cv_G()";
        assert_eq!(generated.matches(marker).count(), 1);
        let generated = generated.replace(
            marker,
            "local kind=__cv_T(address) alive=false if not __cv_G()",
        );
        assert_eq!(
            language::tests::execute(&generated, lua51),
            "string\tVM_STOP\nN\t1\n"
        );
    }
}

#[test]
fn nested_iteration_escapes_and_reentrant_yields_preserve_window_state() {
    let portable=[
        "local function f(n) for k,v in ipairs({1,2,3}) do for j,w in ipairs({4,5}) do if j==2 then return n+v+w,nil,false end end end end return f(7)",
        "local n=0 for k,v in ipairs({1,2,3}) do for j,w in ipairs({4,5}) do if j==2 then break end n=n+v*w end if k==2 then break end end return n",
        "local function f(n) local s=0 for k,v in ipairs({n,n+1}) do coroutine.yield(v) s=s+v end return s,nil,false end local c=coroutine.create(function() return f(3) end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) local g,h,i,j=coroutine.resume(c) return a,b,d,e,g,h,i,j",
        "local function f(n) local s=0 for k,v in ipairs({n,n+1}) do if n>0 then s=s+f(n-1) end s=s+v end return s end return f(3)",
    ];
    for lua51 in [false, true] {
        for source in portable {
            for seed in [1, 73, 991] {
                assert_eq!(
                    language::tests::execute(&protected(source, lua51, seed), lua51),
                    language::tests::execute(source, lua51)
                );
            }
        }
    }
    let source="local n=0 for k,v in {1,2,3} do for j,w in {4,5} do if j==1 then continue end n=n+v*w end if k==2 then continue end n=n+1 end return n";
    assert_eq!(
        language::tests::execute(&protected(source, false, 73), false),
        language::tests::execute(source, false)
    );
}
#[test]
fn native_iteration_carries_nonempty_ssa_prefix_and_nil_without_argument_arrays() {
    use language::{Block, ConstantId, Edge, Instruction, Operation, TupleId};
    for mode in [0, 1, 2] {
        let instruction = |id, operation| Instruction {
            result: Some(ValueId(id)),
            operation,
            source_line: 1,
        };
        let mut body = vec![instruction(
            7,
            Operation::TupleGet {
                tuple: TupleId(ValueId(6)),
                index: 1,
            },
        )];
        if mode == 0 {
            body.push(instruction(
                8,
                Operation::Binary {
                    operator: language::Binary::Add,
                    left: ValueId(5),
                    right: ValueId(7),
                },
            ));
        }
        let graph = Graph {
            entry: BlockId(0),
            value_count: 10,
            regions: vec![IterRegion {
                arity: 1,
                entry: BlockId(0),
                body: BlockId(1),
                after: BlockId(2),
                parent: None,
            }],
            blocks: vec![
                Block {
                    parameters: vec![],
                    instructions: vec![
                        instruction(0, Operation::Constant(ConstantId(1))),
                        instruction(1, Operation::Constant(ConstantId(2))),
                        instruction(2, Operation::EmptyTuple),
                        instruction(
                            3,
                            Operation::Pack {
                                fixed: vec![ValueId(0)],
                                tail: TupleId(ValueId(2)),
                            },
                        ),
                    ],
                    terminator: Terminator::Iterate {
                        region: RegionId(0),
                        iterator: TupleId(ValueId(3)),
                        bindings: ValueId(4),
                        body: Edge {
                            target: Target::Block(BlockId(1)),
                            arguments: vec![ValueId(1), ValueId(4)],
                            unwind: vec![],
                        },
                        after: Edge {
                            target: Target::Block(BlockId(2)),
                            arguments: vec![ValueId(1)],
                            unwind: vec![],
                        },
                    },
                    source_line: 1,
                    region: None,
                },
                Block {
                    parameters: vec![ValueId(5), ValueId(6)],
                    instructions: body,
                    terminator: Terminator::Jump(Edge {
                        target: Target::Continue(RegionId(0)),
                        arguments: vec![ValueId(if mode == 0 { 8 } else { 5 })],
                        unwind: vec![],
                    }),
                    source_line: 2,
                    region: Some(RegionId(0)),
                },
                Block {
                    parameters: vec![ValueId(9)],
                    instructions: vec![],
                    terminator: Terminator::Return(ReturnValues::One(ValueId(9))),
                    source_line: 3,
                    region: None,
                },
            ],
        };
        let plan = lower(graph, 73).unwrap();
        assert_eq!(plan.loops[0].carries.len(), 1);
        let generated = render(&plan, 73).unwrap();
        let initial = match mode {
            0 => "10",
            1 => "nil",
            _ => "false",
        };
        let source=format!("local UN=unpack or table.unpack local function P(...) return {{n=select('#',...),...}} end local n=0 local function iterator() n=n+1 if n<=3 then return n end end local execute={generated} local ctx={{L={{}},U={{}},K=function(i) if i==1 then return iterator end return {initial} end,varargs=P(),pack=P,unpack=UN,check=function() return true end,own=function(t) return t end,type=type,byte=string.byte,fail=error,STOP={{}},iterate={{}}}} ctx.iterate[1]=function(t,line,callback) for value in UN(t,1,t.n) do local k,a,b=callback(value) if k~=nil then return k,a,b end end end local result=execute(ctx) return result.n,result[1]");
        let expected = match mode {
            0 => "return 1,16",
            1 => "return 1,nil",
            _ => "return 1,false",
        };
        for lua51 in [false, true] {
            assert_eq!(
                language::tests::execute(&source, lua51),
                language::tests::execute(expected, lua51)
            );
        }
    }
}


#[test]
fn scalar_channel_shared_corpus_covers_fifty_two_programs() {
    crate::cell_vm::iolite::tests::scalar_shared_corpus(crate::bytecode_vm::VmImplementation::Garnet);
}
#[test]
fn scalar_channel_preserves_arity_identity_and_genuine_tuples() {
    crate::cell_vm::iolite::tests::scalar_shared_arity_and_identity(crate::bytecode_vm::VmImplementation::Garnet);
}
#[test]
fn scalar_channel_preserves_nested_iterator_returns_break_and_continue() {
    crate::cell_vm::iolite::tests::scalar_shared_nested_returns(crate::bytecode_vm::VmImplementation::Garnet);
}
#[test]
fn scalar_channel_preserves_yield_identity_reentry_and_error_objects() {
    crate::cell_vm::iolite::tests::scalar_shared_yield_reentry_and_errors(crate::bytecode_vm::VmImplementation::Garnet);
}
#[test]
fn scalar_channel_preserves_explicit_original_line_mapping() {
    crate::cell_vm::iolite::tests::scalar_shared_mapped_errors(crate::bytecode_vm::VmImplementation::Garnet);
}
#[test]
fn scalar_channel_avoids_result_pack_and_keeps_old_contexts_and_stop_data() {
    crate::cell_vm::iolite::tests::scalar_target_pack_fallback_and_stop_data(
        &|g,s|render(&lower(g,s).unwrap(),s).unwrap());
}
#[test]
fn scalar_channel_rejects_bad_modes_after_owner_gate() {
    crate::cell_vm::iolite::tests::scalar_target_bad_modes_and_denial(
        &|g,s|render(&lower(g,s).unwrap(),s).unwrap(),"GARNET_RETURN");
}
#[test]
fn scalar_channel_leaves_valid_manual_no_value_ir_on_packed_abi() {
    crate::cell_vm::iolite::tests::scalar_target_manual_none_packed(
        &|g,s|render(&lower(g,s).unwrap(),s).unwrap());
}
#[test]
fn scalar_generic_bad_modes_cannot_be_normalized_as_legacy_zero() {
    use crate::cell_vm::iolite::tests::scalar_target_fixture;
    let sources=[
        "local n=0 for i=1,2 do n=n+i end if n==3 then return 7 end return",
        "local n=0 for i=1,2 do n=n+i end if n==3 then return nil end return 7",
    ];
    for lua51 in [false,true] {for source in sources {for mode in ["nil","0","false","{}","function() end"] {
        let setup=format!("local function bad() return {{n=1,[1]=7}},{mode} end ctx.one=bad");
        let output=scalar_target_fixture(source,lua51,&|g,s|render(&lower(g,s).unwrap(),s).unwrap(),&setup);
        assert!(output.contains("GARNET_FLOW"));
        let probe=format!("local ok,reason=pcall(function(...) {output}\nend) return ok,reason");
        assert_eq!(language::tests::execute(&probe,lua51),"boolean\tfalse\nstring\tGARNET_RETURN\nN\t2\n",
            "generic malformed mode/{lua51}/{mode}");
    }}}
}

#[test]
fn terminal_scratch_reuse_is_clean_bounded_and_excludes_suspended_or_failed_activations() {
    let plan=lower(owned_graph("return 7"),73).unwrap();
    let (driver,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    crate::cell_vm::iolite::tests::terminal_scratch_reuse(&driver,&packets[0]);
}
