use super::*;
#[path = "../storage_contract_tests.rs"]
mod contract;
fn target(graph: Graph, seed: u64) -> String {
    render(&lower(graph, seed).unwrap(), seed).unwrap()
}
fn compact_fixture()->(String,String,i64) {
    let ast=luaris_ast::parse("return 7").unwrap();
    let language::Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
    let plan=lower(graph,73).unwrap();
    let policy=crate::cell_vm::RenderPolicy {decoy_block_count:0,..Default::default()};
    let (driver,packets)=render_family(&[(&plan,73)],73,&policy).unwrap();
    let code=driver.split("R[1]==").nth(1).unwrap().chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap();
    (driver,packets[0].clone(),code)
}
#[test]
fn compact_caps_and_source_lines_round_trip_without_losing_permissions() {
    let (driver,packet,code)=compact_fixture();
    for line in [0,16383,16384,1_000_000,1_073_741_823] {for generation in [1,67_108_863] {
        let cap=Capability {address:1,generation,permission:Permission::Write};
        let row=terminal::record(code,line,line,Some(cap),7,&[1]).unwrap();
        assert_eq!(row.len(),if line<16384 {6}else{8});
        contract::terminal_record_case(&driver,&packet,crate::cell_vm::record::Layout::Rows,&row,None,1,line);
    }}
    assert!(terminal::record(code,usize::MAX,0,None,0,&[]).is_err());
}
#[test]
fn malformed_compact_caps_and_lines_fail_before_unauthorized_access() {
    let (driver,packet,code)=compact_fixture();
    for (row,error,calls) in [
        (vec![code,0,21,21,7,1],"SPINEL_LIFETIME",0),
        (vec![code,0,26,21,7,1],"SPINEL_CAPABILITY",0),
        (vec![code,0,6,21,7,1],"SPINEL_LIFETIME",0),
        (vec![code,0,22,22,7,1],"SPINEL_CAPABILITY",1),
        (vec![code,0,22,5,7,1],"SPINEL_CAPABILITY",1),
        (vec![code,-2,22,21,7,1],"SPINEL_PACKET",0),
        (vec![code,268435456,22,21,7,1],"SPINEL_PACKET",0),
        (vec![code,-1,22,21,7,-1,0,1],"SPINEL_PACKET",0),
        (vec![code,0,22,21,7],"SPINEL_RECORD",0),
    ] {contract::terminal_record_case(&driver,&packet,crate::cell_vm::record::Layout::Rows,&row,Some(error),calls,0);}
}
#[test]
fn large_generations_keep_the_general_capability_machine() {
    let source="return 7";
    for lua51 in [false,true] {
        let code=crate::cell_vm::iolite::tests::protected_with(source,lua51,73,&|graph,seed| {
            let mut plan=lower(graph,seed).unwrap();
            let cap=plan.blocks[0].instructions[0].destination.as_mut().unwrap();cap.generation=67_108_864;
            plan.blocks[0].control=Control::ReturnOne(cap.reading());
            assert!(!terminal::eligible(&plan));render(&plan,seed).unwrap()
        });
        assert_eq!(language::tests::execute(&code,lua51),language::tests::execute(source,lua51));
    }
}
#[test]
fn fifty_two_distinct_programs_execute_spinel_in_both_real_runtimes() {
    contract::corpus(&target);
}
#[test]
fn native_regions_continue_generalized_iteration_and_typed_calls() {
    contract::regions(&target);
}
#[test]
fn wide_180_value_calls_returns_and_native_iteration() {
    contract::wide(&target);
}
#[test]
fn leased_memory_parallel_joins_preserve_order_across_seeds() {
    contract::seeded_effects(&target);
}
#[test]
fn records_are_cleared_before_customer_calls_errors_and_yields() {
    contract::scratch(&target);
}
#[test]
fn revocation_during_calls_metamethods_and_yields_prevents_commit() {
    contract::revocation(&target);
}
#[test]
fn modified_authenticated_record_fails_before_customer_effect() {
    contract::tamper(&target);
}
#[test]
fn loop_count_does_not_grow_owned_machine_bank_count() {
    contract::allocations(&target);
}
#[test]
fn original_instruction_and_iterator_source_lines_survive() {
    contract::origins(&target);
}
#[test]
fn configured_lanes_intense_decoys_and_transition_challenges_execute() {
    contract::configured(
        &|g, s, p| render_configured(&lower(g, s).unwrap(), s, p).unwrap(),
        "SPINEL",
    );
}
#[test]
fn one_family_driver_serves_multiple_recursive_prototypes_and_contexts() {
    contract::shared_family(&|graphs| {
        let plans = graphs
            .into_iter()
            .map(|(g, s)| (lower(g, s).unwrap(), s))
            .collect::<Vec<_>>();
        let refs = plans.iter().map(|(p, s)| (p, *s)).collect::<Vec<_>>();
        render_family(&refs, 73, &Default::default()).unwrap()
    });
}
#[test]
fn valid_sealed_decoy_records_reach_real_poison_or_witness_handlers() {
    contract::decoy(
        &|g, s, p| {
            let plan = lower(g, s).unwrap();
            render_family(&[(&plan,s)],s,p).unwrap()
        },
        "SPINEL",
    );
}
#[test]
fn invalid_capability_rights_generations_and_loop_targets_fail_before_emission() {
    let graph = || {
        let a = luaris_ast::parse("local a=1 local b=2 return a+b").unwrap();
        let p = language::compile_block(a.nodes(), false).unwrap();
        let language::Body::Graph(g) = p.root.body else {
            panic!()
        };
        g
    };
    let mut p = lower(graph(), 7).unwrap();
    let i = p
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.instructions)
        .find(|i| !i.sources.is_empty())
        .unwrap();
    i.sources[0].permission = Permission::Write;
    assert!(render(&p, 7).is_err());
    let mut p = lower(graph(), 7).unwrap();
    let i = p
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.instructions)
        .find(|i| i.destination.is_some())
        .unwrap();
    i.destination.as_mut().unwrap().generation = 0;
    assert!(render(&p, 7).is_err());
    let mut p = lower(graph(), 7).unwrap();
    p.blocks[0].control = Control::Jump(Edge {
        target: Target::Block(BlockId(9999)),
        arguments: vec![],
        unwind: vec![],
    });
    assert!(render(&p, 7).is_err());
}

fn input_bank_plan(source: &str, lua51: bool, seed: u64) -> Plan {
    let ast=luaris_ast::parse(source).unwrap();
    let language::Body::Graph(graph)=language::compile_block(ast.nodes(),lua51).unwrap().root.body else {panic!("owned graph")};
    lower(graph,seed).unwrap()
}

fn restore_unused_input_bank(source: &str) -> String {
    source.replace("local bank={{},{},{},{},{},false,{},{},{},{},{},0}",
        "local bank={{},{},{},{},{},{},{},{},{},{},{},0}")
}

#[test]
fn narrow_input_bank_uses_the_complete_family_handler_union_at_32_and_33() {
    let narrow=input_bank_plan("return 7",true,73);
    for count in [31,32,33] {
        let source=format!("return {}",(1..=count).map(|n|n.to_string()).collect::<Vec<_>>().join(","));
        let plan=input_bank_plan(&source,true,73);
        let wide=plan.blocks.iter().flat_map(|block|&block.instructions).any(|i|i.kernel.kind.shape().0>32);
        // Pack includes its implicit tuple tail as one additional input.
        let inputs=plan.blocks.iter().flat_map(|block|&block.instructions).map(|i|i.kernel.kind.shape().0).max().unwrap();
        assert_eq!(inputs,count+1);
        assert_eq!(wide,count+1>32);
        let (driver,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
        assert_eq!(packets.len(),1);
        assert_eq!(driver.contains("local bank={{},{},{},{},{},false,{},{},{},{},{},0}"),!wide);
        assert_eq!(driver.contains("local bank={{},{},{},{},{},{},{},{},{},{},{},0}"),wide);
        for plans in [vec![(&narrow,7),(&plan,73)],vec![(&plan,73),(&narrow,7)]] {
            let (driver,packets)=render_family(&plans,73,&Default::default()).unwrap();
            assert_eq!(packets.len(),2);
            assert_eq!(driver.contains("local bank={{},{},{},{},{},false,{},{},{},{},{},0}"),!wide);
        }
        for lua51 in [false,true] {
            let generated=crate::cell_vm::iolite::tests::protected_with(&source,lua51,73,&target);
            assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute(&source,lua51));
        }
    }
}

#[test]
fn narrow_input_bank_keeps_calls_captures_metamethods_yields_and_iteration() {
    for lua51 in [false,true] {for source in [
        "local n=3 local function f(x) n=n+x return n,nil,false end return f(4)",
        "local t=setmetatable({},{__add=function(_,x) return x+7 end}) return t+3",
        "local function step() coroutine.yield(4,nil,false) return 7 end local co=coroutine.create(step) local a,b,h,f=coroutine.resume(co) local c,d=coroutine.resume(co) return a,b,h,f,c,d",
        "local n=0 for _,v in ipairs({2,3,5}) do n=n+v end return n",
    ] {
        let generated=crate::cell_vm::iolite::tests::protected_with(source,lua51,73,&|g,s|short_leaf_target(g,s,&Default::default(),false));
        assert!(generated.contains("local bank={{},{},{},{},{},false,{},{},{},{},{},0}"));
        let expected=language::tests::execute(source,lua51);
        assert_eq!(language::tests::execute(&generated,lua51),expected,"{lua51}/{source}");
        assert_eq!(language::tests::execute(&restore_unused_input_bank(&generated),lua51),expected);
    }}
}

#[test]
fn narrow_input_bank_removes_one_owned_constructor_per_activation_depth() {
    for lua51 in [false,true] {for source in [
        "return 7",
        "local n=0 for _,v in ipairs({2,3}) do n=n+v end return n",
    ] {
        let depth=validate(&input_bank_plan(source,lua51,73)).unwrap();
        let generated=crate::cell_vm::iolite::tests::protected_with(source,lua51,73,&|g,s|short_leaf_target(g,s,&Default::default(),false));
        let measure=|text:String| {
            let text=text.replace("local alive=true","local allocations=0 local alive=true")
                .replace("own=function(t) return t end","own=function(t) assert(type(t)=='table') allocations=allocations+1 return t end")
                .replace("local result=execute(ctx) if result==STOP then return 'VM_STOP' end return UN(result,1,result.n)",
                    "local result=execute(ctx) assert(result~=STOP) return allocations");
            let observed=language::tests::execute(&text,lua51);
            observed.strip_prefix("number\t").unwrap().split('\n').next().unwrap().parse::<usize>().unwrap()
        };
        assert_eq!(measure(restore_unused_input_bank(&generated))-measure(generated),depth);
    }}
}

#[test]
fn constructor_denial_at_parent_and_omitted_bank_never_owns_nil_or_republishes() {
    for lua51 in [false,true] {for mode in ["parent","omitted"] {for stop_at in [1,2] {
        let setup=r#"local owned={} local current,phase local denied=false local reached=0
local mode='$MODE$' local stopAt=$AT$ local alive=true
local function clear(t) for key in pairs(t) do t[key]=nil end end
local function check()
 if phase==mode and not denied then
  reached=reached+1
  if reached==stopAt then alive=false denied=true for _,t in ipairs(owned) do clear(t) end end
 end
 return alive
end"#.replace("$MODE$",mode).replace("$AT$",&stop_at.to_string());
        let own=r#"ctx.own=function(t)
 assert(type(t)=='table','owner received nil or a scalar')
 local saved=phase
 if t[12]==0 and t[6]==false then current=t phase='parent' end
 if not check() then clear(t) phase=saved return t end
 owned[#owned+1]=t
 if not check() then clear(t) end
 phase=saved
 if current and rawequal(t,current[5]) then phase='omitted' end
 return t
end
ctx.childFactory=function(id)"#;
        let generated=crate::cell_vm::iolite::tests::protected_with("__spinel_input_effect=true return 7",lua51,73,&target)
            .replace("local alive=true",&setup)
            .replace("check=function() return alive end","check=check")
            .replace("ctx.childFactory=function(id)",own)
            .replace("local result=execute(ctx) if result==STOP then return 'VM_STOP' end return UN(result,1,result.n)",
                "local ok,result=pcall(execute,ctx) assert(ok and result==STOP) assert(denied and reached==stopAt and not alive and env.__spinel_input_effect==nil) for _,t in ipairs(owned) do assert(next(t)==nil,'republished cleared bank') end return true");
        assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute("return true",lua51),"{lua51}/{mode}/{stop_at}");
    }}}
}

#[test]
fn narrow_constructor_survives_real_shared_healthy_guard_specialization() {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
    use luaris_ast::Transform;
    let source="local n=7 local function work(--[[!luaris:function:vm:spinel]]x) return n+x,nil,false end return work(3)";
    for lua51 in [false,true] {for revoked in [false,true] {
        let _scope=luaris_ast::source_map::Scope::enter(source);
        let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(source).unwrap());
        let vm=BytecodeVm::with_config(73,BytecodeVmConfig {
            implementation:VmImplementation::Opal,lua51,
            revocation_key:if revoked {"__spinel_constructor_stop".into()}else{String::new()},
            ..Default::default()
        });
        let output=luaris_ast::print(&vm.apply(ast));
        assert!(output.contains("local bank={{},{},{},{},{},false,{},{},{},{},{},0}"));
        assert!(luaris_ast::parse(&output).is_ok());
        assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(source,lua51));
    }}
}

#[test]
fn scalar_channel_shared_corpus_covers_fifty_two_programs() {
    crate::cell_vm::iolite::tests::scalar_shared_corpus(crate::bytecode_vm::VmImplementation::Spinel);
}
#[test]
fn scalar_channel_preserves_arity_identity_and_genuine_tuples() {
    crate::cell_vm::iolite::tests::scalar_shared_arity_and_identity(crate::bytecode_vm::VmImplementation::Spinel);
}
#[test]
fn scalar_channel_preserves_nested_iterator_returns_break_and_continue() {
    crate::cell_vm::iolite::tests::scalar_shared_nested_returns(crate::bytecode_vm::VmImplementation::Spinel);
}
#[test]
fn scalar_channel_preserves_yield_identity_reentry_and_error_objects() {
    crate::cell_vm::iolite::tests::scalar_shared_yield_reentry_and_errors(crate::bytecode_vm::VmImplementation::Spinel);
}
#[test]
fn scalar_channel_preserves_explicit_original_line_mapping() {
    crate::cell_vm::iolite::tests::scalar_shared_mapped_errors(crate::bytecode_vm::VmImplementation::Spinel);
}
#[test]
fn scalar_channel_avoids_result_pack_and_keeps_old_contexts_and_stop_data() {
    crate::cell_vm::iolite::tests::scalar_target_pack_fallback_and_stop_data(&target);
}
#[test]
fn scalar_channel_rejects_bad_modes_after_owner_gate() {
    crate::cell_vm::iolite::tests::scalar_target_bad_modes_and_denial(&target,"SPINEL_CONTROL");
}

#[test]
fn scalar_channel_keeps_manual_ir_empty_returns_packed() {
    crate::cell_vm::iolite::tests::scalar_target_manual_none_packed(&target);
}

fn short_leaf_family(plan:&Plan,seed:u64,policy:&crate::cell_vm::RenderPolicy,enabled:bool)->(String,Vec<String>) {
    let ast=luaris_ast::parse("local x=1 return x+2").unwrap();
    let language::Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
    let fallback=lower(graph,991).unwrap();assert!(!terminal::eligible(&fallback));
    let mut general=plan.clone();
    if !enabled && terminal::eligible(plan) { general.capacity=2; }
    let plan=if enabled {plan}else{&general};
    let (driver,mut packets)=render_family(&[(plan,seed),(&fallback,991)],seed,policy).unwrap();
    packets.truncate(1);
    (driver,packets)
}

#[test]
fn short_leaf_only_families_omit_general_banks_and_reject_a_false_packet_role() {
    let ast=luaris_ast::parse("return 7").unwrap();
    let language::Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
    let plan=lower(graph,73).unwrap();
    let policy=crate::cell_vm::RenderPolicy {decoy_block_count:2,poison_decoys:true,..Default::default()};
    let (driver,packets)=render_family(&[(&plan,73)],73,&policy).unwrap();
    assert!(!driver.contains("local banks={}"));assert!(driver.contains("SPINEL_POISON"));
    let prefix=packets[0].strip_suffix(",true}").unwrap();
    for lua51 in [false,true] {
        let good=crate::cell_vm::iolite::tests::protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packets[0]));
        assert_eq!(language::tests::execute(&good,lua51),language::tests::execute("return 7",lua51));
        let bad=crate::cell_vm::iolite::tests::protected_with("return 7",lua51,73,&|_,_|format!("({driver})({prefix},false}})"));
        let observed=language::tests::execute(&format!("local ok,value=pcall(function(...) {bad} end) return ok,value"),lua51);
        assert_eq!(observed,language::tests::execute("return false,'SPINEL_CONTROL'",lua51));
    }
}
fn short_leaf_target(graph:Graph,seed:u64,policy:&crate::cell_vm::RenderPolicy,enabled:bool)->String {
    let plan=lower(graph,seed).unwrap();
    let (driver,packets)=short_leaf_family(&plan,seed,policy,enabled);
    format!("({driver})({})",packets[0])
}

#[test]
fn short_leaf_owned_activation_authenticates_one_packet_without_eleven_tables() {
    contract::short_leaf_allocations(&short_leaf_target,11);
}
#[test]
fn short_leaf_owner_cutoffs_stop_and_clear_partial_rows() {
    contract::short_leaf_owner_cutoffs(&short_leaf_target);
}
#[test]
fn short_leaf_customer_identity_errors_yields_and_reentry_remain_native() {
    contract::short_leaf_customer_values_yield_reentry_and_errors(&short_leaf_target);
}
#[test]
fn short_leaf_proof_requires_one_live_write_lease_and_matching_read_permission() {
    let make=|| {
        let ast=luaris_ast::parse("return 7").unwrap();
        let language::Body::Graph(g)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
        lower(g,73).unwrap()
    };
    assert!(terminal::eligible(&make()));
    let mut plan=make();plan.capacity=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();let cap=plan.blocks[0].instructions[0].destination.unwrap().reading();plan.blocks[0].initial_retire.push(cap);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].destination.as_mut().unwrap().permission=Permission::Read;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].destination.as_mut().unwrap().generation=0;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].destination.as_mut().unwrap().address=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();let cap=plan.blocks[0].instructions[0].destination.unwrap().reading();plan.blocks[0].instructions[0].retire.push(cap);assert!(!terminal::eligible(&plan));
    let mut plan=make();let cap=plan.blocks[0].instructions[0].destination.unwrap().reading();plan.blocks[0].control=Control::ReturnTuple(cap);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].kernel.immediates.clear();assert!(!terminal::eligible(&plan));
}
#[test]
fn terminal_scratch_reuse_is_clean_bounded_and_excludes_suspended_or_failed_activations() {
    let (driver,packet,_)=compact_fixture();
    crate::cell_vm::iolite::tests::terminal_scratch_reuse(&driver,&packet);
}
