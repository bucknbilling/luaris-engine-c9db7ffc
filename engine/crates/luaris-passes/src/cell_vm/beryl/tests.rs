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
fn compact_fifo_routes_and_source_lines_keep_both_queues() {
    let (driver,packet,code)=compact_fixture();
    for line in [0,16383,16384,1_000_000,1_073_741_823] {for route in [21,37] {
        let row=terminal::record(code,line,line,route,7,&[1]).unwrap();
        assert_eq!(row.len(),if line<16384 {5}else{7});
        contract::terminal_record_case(&driver,&packet,crate::cell_vm::record::Layout::Columns,&row,None,1,line);
    }}
    assert!(terminal::record(code,usize::MAX,0,21,0,&[]).is_err());
}
#[test]
fn malformed_compact_fifo_routes_and_lines_fail_closed() {
    let (driver,packet,code)=compact_fixture();
    for (row,error,calls) in [
        (vec![code,0,53,7,1],"BERYL_QUEUE",0),
        (vec![code,0,25,7,1],"BERYL_HOME",0),
        (vec![code,0,22,7,1],"BERYL_HOME",1),
        (vec![code,0,0,7,1],"BERYL_RECORD",0),
        (vec![code,0,64,7,1],"BERYL_RECORD",0),
        (vec![code,-2,21,7,1],"BERYL_RECORD",0),
        (vec![code,268435456,21,7,1],"BERYL_RECORD",0),
        (vec![code,-1,21,7,-1,0,1],"BERYL_RECORD",0),
        (vec![code,0,21,7],"BERYL_RECORD",0),
    ] {contract::terminal_record_case(&driver,&packet,crate::cell_vm::record::Layout::Columns,&row,Some(error),calls,0);}
}
#[test]
fn fifty_two_distinct_programs_execute_beryl_in_both_real_runtimes() {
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
fn fifo_and_parallel_joins_preserve_order_across_seeds() {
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
        "BERYL",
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
        "BERYL",
    );
}
#[test]
fn insufficient_fifo_capacity_and_invalid_home_or_target_fail_before_emission() {
    let graph = || {
        let a = luaris_ast::parse("local a=1 local b=2 return a+b").unwrap();
        let p = language::compile_block(a.nodes(), false).unwrap();
        let language::Body::Graph(g) = p.root.body else {
            panic!()
        };
        g
    };
    let mut p = lower(graph(), 7).unwrap();
    p.queue_capacity = [0, 0];
    assert!(render(&p, 7).is_err());
    let mut p = lower(graph(), 7).unwrap();
    let i = p
        .blocks
        .iter_mut()
        .flat_map(|b| &mut b.instructions)
        .find(|i| !i.enqueue.is_empty())
        .unwrap();
    i.enqueue[0].source = Home(p.homes + 1);
    assert!(render(&p, 7).is_err());
    let mut p = lower(graph(), 7).unwrap();
    p.blocks[0].control = Control::Jump(Edge {
        target: Target::Block(BlockId(9999)),
        arguments: vec![],
        unwind: vec![],
    });
    assert!(render(&p, 7).is_err());
}


// Observe real activation banks after initialization; no production hook is added.
fn observe_conditional_banks(output: String) -> String {
    let needle="bank[14]=first bank[15]=second banks[i]=bank end";
    assert_eq!(output.matches(needle).count(),1);
    output.replace(needle,"bank[14]=first bank[15]=second banks[i]=bank ctx.environment.__beryl_bank_probe(bank,operandLimit,#G) end")
}

#[test]
fn narrow_wide_and_iterating_packets_allocate_only_required_optional_banks() {
    use crate::onyx_vm::language::tests::execute;
    use crate::cell_vm::iolite::tests::protected_with;
    let args=(1..=180).map(|i|i.to_string()).collect::<Vec<_>>().join(",");
    let cases=[
        ("local x=3 return x+4".to_owned(),false,false),
        ("local n=0 for _,v in ipairs({2,3}) do n=n+v end return n".to_owned(),true,false),
        (format!("return select('#',{args})"),false,true),
        (format!("local n=0 for _,v in ipairs({{2,3}}) do n=n+select('#',{args})+v end return n"),true,true),
    ];
    for (source,iteration,wide) in cases {for lua51 in [false,true] {
        let generated=protected_with(&source,lua51,73,&|g,s|observe_conditional_banks(target(g,s)));
        let probe=format!(r#"env.__beryl_bank_probe=function(bank,limit,regions)
 assert(type(bank[6])==({iteration} and 'table' or 'boolean'))
 assert(type(bank[7])==({wide} and 'table' or 'boolean'))
 assert({iteration} or bank[6]==false) assert({wide} or bank[7]==false)
 assert((regions>0)=={iteration} and (limit>32)=={wide})
 assert(bank[12]==false and type(bank[13])=='number')
 for _,i in ipairs({{1,2,3,4,5,8,9,10,11,14,15}}) do assert(type(bank[i])=='table') end
end
local U={{}}
"#);
        assert_eq!(generated.matches("local U={}\n").count(),1);
        let generated=generated.replace("local U={}\n",&probe)
            .replace("own=function(t) return t end","own=function(t) assert(type(t)=='table') return t end");
        assert_eq!(execute(&generated,lua51),execute(&source,lua51),"iteration={iteration}/wide={wide}/lua51={lua51}");
    }}
}

#[test]
fn one_shared_driver_uses_each_packets_own_iteration_and_operand_bounds() {
    use crate::onyx_vm::language::tests::execute;
    use crate::cell_vm::iolite::tests::protected_with;
    use std::cell::{Cell,RefCell};
    let args=(1..=180).map(|i|i.to_string()).collect::<Vec<_>>().join(",");
    let source=format!("local function narrow(x) return x+1 end local function wide() return select('#',{args}) end local function iter() local n=0 for _,v in ipairs({{2,3}}) do n=n+v end return n end return narrow(4),wide(),iter()");
    for lua51 in [false,true] {
        let graphs=RefCell::new(Vec::new());
        let _=protected_with(&source,lua51,73,&|g,s| {graphs.borrow_mut().push((g,s));"function(ctx) return ctx.pack() end".into()});
        let plans=graphs.into_inner().into_iter().map(|(g,s)|(lower(g,s).unwrap(),s)).collect::<Vec<_>>();
        let refs=plans.iter().map(|(p,s)|(p,*s)).collect::<Vec<_>>();
        let (driver,packets)=render_family(&refs,73,&Default::default()).unwrap();
        assert_eq!(packets.len(),4);
        let driver=observe_conditional_banks(driver);
        let index=Cell::new(0usize);
        let generated=protected_with(&source,lua51,73,&|_,_| {let i=index.get();index.set(i+1);format!("__beryl_shared_execute[{}]",i+1)});
        assert_eq!(index.get(),packets.len());
        let probe=r#"env.__beryl_seen={}
env.__beryl_bank_probe=function(bank,limit,regions)
 assert((type(bank[6])=='table')==(regions>0))
 assert((type(bank[7])=='table')==(limit>32))
 assert(bank[6]~=nil and bank[7]~=nil and bank[12]==false)
 local mask=(bank[6]~=false and 1 or 0)+(bank[7]~=false and 2 or 0)
 env.__beryl_seen[mask]=true
end
local U={}
"#;
        assert_eq!(generated.matches("local U={}\n").count(),1);
        let generated=generated.replace("local U={}\n",probe)
            .replace("own=function(t) return t end","own=function(t) assert(type(t)=='table') return t end")
            .replace("return F[1](U)(...)","local result=P(F[1](U)(...)) assert(env.__beryl_seen[0] and env.__beryl_seen[1] and env.__beryl_seen[2]) return UN(result,1,result.n)");
        let instances=packets.iter().map(|p|format!("__beryl_shared_driver({p})")).collect::<Vec<_>>().join(",");
        let script=format!("local __beryl_shared_driver={driver}\nlocal __beryl_shared_execute={{{instances}}}\n{generated}");
        assert_eq!(execute(&script,lua51),execute(&source,lua51));
    }
}

#[test]
fn omitted_banks_keep_both_real_own_guard_checkpoints_and_never_own_false() {
    use crate::onyx_vm::language::tests::execute;
    use crate::cell_vm::iolite::tests::protected_with;
    // banks and bank consume four checks; the first five required slots use ten.
    for stop in [15,16,17,18] {for lua51 in [false,true] {
        let generated=protected_with("return 7",lua51,73,&|g,s|short_leaf_target(g,s,&Default::default(),false))
            .replace("local ctx={","local ctx\nctx={")
            .replace("check=function() return alive end",r#"check=function()
 __beryl_checks=__beryl_checks+1 if __beryl_checks==__beryl_stop_at then error(__beryl_marker,0) end return alive
end"#)
            .replace("own=function(t) return t end",r#"own=function(t)
 assert(type(t)=='table')
 if not ctx.check() then for k in pairs(t) do t[k]=nil end return t end
 __beryl_owned[t]=true
 if not ctx.check() then __beryl_owned[t]=nil for k in pairs(t) do t[k]=nil end end
 return t
end"#)
            .replace("return F[1](U)(...)","local ok,reason=pcall(F[1](U),...) assert(not ok and rawequal(reason,__beryl_marker) and __beryl_checks==__beryl_stop_at) return true");
        let script=format!("local __beryl_checks=0 local __beryl_stop_at={stop} local __beryl_marker={{}} local __beryl_owned={{}}\n{generated}");
        assert_eq!(execute(&script,lua51),execute("return true",lua51),"stop={stop}/lua51={lua51}");
    }}
}

#[test]
fn optional_banks_preserve_reentrant_wide_calls_and_suspended_iteration() {
    use crate::onyx_vm::language::tests::execute;
    use crate::cell_vm::iolite::tests::protected_with;
    let args=(1..=180).map(|i|i.to_string()).collect::<Vec<_>>().join(",");
    let cases=[
        format!("local again local object=setmetatable({{}},{{__add=function() return again(5) end}}) again=function(x) if x==5 then return select('#',{args}) end return x+object end return again(3),again(4)"),
        "local function f() local n=0 for _,v in ipairs({2,3}) do coroutine.yield(v,nil,false) n=n+v end return n end local co=coroutine.create(f) local a,b,c,d=coroutine.resume(co) local e,f,g,h=coroutine.resume(co) local i,j=coroutine.resume(co) return a,b,c,d,e,f,g,h,i,j".to_owned(),
    ];
    for source in cases {for lua51 in [false,true] {
        let generated=protected_with(&source,lua51,73,&|g,s|observe_conditional_banks(target(g,s)))
            .replace("local U={}\n",r#"env.__beryl_bank_probe=function(bank,limit,regions)
 assert((type(bank[6])=='table')==(regions>0))
 assert((type(bank[7])=='table')==(limit>32))
 assert(bank[6]~=nil and bank[7]~=nil and bank[12]==false)
end
local U={}
"#)
            .replace("own=function(t) return t end","own=function(t) assert(type(t)=='table') return t end");
        assert_eq!(execute(&generated,lua51),execute(&source,lua51),"lua51={lua51}");
    }}
}


#[test]
fn optional_and_parent_bank_owner_denial_purges_quietly_before_publication_or_customer_code() {
    use crate::onyx_vm::language::tests::execute;
    use crate::cell_vm::iolite::tests::protected_with;
    // Outer list, parent bank, and both checks for omitted X/I banks.
    for stop in [1,2,3,4,15,16,17,18] {for lua51 in [false,true] {
        let generated=protected_with("__beryl_customer_committed=true return 7",lua51,73,&target)
            .replace("local ctx={","local ctx\nctx={")
            .replace("local banks={} __cv_O(banks)","local banks={} ctx.environment.__beryl_published=banks __cv_O(banks)")
            .replace("__cv_O(bank)\n -- Omitted","ctx.environment.__beryl_current_bank=bank __cv_O(bank)\n -- Omitted")
            .replace("check=function() return alive end",r#"check=function()
 __beryl_checks=__beryl_checks+1
 if alive and __beryl_checks==__beryl_stop_at then
  alive=false
  for t in pairs(__beryl_owned) do for k in pairs(t) do t[k]=nil end __beryl_owned[t]=nil end
 end
 return alive
end"#)
            .replace("own=function(t) return t end",r#"own=function(t)
 assert(type(t)=='table')
 if not ctx.check() then for k in pairs(t) do t[k]=nil end return t end
 __beryl_owned[t]=true
 if not ctx.check() then __beryl_owned[t]=nil for k in pairs(t) do t[k]=nil end end
 return t
end"#)
            .replace("return F[1](U)(...)",r#"local result=F[1](U)(...)
assert(result=='VM_STOP' and not alive and __beryl_checks>=__beryl_stop_at)
assert(type(env.__beryl_published)=='table' and next(env.__beryl_published)==nil)
assert(type(env.__beryl_current_bank)=='table' and next(env.__beryl_current_bank)==nil)
assert(env.__beryl_customer_committed==nil)
for t in pairs(__beryl_owned) do assert(next(t)==nil) end
return true"#);
        let script=format!("local __beryl_checks=0 local __beryl_stop_at={stop} local __beryl_owned={{}}\n{generated}");
        assert_eq!(execute(&script,lua51),execute("return true",lua51),"stop={stop}/lua51={lua51}");
    }}
}


#[test]
fn optional_bank_checks_parse_and_execute_after_real_owner_guard_specialization() {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
    use crate::onyx_vm::language::tests::execute;
    use luaris_ast::Transform;
    let source="local total=7 return function(x) total=total+x return total,nil,false end";
    let driver="local a,b,c=work(2) local d,e,f=work(3) return a,b,c,d,e,f";
    for lua51 in [false,true] {
        let text=source.to_owned();
        let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
            let _origins=luaris_ast::source_map::Scope::enter(&text);
            let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
            let vm=BytecodeVm::with_config(73,BytecodeVmConfig {
                implementation:VmImplementation::Beryl,lua51,
                revocation_key:"__beryl_optional_guard_test".into(),..Default::default()
            });
            luaris_ast::print(&vm.apply(ast))
        }).unwrap().join().unwrap();
        assert!(luaris_ast::parse(&output).is_ok());
        let actual=format!("local work=(function(...)\n{output}\nend)()\n{driver}");
        let native=format!("local work=(function(...)\n{source}\nend)()\n{driver}");
        assert_eq!(execute(&actual,lua51),execute(&native,lua51),"lua51={lua51}");
    }
}

#[test]
fn scalar_channel_shared_corpus_covers_fifty_two_programs() {
    crate::cell_vm::iolite::tests::scalar_shared_corpus(crate::bytecode_vm::VmImplementation::Beryl);
}
#[test]
fn scalar_channel_preserves_arity_identity_and_genuine_tuples() {
    crate::cell_vm::iolite::tests::scalar_shared_arity_and_identity(crate::bytecode_vm::VmImplementation::Beryl);
}
#[test]
fn scalar_channel_preserves_nested_iterator_returns_break_and_continue() {
    crate::cell_vm::iolite::tests::scalar_shared_nested_returns(crate::bytecode_vm::VmImplementation::Beryl);
}
#[test]
fn scalar_channel_preserves_yield_identity_reentry_and_error_objects() {
    crate::cell_vm::iolite::tests::scalar_shared_yield_reentry_and_errors(crate::bytecode_vm::VmImplementation::Beryl);
}
#[test]
fn scalar_channel_preserves_explicit_original_line_mapping() {
    crate::cell_vm::iolite::tests::scalar_shared_mapped_errors(crate::bytecode_vm::VmImplementation::Beryl);
}
#[test]
fn scalar_channel_avoids_result_pack_and_keeps_old_contexts_and_stop_data() {
    crate::cell_vm::iolite::tests::scalar_target_pack_fallback_and_stop_data(&target);
}
#[test]
fn scalar_channel_rejects_bad_modes_after_owner_gate() {
    crate::cell_vm::iolite::tests::scalar_target_bad_modes_and_denial(&target,"BERYL_CONTROL");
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
    if !enabled && terminal::eligible(plan) { general.homes=2; }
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
    assert!(!driver.contains("local banks={}"));assert!(driver.contains("BERYL_POISON"));
    let prefix=packets[0].strip_suffix(",true}").unwrap();
    for lua51 in [false,true] {
        let good=crate::cell_vm::iolite::tests::protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packets[0]));
        assert_eq!(language::tests::execute(&good,lua51),language::tests::execute("return 7",lua51));
        let bad=crate::cell_vm::iolite::tests::protected_with("return 7",lua51,73,&|_,_|format!("({driver})({prefix},false}})"));
        let observed=language::tests::execute(&format!("local ok,value=pcall(function(...) {bad} end) return ok,value"),lua51);
        assert_eq!(observed,language::tests::execute("return false,'BERYL_CONTROL'",lua51));
    }
}
fn short_leaf_target(graph:Graph,seed:u64,policy:&crate::cell_vm::RenderPolicy,enabled:bool)->String {
    let plan=lower(graph,seed).unwrap();
    let (driver,packets)=short_leaf_family(&plan,seed,policy,enabled);
    format!("({driver})({})",packets[0])
}

#[test]
fn short_leaf_owned_activation_authenticates_one_packet_without_fourteen_tables() {
    contract::short_leaf_allocations(&short_leaf_target,14);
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
fn short_leaf_proof_requires_one_fifo_spill_home_and_both_rings_bounded_to_one() {
    let make=|| {
        let ast=luaris_ast::parse("return 7").unwrap();
        let language::Body::Graph(g)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
        lower(g,73).unwrap()
    };
    assert!(terminal::eligible(&make()));
    let mut plan=make();plan.homes=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.queue_capacity[0]=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].queue_capacity[1]=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].initial_retire.push(Home(1));assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].spill=None;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].consume.push(Queue::First);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].enqueue.push(Enqueue{queue:Queue::Second,source:Home(1)});assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].instructions[0].retire.push(Home(1));assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].control=Control::ReturnTuple(Home(1));assert!(!terminal::eligible(&plan));
}
#[test]
fn terminal_scratch_reuse_is_clean_bounded_and_excludes_suspended_or_failed_activations() {
    let (driver,packet,_)=compact_fixture();
    crate::cell_vm::iolite::tests::terminal_scratch_reuse(&driver,&packet);
}
