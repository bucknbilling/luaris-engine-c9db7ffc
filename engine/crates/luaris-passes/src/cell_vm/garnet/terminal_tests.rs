//! Terminal-record semantics and failure boundaries; native execution is the oracle.
use super::*;
use super::super::global::RegisterBlock;
use crate::cell_vm::iolite::tests::protected_with;
use crate::onyx_vm::language::{self, Binary, BinaryOperandKind, BinaryOrder, Body, Storage};

fn plan(kind:KernelKind,immediates:Vec<i64>)->Plan {
    Plan {entry:BlockId(0),blocks:vec![RegisterBlock {
        steps:vec![Step::Primitive {kind,inputs:vec![],immediates,destination:Some(Register(1)),source_line:23}],
        control:Control::ReturnOne(Register(1)),source_line:11,region:None,window:0,
    }],regions:vec![],loops:vec![],window_sizes:vec![1],capacity:2,window_capacity:1,temporary:Register(2)}
}
fn binary()->Plan {
    plan(KernelKind::BinaryFused {operator:Binary::Add,left:BinaryOperandKind::Local,
        right:BinaryOperandKind::Constant,order:BinaryOrder::LeftFirst},vec![1,1])
}
fn plain(source:&str,lua51:bool,seed:u64,policy:&RenderPolicy)->String {
    protected_with(source,lua51,seed,&|mut graph,seed| {
        language::specialize_recipes(&mut graph,&mut language::RecipeBudget::default()).unwrap();
        render_configured(&super::super::lower(graph,seed).unwrap(),seed,policy).unwrap()
    })
}
fn harness(p:&Plan,policy:&RenderPolicy,setup:&str,finish:&str)->String {
    let expression=render_configured(p,73,policy).unwrap();
    assert_eq!(expression.matches("local R=spare or {} spare=nil __cv_O(R)").count(),1);
    // Observability exists only in this owned test copy, not the product ABI.
    let expression=expression.replace("local R=spare or {} spare=nil __cv_O(R)",
        "local R=spare or {} spare=nil ctx.__terminal_words=R if ctx.__zero_words then R.n=0 end __cv_O(R)");
    format!(r#"local execute={expression}
local owned={{}} local alive=true local key=17 local STOP={{}}
local function purge() for i=1,#owned do for k in pairs(owned[i]) do owned[i][k]=nil end end end
local function own(value) if not alive or key~=17 then return value end owned[#owned+1]=value return value end
local function pack(...) return own({{n=select('#',...),...}}) end
local constants={{7}} local ctx
ctx={{L={{4}},U={{{{9}}}},K=function(i) return constants[i] end,varargs={{n=0}},pack=pack,
 unpack=unpack or table.unpack,check=function() return alive and key==17 end,own=own,
 number=tonumber,type=type,floor=math.floor,interpolate=string.format,fail=error,
 cell=function(value) return own({{value}}) end,STOP=STOP,environment={{}},byte=string.byte,line=1,iterate={{}}}}
local function empty() assert(next(ctx.__terminal_words)==nil) end
{setup}
{finish}
"#)
}
fn yes(source:&str) {
    for lua51 in [false,true] {
        assert_eq!(language::tests::execute(source,lua51),language::tests::execute("return true",lua51));
    }
}

#[test]
fn terminal_proof_accepts_only_one_producing_zero_input_register_window() {
    assert!(terminal_kernel(&binary()).is_some());
    let rejected:[fn(&mut Plan);12]=[
        |p|p.entry=BlockId(1),|p|p.capacity=3,|p|p.temporary=Register(1),
        |p|p.window_capacity=2,|p|p.window_sizes=vec![2],|p|p.blocks[0].window=1,
        |p|p.blocks[0].region=Some(RegionId(0)),|p|p.blocks[0].control=Control::ReturnNone,
        |p|p.blocks[0].control=Control::ReturnOne(Register(2)),
        |p|p.blocks[0].steps.push(Step::Kill(Register(1))),
        |p|if let Step::Primitive{inputs,..}=&mut p.blocks[0].steps[0]{inputs.push(Register(1));},
        |p|if let Step::Primitive{destination,..}=&mut p.blocks[0].steps[0]{*destination=None;},
    ];
    for reject in rejected {let mut p=binary();reject(&mut p);assert!(terminal_kernel(&p).is_none());}
    for p in [plan(KernelKind::CallFixed(0,language::CallResults::One),vec![]),
        plan(KernelKind::Closure,vec![1]),plan(KernelKind::EmptyTuple,vec![]),
        plan(KernelKind::Varargs,vec![]),plan(KernelKind::WriteSlot(Storage::Local),vec![1])] {
        assert!(terminal_kernel(&p).is_none());
    }
}

#[test]
fn terminal_packet_and_driver_have_one_window_instruction_and_no_generic_banks() {
    let p=binary();let (driver,packets)=render_family(&[(&p,73)],73,&RenderPolicy::default()).unwrap();
    assert!(packets[0].ends_with(",1}"));assert!(driver.contains("GARNET_TERMINAL"));
    assert!(!driver.contains("local S,I,R,C,W,expected,gates="));
    assert!(driver.contains("registerLive=true"));assert!(driver.contains("local value=registerValue"));
    assert!(driver.contains("registerValue=nil registerLive=false"));
    assert_eq!(driver.matches("fetch(ctx,terminal,R,104729)").count(),1);
    // K remains a separate actual constant-reader call inside the native block.
    assert!(driver.contains("__cv_K("));
}

#[test]
fn terminal_source_cases_and_generic_exclusions_match_both_native_runtimes() {
    let sources=[
        "local function f(x) return x+1 end return f(7)",
        "local n=7 local function f(x) return ((x+n)*3-2)%11 end return f(7)",
        "local function f(x) return x-1 end return f(7)",
        "local function f(x) return x*3 end return f(7)",
        "local function f(x) return x/2 end return f(7)",
        "local function f(x) return x%3 end return f(7)",
        "local function f(x) return x^2 end return f(7)",
        "local function f(x) return x==3 end return f(7)",
        "local function f(x) return x~=3 end return f(7)",
        "local function f(x) return x<3 end return f(7)",
        "local function f(x) return x<=3 end return f(7)",
        "local function f(x) return x>3 end return f(7)",
        "local function f(x) return x>=3 end return f(7)",
        "local function f(x) return nil end return f(7)",
        "local function f(x) return false end return f(7)",
        "local function f(x) return {} end local t=f(7) t.x=17 return t.x",
        "local n=7 local function f() return n end n=11 return f()",
        "local function f() return missing_global end return f()",
        "local function f(x) return (x+1)*(x-2) end return f(7)",
        "local function f(x) return -((x+1)*2) end return f(7)",
        // Ineligible shapes must execute the existing generic machine correctly.
        "local function f(x) if x then return 1 else return 2 end end return f(false)",
        "local function f(x) local y=x+1 return y+2 end return f(7)",
        "local function f(x) return x,nil,false end return f(7)",
        "local function f(x) return math.max(x,7) end return f(3)",
        "local function f(x) local n=0 for i=1,x do n=n+i end return n end return f(3)",
        "local function f(x) local function g() return x end return g() end return f(7)",
        "local function f(x) return x+1 end local o=setmetatable({},{__add=function() coroutine.yield('META') return 7 end}) local c=coroutine.create(function() return f(o) end) local ok,a=coroutine.resume(c) if not ok then assert(type(a)=='string' and string.find(a,'yield across',1,true)) return false,'NO_META_YIELD' end local ok2,b=coroutine.resume(c) return ok,a,ok2,b",
        "local f f=function(x) return x+1 end local o=setmetatable({},{__add=function() return f(5) end}) return f(o)",
        "local function f(x) return x+1 end local o=setmetatable({},{__add=function() error('EXPECTED',0) end}) local ok,err=pcall(function() return f(o) end) assert(not ok and err=='EXPECTED') return ok,err",
    ];
    for lua51 in [false,true] {for (index,source) in sources.iter().enumerate(){
        assert_eq!(language::tests::execute(&plain(source,lua51,7300+index as u64,&RenderPolicy::default()),lua51),language::tests::execute(source,lua51),"{index}/{lua51}");
    }}
}

#[test]
fn terminal_eight_policy_combinations_preserve_actual_lanes_and_records() {
    for (intense_structure,state_chaining,decoy_block_count,poison_decoys,dispatch_lanes) in [
        (false,false,0,false,1),(false,true,2,false,2),(false,true,2,true,3),(true,false,2,false,4),
        (true,true,2,true,4),(true,true,0,false,1),(false,false,3,true,4),(true,false,1,true,2)] {
        let policy=RenderPolicy{intense_structure,state_chaining,decoy_block_count,poison_decoys,dispatch_lanes};
        yes(&harness(&binary(),&policy,"","local t=execute(ctx) empty() return t.n==1 and t[1]==11"));
    }
}

#[test]
fn actual_marked_multiline_leaf_selects_terminal_and_preserves_error_origin() {
    use full_moon::visitors::VisitorMut;
    use std::cell::Cell;
    struct KeepOwnedLines;
    impl VisitorMut for KeepOwnedLines {
        fn visit_function_body(&mut self,body:full_moon::ast::FunctionBody)->full_moon::ast::FunctionBody {
            crate::function_profiles::annotate_error_handling(body,true)
        }
    }
    let source="local function leaf(x)\n return x+1\nend\nreturn leaf(nil)";
    for lua51 in [false,true] {
        let _scope=luaris_ast::source_map::Scope::enter(source);
        // Lua51 child functions deliberately default their source lines to0.
        // Explicitly select the existing line-enabled policy for this owned test.
        let marked=KeepOwnedLines.visit_ast(luaris_ast::source_map::mark_original(
            luaris_ast::parse(source).unwrap()));
        let program=language::compile_block(marked.nodes(),lua51).unwrap();
        let terminal_count=Cell::new(0usize);
        let generic_count=Cell::new(0usize);
        // Compile once, preserving the same origin scope and independent ctxs.
        let generated=crate::cell_vm::iolite::tests::harness_with(program,73,&|mut graph,seed| {
            language::specialize_recipes(&mut graph,&mut language::RecipeBudget::default()).unwrap();
            let lowered=super::super::lower(graph,seed).unwrap();
            if let Some((_,_,operation_line,header_line))=terminal_kernel(&lowered) {
                assert_eq!(operation_line,2,"actual leaf operation origin/{lua51}");
                assert_eq!(header_line,2,"actual leaf return origin/{lua51}");
                terminal_count.set(terminal_count.get()+1);
            }else{
                generic_count.set(generic_count.get()+1);
            }
            render_configured(&lowered,seed,&RenderPolicy::default()).unwrap()
        }).replace("local result=execute(ctx)",
            "local ok,result=pcall(execute,ctx) if not ok then assert(type(result)=='string' and string.find(result,'arithmetic',1,true),tostring(result)) return 'SOURCE_ERROR',ctx.line end");
        assert_eq!(terminal_count.get(),1,"actual leaf must select terminal/{lua51}");
        assert_eq!(generic_count.get(),1,"calling root must remain generic/{lua51}");
        assert_eq!(language::tests::execute(&generated,lua51),
            language::tests::execute("return 'SOURCE_ERROR',2",lua51),
            "explicit line-enabled leaf error/{lua51}");
    }
}

#[test]
fn terminal_missing_zero_or_inaccurate_length_wipes_the_partial_prefix() {
    let (template,_)=render_family(&[(&binary(),73)],73,&Default::default()).unwrap();
    let start=template.find("local function wipe_terminal(row)").unwrap();
    let stop=template[start..].find("return function(packet)").unwrap()+start;
    let wipe=template[start..stop].replace("wipe_terminal","wipe");
    for n in ["nil","0","2","5"] {yes(&format!("{wipe}\nlocal r={{11,22,33}} r.n={n} wipe(r) return next(r)==nil"));}
}

#[test]
fn terminal_bootstrap_and_cached_denial_clear_words_without_relying_on_purge() {
    for cached in [false,true] {for zero in [false,true] {for purge_on_denial in [false,true] {
        let setup=format!(r#"ctx.__zero_words={zero}
local active=false local tripped=false
local oldByte,oldType=ctx.byte,ctx.type
local function denied() if active and #ctx.__terminal_words>=3 then tripped=true key=0 if {purge_on_denial} then purge() end end end
if {cached} then ctx.type=function(v) denied() return oldType(v) end
else ctx.byte=function(...) denied() return oldByte(...) end end
if {cached} then assert(execute(ctx)[1]==7) end active=true"#);
        yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),&setup,
            "local t=execute(ctx) empty() return tripped and t==STOP"));
    }}}
}

#[test]
fn terminal_own_and_pack_denial_stop_without_resurrection() {
    for setup in [
        "local original=ctx.own ctx.own=function(t) key=0 return original(t) end",
        "ctx.pack=function(...) key=0 return pack(...) end",
        "ctx.pack=function(...) purge() key=0 return pack(...) end",
    ] {yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),setup,
        "local t=execute(ctx) empty() return t==STOP"));}
}

#[test]
fn terminal_return_type_hook_revocation_stops_before_arity_or_return() {
    for purge_on_denial in [false,true] {
        let setup=format!("local hit=false local original=ctx.type ctx.type=function(value) if type(value)=='table' and rawget(value,'n')==1 then empty() assert(ctx.line==11) hit=true key=0 if {purge_on_denial} then purge() end end return original(value) end");
        yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),&setup,
            "local result=execute(ctx) empty() return hit and result==STOP"));
    }
}

#[test]
fn terminal_k_effects_happen_after_scratch_wipe_and_before_register_commit() {
    for setup in [
        "ctx.K=function(i) empty() key=0 return 7 end",
        "ctx.K=function(i) empty() purge() key=0 return 7 end",
    ] {yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),setup,
        "local t=execute(ctx) empty() return t==STOP"));}
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),
        "ctx.K=function(i) empty() error('EXPECTED_K_ERROR',0) end",
        "local ok,err=pcall(execute,ctx) empty() return not ok and err=='EXPECTED_K_ERROR' and ctx.line==23"));
}

#[test]
fn terminal_ordinary_k_yield_and_same_function_reentry_have_fresh_register_state() {
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),
        "ctx.K=function(i) empty() coroutine.yield('PAUSE') empty() return 7 end",
        "local c=coroutine.create(function() return execute(ctx) end) local ok,msg=coroutine.resume(c) assert(ok and msg=='PAUSE') local ok2,t=coroutine.resume(c) empty() return ok2 and t.n==1 and t[1]==7"));
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),
        "local depth=0 ctx.K=function(i) empty() if depth==0 then depth=1 local nested={} for k,v in pairs(ctx) do nested[k]=v end nested.K=function() return 3 end local t=execute(nested) assert(t.n==1 and t[1]==3 and nested.__terminal_words~=ctx.__terminal_words) depth=0 end return 7 end",
        "local t=execute(ctx) empty() return t.n==1 and t[1]==7"));
}

#[test]
fn terminal_owner_change_while_suspended_prevents_commit() {
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),
        "ctx.K=function(i) empty() coroutine.yield('PAUSE') return 7 end",
        "local c=coroutine.create(function() return execute(ctx) end) local ok,msg=coroutine.resume(c) assert(ok and msg=='PAUSE') key=0 local ok2,t=coroutine.resume(c) empty() return ok2 and t==STOP"));
}

#[test]
fn terminal_metamethod_result_is_guarded_and_customer_tables_are_not_owned() {
    yes(&harness(&binary(),&RenderPolicy::default(),
        "ctx.L[1]=setmetatable({},{__add=function() empty() key=0 return {} end})",
        "local t=execute(ctx) empty() return t==STOP"));
    yes(&harness(&plan(KernelKind::NewTable,vec![0]),&RenderPolicy::default(),"",
        "local t=execute(ctx) local value=t[1] for i=1,#owned do assert(owned[i]~=value) end value.keep=17 purge() return value.keep==17"));
}

#[test]
fn terminal_nil_false_live_capture_environment_and_return_header_are_preserved() {
    for value in ["nil","false"] {
        yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),&format!("ctx.K=function() return {value} end"),
            &format!("local t=execute(ctx) empty() return t.n==1 and t[1]=={value}")));
    }
    yes(&harness(&plan(KernelKind::ReadCapture,vec![1]),&RenderPolicy::default(),"",
        "local a=execute(ctx) ctx.U[1][1]=17 local b=execute(ctx) return a[1]==9 and b[1]==17"));
    yes(&harness(&plan(KernelKind::ReadGlobal,vec![1]),&RenderPolicy::default(),
        "ctx.K=function() empty() return 'VALUE' end ctx.environment.VALUE=9",
        "local a=execute(ctx) ctx.environment.VALUE=17 local b=execute(ctx) return a[1]==9 and b[1]==17"));
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),
        "ctx.pack=function(...) empty() assert(ctx.line==11) error('EXPECTED_PACK_ERROR',0) end",
        "local ok,err=pcall(execute,ctx) empty() return not ok and err=='EXPECTED_PACK_ERROR' and ctx.line==11"));
}

#[test]
fn terminal_schema_window_register_and_unknown_code_faults_fail_closed() {
    for (index,value) in [(1,"-1"),(2,"266306"),(2,"266369"),(2,"270401"),(2,"528449"),(2,"17043521"),(2,"134484033"),(2,"-1"),(2,"1073741824"),(2,"'bad'"),(2,"setmetatable({},{__mod=function() error('CUSTOMER_EFFECT',0) end})"),(6,"-1"),(7,"-1")] {
        let source=harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),"ctx.calls=0 ctx.K=function() ctx.calls=ctx.calls+1 return 7 end",
            "local ok,err=pcall(execute,ctx) empty() return not ok and ctx.calls==0 and err~='CUSTOMER_EFFECT'");
        let needle="if R.n<7";assert_eq!(source.matches(needle).count(),1);
        yes(&source.replacen(needle,&format!("R[{index}]={value} {needle}"),1));
    }
    for changed in ["windowCount=1", "invokedCount=1", "registerLive=true"] {
        let source=harness(&binary(),&RenderPolicy::default(),"","local ok=pcall(execute,ctx) empty() return not ok");
        let needle="if windowCount~=0 or invokedCount~=0 or registerLive then";
        yes(&source.replacen(needle,&format!("{changed} {needle}"),1));
    }
}

#[test]
fn terminal_role_is_unique_seeded_reproducible_and_generic_groups_stay_unselected() {
    for seed in 1..=32 {
        let p=binary();let a=render_family(&[(&p,seed)],seed,&RenderPolicy::default()).unwrap();
        assert_eq!(a,render_family(&[(&p,seed)],seed,&RenderPolicy::default()).unwrap());
        let after=a.0.split("local terminal_role=").nth(1).unwrap();
        let role=after.chars().take_while(char::is_ascii_digit).collect::<String>();
        assert!(!role.is_empty());assert!(!a.0.contains(&format!("code=={role} then")));
        let ast=luaris_ast::parse("local n=0 for i=1,3 do n=n+i end return n").unwrap();
        let Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
        let generic=super::super::lower(graph,seed).unwrap();
        let pair=render_family(&[(&generic,seed)],seed,&RenderPolicy::default()).unwrap();
        assert!(!pair.0.contains("GARNET_TERMINAL"));assert!(!pair.0.contains("local terminal=packet[10]"));
        // Full pre/post immutable-CLI generic byte identity remains a separate
        // integration gate; this structural check does not pretend to prove it.
    }
}

#[test]
fn terminal_decoys_are_actual_sealed_handlers_in_every_lane_configuration() {
    for intense_structure in [false,true] {for poison_decoys in [false,true] {for dispatch_lanes in 1..=4 {
        let policy=RenderPolicy{intense_structure,poison_decoys,dispatch_lanes,decoy_block_count:2,..Default::default()};
        let source=harness(&plan(KernelKind::Constant,vec![1]),&policy,
            "local calls=0 ctx.K=function() calls=calls+1 return 7 end",
            &format!("local ok,err=pcall(execute,ctx) empty() return not ok and calls==0 and err=='{}'",if poison_decoys{"GARNET_POISON"}else{"GARNET_DECOY"}));
        assert_eq!(source.matches("local terminal=packet[10]").count(),1);
        yes(&source.replacen("local terminal=packet[10]","local terminal=2",1));
    }}}
}

#[test]
fn terminal_chain_check_is_configured_and_repeated_fetches_keep_authentication_active() {
    for state_chaining in [false,true] {
        let policy=RenderPolicy{state_chaining,intense_structure:true,..Default::default()};
        let source=harness(&plan(KernelKind::Constant,vec![1]),&policy,"",
            if state_chaining{"local ok=pcall(execute,ctx) empty() return not ok"}
            else{"local t=execute(ctx) empty() return t.n==1 and t[1]==7"});
        yes(&source.replacen("if R.n<7","R[5]=R[5]+1 if R.n<7",1));
    }
    let source=harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy{intense_structure:true,..Default::default()},
        "ctx.fetches=0","for i=1,50 do local t=execute(ctx) empty() assert(t.n==1 and t[1]==7) end return ctx.fetches==50");
    yes(&source.replacen("if not fetch(ctx,terminal,R,104729)","ctx.fetches=ctx.fetches+1 if not fetch(ctx,terminal,R,104729)",1));
    // Nonce/tag/witness algebra and stale cipher+generation replay are unchanged
    // shared-reader contracts; its full existing11-test suite is a required gate.
}

#[test]
fn terminal_authenticated_bootstrap_tamper_fails_before_customer_primitive() {
    yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy{intense_structure:true,..Default::default()},
        "local hit=false local calls=0 local old=ctx.byte ctx.byte=function(...) local b=old(...) if not hit and b then hit=true return b==117 and 116 or b+1 end return b end ctx.K=function() calls=calls+1 return 7 end ctx.fail=function(message) alive=false purge() error(message,0) end",
        "local ok=pcall(execute,ctx) return not ok and hit and calls==0"));
}

#[test]
fn terminal_hybrid_and_terminal_only_groups_use_the_same_private_packet_factory() {
    let a=plan(KernelKind::Constant,vec![1]);let mut b=plan(KernelKind::Constant,vec![1]);
    b.blocks[0].steps.insert(0,Step::Kill(Register(1)));
    assert!(terminal_kernel(&a).is_some());assert!(terminal_kernel(&b).is_none());
    let policy=RenderPolicy{intense_structure:true,dispatch_lanes:4,decoy_block_count:2,poison_decoys:true,..Default::default()};
    let (driver,packets)=render_family(&[(&a,73),(&b,74)],73,&policy).unwrap();
    assert_eq!(packets.len(),2);assert!(driver.contains("if terminal then"));
    assert!(driver.contains("local S,I,R,C,W,expected,gates="));
    let expression=format!("(function() local make={driver} local first=make({}) local second=make({}) return function(ctx) local a=first(ctx) local b=second(ctx) assert(a.n==1 and b.n==1 and a[1]==b[1]) return a end end)()",packets[0],packets[1]);
    let original=render_configured(&a,73,&policy).unwrap();
    let source=harness(&a,&policy,"","local t=execute(ctx) return t.n==1 and t[1]==7");
    // harness() has already installed a test-only scratch observer; replace its
    // rendered source using the same substitution, never a product test hook.
    let observed=original.replace("local R=spare or {} spare=nil __cv_O(R)","local R=spare or {} spare=nil ctx.__terminal_words=R if ctx.__zero_words then R.n=0 end __cv_O(R)");
    assert!(source.contains(&observed));yes(&source.replacen(&observed,&expression,1));
}


#[test]
fn scalar_terminal_preserves_three_owner_gates_after_register_kill() {
    for stop in 1..=3 {for purge_on_denial in [false,true] {
        let setup=format!(r#"local armed=false local hits=0 local oldcheck=ctx.check
ctx.check=function()
 if armed then hits=hits+1 if hits=={stop} then alive=false if {purge_on_denial} then purge() end end end
 return oldcheck()
end
local function one(value)
 if ctx.check() then if ctx.check() then end end
 empty() armed=true return value,one
end ctx.one=one
"#);
        let finish=format!("local result,mode=execute(ctx) assert(result==STOP and mode==nil and hits=={stop}) empty() return true");
        yes(&harness(&binary(),&RenderPolicy::default(),&setup,&finish));
    }}
}

#[test]
fn scalar_terminal_rejects_every_foreign_mode_without_touching_customer_values() {
    for mode in ["nil","0","false","{}","function() end"] {
        let setup=format!(r#"local object=setmetatable({{value=19}},{{__index=function() error('CUSTOMER_INDEX',0) end,__eq=function() error('CUSTOMER_EQUALITY',0) end}})
ctx.K=function() return object end
ctx.one=function(value) empty() assert(ctx.line==11) return {{n=1,[1]=value}},{mode} end"#);
        let finish="local ok,reason=pcall(execute,ctx) assert(not ok and reason=='GARNET_RETURN') empty() return true";
        yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),&setup,finish));
    }
}

#[test]
fn scalar_terminal_preserves_one_nil_false_and_table_function_identity() {
    for value in ["nil","false","{}","function() return 7 end","STOP"] {
        let setup=format!(r#"local object={value} local oldown=ctx.own
ctx.own=function(t) assert(not rawequal(t,object),'owned customer value') return oldown(t) end
ctx.K=function() empty() return object end
local function one(value) if ctx.check() then if ctx.check() then end end empty() return value,one end ctx.one=one
"#);
        let finish="local result,mode=execute(ctx) assert(mode==ctx.one and rawequal(result,object)) empty() return true";
        yes(&harness(&plan(KernelKind::Constant,vec![1]),&RenderPolicy::default(),&setup,finish));
    }
}

#[test]
fn scalar_terminal_helper_errors_preserve_object_and_header_origin() {
    let setup=r#"local marker=setmetatable({},{__eq=function() error('ERROR_EQUALITY',0) end})
ctx.one=function(value) empty() assert(ctx.line==11) error(marker,0) end"#;
    let finish="local ok,reason=pcall(execute,ctx) assert(not ok and rawequal(reason,marker)) empty() return true";
    yes(&harness(&binary(),&RenderPolicy::default(),setup,finish));
}
