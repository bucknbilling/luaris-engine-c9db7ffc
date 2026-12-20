use super::*;
use crate::bytecode_vm::tests::{run_luau, transform};
use std::{
    fs,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static FILE: AtomicU64 = AtomicU64::new(0);

pub(super) fn run_lua51(source: &str) -> String {
    let path = std::env::temp_dir().join(format!(
        "quartz-{}-{}.lua",
        std::process::id(),
        FILE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&path, source).unwrap();
    let output =
        Command::new(std::env::var("LUARIS_LUA51").unwrap_or_else(|_| "lua5.1.exe".into()))
            .arg(&path)
            .output()
            .expect("real Lua5.1 available for Quartz contract tests");
    let _ = fs::remove_file(path);
    assert!(
        output.status.success(),
        "Lua5.1 failed: {}\n{source}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .replace("\r\n", "\n")
}

fn differential(source: &str) {
    for lua51 in [false, true] {
        let run = if lua51 { run_lua51 } else { run_luau };
        let expected = run(source);
        for seed in [991, 334462] {
            let config = BytecodeVmConfig {
                implementation: VmImplementation::Quartz,
                lua51,
                intense_structure: seed == 991,
                instruction_integrity: true,
                ..Default::default()
            };
            let output = transform(source, BytecodeVm::with_config(seed, config));
            assert!(output.contains("QUARTZ_CONTINUATION_BANK"));
            assert_eq!(
                run(&output),
                expected,
                "seed={seed} lua51={lua51}\n{output}"
            );
        }
    }
}

fn mapped_quartz(source: &str, seed: u64, lua51: bool, errors: bool) -> String {
    use full_moon::visitors::VisitorMut;
    struct Errors(bool);
    impl VisitorMut for Errors {
        fn visit_function_body(&mut self, body: full_moon::ast::FunctionBody) -> full_moon::ast::FunctionBody {
            crate::function_profiles::annotate_error_handling(body, self.0)
        }
    }
    // Install the authentic map on the same thread that lowers the AST.
    let _map=luaris_ast::source_map::Scope::enter(source);
    let ast=Errors(errors).visit_ast(luaris_ast::source_map::mark_original(parse(source).unwrap()));
    let output=BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,lua51,error_handling:errors,intense_structure:seed==991,..Default::default()}).apply(ast);
    print(&luaris_ast::source_map::strip(output))
}

#[test]
fn coalesced_source_cursors_preserve_same_line_and_changed_line_errors() {
    let source="work=function(n)\n local total=0; total=total+n; total=total*2\n for i=1,n do total=total+i end\n if n==0 then return missing.zero end\n local value=false; value=total; return missing.after\nend";
    let driver="for _,case in ipairs({{0,4},{5,5},{0,4},{7,5}}) do local ok,reason=pcall(work,case[1]) assert(not ok and string.find(reason,'Luaris source line '..case[2]..':',1,true),tostring(reason)) end print('cursor lines')";
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=mapped_quartz(source,seed,lua51,true);
        assert!(output.contains("][1]="),"mapped source must emit a real cursor");
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("local function boot(...)\n{output}\nend boot() {driver}")),"cursor lines\n");
    }}
}

#[test]
fn coalesced_source_cursors_are_private_across_reentrant_callbacks() {
    let source="work=function(n,host)\n local a=n+7; a=a*2; a=a-1\n if n==0 then return missing.inner end\n local b=host(n); a=a+b; return missing.outer\nend";
    let driver="local function host() local ok,reason=pcall(work,0) assert(not ok and string.find(reason,'Luaris source line 3:',1,true),tostring(reason)) return 9 end for i=1,3 do local ok,reason=pcall(work,i,host) assert(not ok and string.find(reason,'Luaris source line 4:',1,true),tostring(reason)) end local ok,reason=pcall(work,1,function()return work(0)end) assert(not ok and string.find(reason,'Luaris source line 3:',1,true),tostring(reason)) print('private cursor')";
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=mapped_quartz(source,seed,lua51,true);
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("local function boot(...)\n{output}\nend boot() {driver}")),"private cursor\n");
    }}
}

#[test]
fn coalesced_source_cursors_keep_suspended_invocations_independent() {
    let source="work=function(n,host)\n local a=n+7; a=a*2; a=a-1\n local b=host(n); a=a+b; return missing.after\nend";
    // Stock Lua5.1 cannot yield through its explicit mapped-error pcall. Its
    // ordinary unmapped path must remain yieldable; Luau exercises the mapped
    // coalescing path with two interleaved suspended activations.
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=mapped_quartz(source,seed,lua51,!lua51);
        let check=if lua51 {"type(reason)=='string'"}else{"string.find(reason,'Luaris source line 3:',1,true)"};
        let driver=format!("local function host(n) return coroutine.yield(n,nil,false) end local a=coroutine.create(function()return work(2,host)end) local b=coroutine.create(function()return work(5,host)end) local ok,n,hole,flag=coroutine.resume(a) assert(ok and n==2 and hole==nil and flag==false) ok,n,hole,flag=coroutine.resume(b) assert(ok and n==5 and hole==nil and flag==false) for _,co in ipairs({{b,a}}) do local ok,reason=coroutine.resume(co,9) assert(not ok and {check},tostring(reason)) end print('suspended cursor')");
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("local function boot(...)\n{output}\nend boot() {driver}")),"suspended cursor\n");
    }}
}

#[test]
fn coalesced_source_cursors_preserve_native_case_closure_errors() {
    let source="work=function(host)\n local function child() return host() end\n local a=child(); local b=a; return b.missing\nend";
    let driver="local ok,reason=pcall(work,function()return nil end) assert(not ok and string.find(reason,'Luaris source line 3:',1,true),tostring(reason)) print('native cursor')";
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=mapped_quartz(source,seed,lua51,true);
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("local function boot(...)\n{output}\nend boot() {driver}")),"native cursor\n");
    }}
}

#[test]
fn pre_literal_length_removal_keeps_original_error_lines() {
    use full_moon::visitors::VisitorMut;
    struct Errors;
    impl VisitorMut for Errors {
        fn visit_function_body(&mut self,body:full_moon::ast::FunctionBody)->full_moon::ast::FunctionBody {crate::function_profiles::annotate_error_handling(body,true)}
    }
    let source="work=function(n)\n local label='known byte length'\n local sum=0; for i=1,n do sum=sum+i+#label end\n return sum\nend";
    for lua51 in [false,true] {for seed in [991,334462] {
        let _map=luaris_ast::source_map::Scope::enter(source);
        let original=luaris_ast::source_map::mark_original(parse(source).unwrap());
        let optimized=crate::peephole_optimize::PeepholeOptimize::PRE.apply(original);
        assert!(!print(&optimized).contains("label"),"declaration must actually be removed");
        let output=BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,lua51,error_handling:true,..Default::default()}).apply(Errors.visit_ast(optimized));
        let output=print(&luaris_ast::source_map::strip(output));
        let driver="assert(work(2)==37) local ok,reason=pcall(work,false) assert(not ok and string.find(reason,'Luaris source line 3:',1,true),tostring(reason)) print('removed line preserved')";
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("local function boot(...)\n{output}\nend boot() {driver}")),"removed line preserved\n");
    }}
}

#[test]
fn prechecked_local_copies_keep_the_real_revocation_boundary() {
    let gate="if revoked then return 0 end";
    let original=format!("local result=guest() {gate} bank[1]=result");
    let body=guard_writes(&original,"bank",gate,"hold");
    assert_eq!(body.matches("if revoked").count(),1,"the existing post-call gate must remain");
    assert!(!body.contains("hold="),"a checked lexical copy needs no second wrapper");
    for revoke in [false,true] {
        for value in ["nil","false","17","{}"] {
            let source=format!("local bank={{}} local revoked=false local function guest() revoked={revoke} return {value} end local function work() {body} return 77 end local result=work() assert(result=={}) assert({}) print('checked')",if revoke {0}else{77},if revoke {"next(bank)==nil"}else{match value {"nil"=>"bank[1]==nil","false"=>"bank[1]==false","17"=>"bank[1]==17",_=>"type(bank[1])=='table'"}});
            assert_eq!(run_luau(&source),"checked\n");
            assert_eq!(run_lua51(&source),"checked\n");
        }
    }
}

#[test]
fn unproven_copies_and_global_index_metamethods_keep_their_guard() {
    let gate="if revoked then return 0 end";
    for original in [
        "local result=guest() bank[1]=result".to_owned(),
        format!("{gate} bank[1]=external"),
        format!("do local external=1 end {gate} bank[1]=external"),
        format!("local result=guest() {gate} if enabled then bank[1]=result end"),
        format!("local result=guest() {gate} guest() bank[1]=result"),
    ] {
        let body=guard_writes(&original,"bank",gate,"hold");
        // The caller's block declares `hold`; the write must still follow its own gate.
        assert!(body.contains("hold=") && body.contains(&format!("{gate} bank[1]=hold")),"unsafe copy lost its check: {original}");
    }
    let body=guard_writes(&format!("{gate} bank[1]=external"),"bank",gate,"hold");
    let source=format!("local bank={{}} local revoked=false local function work() local hold {body} return 77 end setfenv(work,setmetatable({{}},{{__index=function(_,key) assert(key=='external') revoked=true return 19 end}})) local result=work() assert(result==0 and next(bank)==nil) print('global guarded')");
    assert_eq!(run_luau(&source),"global guarded\n");
    assert_eq!(run_lua51(&source),"global guarded\n");
}

#[test]
fn repeated_constant_calls_share_native_code_and_preserve_fixed_results() {
    for results in 0..=2 {
        let calls=(7..13).map(|argument|match results {
            0=>format!("host(n,{argument}) "),
            1=>format!("a=host(n,{argument}) "),
            _=>format!("a,b=host(n,{argument}) "),
        }).collect::<String>();
        let values=if results==1 {"false,nil"} else {"nil,false"};
        let returns=match results {0=>"73",1=>"a",_=>"a,b"};
        let source=format!("work=function(n) local a,b {calls} return {returns} end");
        let prefix=format!("local hits=0 host=function(a,b) hits=hits+1 assert(b>=7 and b<=12) return {values} end ");
        let check=match results {0=>"a==73",1=>"a==false",_=>"a==nil and b==false"};
        let driver=format!("for i=1,50 do local a,b=work(i) assert({check}) end assert(hits==300) print('shared fixed call')");
        for lua51 in [false,true] {for seed in [991,334462] {
            let output=transform(&source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,lua51,intense_structure:seed==991,..Default::default()}));
            assert!(output.contains(&format!("QUARTZ_CONSTANT_CALL_HELPER:2:{results}\n")),"shape{results} not shared");
            let run=if lua51 {run_lua51}else{run_luau};
            assert_eq!(run(&format!("{prefix}local function boot(...)\n{output}\nend boot() {driver}")),"shared fixed call\n");
        }}
    }
}

#[test]
fn repeated_constant_call_helpers_preserve_suspended_invocations() {
    let calls=(7..11).map(|argument|format!("a,b=host(n,{argument}) ")).collect::<String>();
    let source=format!("work=function(n) local a,b {calls} return 19,a,b end");
    let prefix="host=function(a,b) coroutine.yield(a,nil,false,b) return false,nil end ";
    let driver="local co=coroutine.create(function() work(1) return work(2) end) for i=1,8 do local ok,a,hole,flag,b=coroutine.resume(co) assert(ok and a==math.floor((i-1)/4)+1 and hole==nil and flag==false and b==(i-1)%4+7) end local ok,value,a,b=coroutine.resume(co) assert(ok and value==19 and a==false and b==nil) print(coroutine.status(co))";
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=transform(&source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,lua51,intense_structure:seed==991,..Default::default()}));
        assert!(output.contains("QUARTZ_CONSTANT_CALL_HELPER:2:2\n"));
        let run=if lua51 {run_lua51}else{run_luau};
        assert_eq!(run(&format!("{prefix}local function boot(...)\n{output}\nend boot() {driver}")),"dead\n");
    }}
}

#[test]
fn native_constant_call_helpers_cover_all_eighteen_arity_shapes() {
    for nargs in 1..=6 {for results in 0..=2 {
        let calls=(7..11).map(|last| {
            let mut args=(1..nargs).map(|index|format!("n+{index}")).collect::<Vec<_>>();
            args.push(last.to_string());
            format!("{}host({}) ",match results {0=>"",1=>"a=",_=>"a,b="},args.join(","))
        }).collect::<String>();
        let returned=match results {0=>"73",1=>"a",_=>"a,b"};
        let source=format!("work=function(n) local a,b {calls} return {returned} end");
        let values=if results==1 {"false,nil"}else{"nil,false"};
        let prefix=format!("local hits=0 host=function(...) hits=hits+1 assert(select('#',...)=={nargs}) local args={{...}} assert(args[{nargs}]>=7 and args[{nargs}]<=10) for i=1,{nargs}-1 do assert(args[i]==20+i) end return {values} end ");
        let check=match results {0=>"a==73",1=>"a==false",_=>"a==nil and b==false"};
        for lua51 in [false,true] {for seed in [991,334462] {
            let output=transform(&source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,lua51,intense_structure:seed==991,..Default::default()}));
            assert!(output.contains(&format!("QUARTZ_CONSTANT_CALL_HELPER:{nargs}:{results}\n")),"missing{nargs}/{results}");
            let run=if lua51 {run_lua51}else{run_luau};
            assert_eq!(run(&format!("{prefix}local function boot(...)\n{output}\nend boot() local a,b=work(20) assert({check} and hits==4) print('arity')")),"arity\n");
        }}
    }}
}

#[test]
fn unused_bank_gatherers_are_omitted_but_expandable_results_still_work() {
    let scalar="work=function(n) local s=0 for i=1,n do s=s+i end return s end";
    let output=transform(scalar,BytecodeVm::with_config(991,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,..Default::default()}));
    assert!(!output.contains("QUARTZ_BANK_GATHERER"));
    differential("local function work(a,...) return a,... end print(select('#',work(false,nil,7,nil)),work(false,nil,7,nil))");
}

#[test]
fn prebiased_dead_cells_preserve_exact_keys_and_reject_inexact_offsets() {
    for stride in [3,7,17,31] {for register in [0,1,16,255,65535,STATE_MOD as usize-1] {
        let stored=biased_kill_offsets(&[register],stride).unwrap()[0];
        for base in [0,1024,1_048_576,STATE_MOD-1] {
            assert_eq!((stored as f64)+(base as f64),(register as f64)*(stride as f64)+(base as f64));
        }
    }}
    if let Ok(exact)=usize::try_from(1u64<<53) {
        assert_eq!(biased_kill_offsets(&[exact],1),Some(vec![1u64<<53]));
        assert!(biased_kill_offsets(&[exact+1],1).is_none());
    }
    assert!(biased_kill_offsets(&[usize::MAX],u64::MAX).is_none());
    let source="work=function(n) local sum=0 for i=1,n do local a,b=i,i+7 if i%2==0 then sum=sum+a else sum=sum+b end end return sum end";
    let output=transform(source,BytecodeVm::with_config(991,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,..Default::default()}));
    assert!(output.contains("QUARTZ_PREBIASED_KILLS"));
    differential("local function work(n) local s=0 for i=1,n do local a,b=i,i+7 if i%2==0 then s=s+a else s=s+b end end return s end print(work(60))");
}

#[test]
fn genuine_block_layout_rows_are_private_per_prototype_and_revoked() {
    let source="first=function(n) local s=0 for i=1,n do if i%2==0 then s=s+i else s=s+1 end end return s end second=function(n) local s=0 for i=1,n do if i%3==0 then s=s+i else s=s-1 end end return s end";
    for lua51 in [false,true] {for seed in [991,334462] {
        let output=transform(source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,lua51,intense_structure:seed==991,revocation_key:"__layout_revoke".into(),..Default::default()}));
        let mut instrumented=String::new();
        let mut capture=false;
        let mut rows=Vec::new();
        for line in output.lines() {
            instrumented.push_str(line);instrumented.push('\n');
            if capture {
                let row=line.split_once('=').unwrap().0.trim().strip_prefix("local ").unwrap();
                rows.push(row.to_owned());
                instrumented.push_str(&format!("__layout_rows[#__layout_rows+1]={row}\n"));
                capture=false;
            }
            if line.trim()=="--QUARTZ_BANK_LAYOUT" {capture=true;}
        }
        assert!(rows.len()>=2);
        assert!(rows.iter().any(|row|output.matches(&format!("]]={row}\n")).count()>1),"genuine block layouts were not shared");
        let run=if lua51 {run_lua51}else{run_luau};
        let driver="assert(first(12)==48 and second(12)==22) assert(#__layout_rows>=2) local seen={} for _,row in ipairs(__layout_rows) do assert(not seen[row] and type(row[1])=='number' and type(row[2])=='number') seen[row]=true end assert(getfenv().__layout_revoke()) for _,row in ipairs(__layout_rows) do assert(next(row)==nil,'layout tuple survived revocation') end print('private layouts')";
        assert_eq!(run(&format!("__layout_rows={{}} local function boot(...)\n{instrumented}\nend boot() {driver}")),"private layouts\n");
    }}
}

#[test]
fn reachable_fixed_return_shapes_preserve_every_arity_and_nil_hole() {
    for count in 0..=16 {
        let values=(0..count).map(|index| match index%3 {0=>"nil".to_owned(),1=>"false".to_owned(),_=>index.to_string()}).collect::<Vec<_>>().join(",");
        let source=format!("work=function() return {values} end local function inspect(...) print(select('#',...),...) end inspect(work())");
        let output=transform(&source,BytecodeVm::with_config(991,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,..Default::default()}));
        assert!(output.contains(&format!("QUARTZ_FIXED_RETURN:{count}\n")),"fixed shape not emitted for{count}");
        differential(&source);
    }
}

#[test]
fn fixed_returns_ignore_dead_tails_but_reject_dynamic_mixed_and_native_cases() {
    for body in [
        "return n",
        "if n then return false else return nil end",
        "local s=0 for i=1,n do s=s+i end return s",
    ] {
        let output=transform(&format!("work=function(n) {body} end"),BytecodeVm::with_config(73,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,..Default::default()}));
        assert!(output.contains("QUARTZ_FIXED_RETURN:1\n"),"reachable fixed return not inferred: {body}");
    }
    for body in [
        "if n then return n else return nil,false end",
        "return ...",
        "return n,...",
        "return math.max(n,3)",
        "local f=function() return n end return f",
    ] {
        let source=format!("work=function(n,...) {body} end local function inspect(...) print(select('#',...),...) end inspect(work(7,nil,false)) inspect(work(false))");
        let output=transform(&format!("work=function(n,...) {body} end"),BytecodeVm::with_config(73,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,..Default::default()}));
        // The chunk root now compiles too and proves its own empty result, so
        // only the child's markers matter; a returned closure is one fixed value.
        let shapes=output.matches("QUARTZ_FIXED_RETURN:").count()-output.matches("QUARTZ_FIXED_RETURN:0
").count();
        if !body.contains("function") { assert_eq!(shapes,0,"unknown return shape was specialized: {body}"); }
        if !body.contains("math.max") && !body.contains("function") { differential(&source); }
    }
}

#[test]
fn fixed_returns_preserve_early_exit_recursion_captures_and_suspension() {
    differential("local function f(n) if n<1 then return nil,false end local x,y=f(n-1) if n==2 then return false,nil end return x,y end print(f(5))");
    differential("local total=3 local function work(n) local s=total for i=1,n do if i>3 then return s,nil,false end s=s+i end return s,nil,false end print(work(2));total=8;print(work(9))");
    differential("local function work(n) coroutine.yield('paused',nil,false) return n,nil,false end local task=coroutine.create(function() local a,b,c=work(7) print(a,b,c) return a,b,c end) print(coroutine.resume(task));print(coroutine.resume(task))");
}

#[test]
fn constructor_code_is_shared_without_merging_prototype_state_or_exceeding_lua51_upvalues() {
    let source=(0..20).map(|index|format!("f{index}=function(n) local s={index} for i=1,n do s=s+i end return s end\n")).collect::<String>();
    for lua51 in [false,true] {
        for seed in [991,334462] {
            let output=transform(&source,BytecodeVm::with_config(seed,BytecodeVmConfig {implementation:VmImplementation::Quartz,lua51,error_handling:false,intense_structure:seed==991,..Default::default()}));
            let constructors=output.matches("--QUARTZ_DRIVER_CONSTRUCTOR").count();
            assert!((1..=4).contains(&constructors),"20 equal-shape functions emitted{constructors} constructors");
            assert!(output.matches("--QUARTZ_CONTINUATION_BANK").count()>=20);
            let checks=(0..20).map(|index|format!("assert(f{index}(4)=={})\n",index+10)).collect::<String>();
            let upvalues=if lua51 {r#"
local functions,tables={},{} local count=0
local function scan(value)
 local kind=type(value)
 if kind=='function' and not functions[value] then
  functions[value]=true count=count+1 local index=1
  while true do local name,child=debug.getupvalue(value,index) if name==nil then break end assert(index<=60,'Lua51 upvalue limit') scan(child) index=index+1 end
 elseif kind=='table' and not tables[value] then
  tables[value]=true for key,child in next,value do scan(key) scan(child) end
 end
end
for _,fn in ipairs({f0,f1,f2,f3,f4,f5,f6,f7,f8,f9,f10,f11,f12,f13,f14,f15,f16,f17,f18,f19}) do scan(fn) end
assert(count>=20,'closure graph was not inspected')
"#} else {""};
            let script=format!("local function boot(...)\n{output}\nend boot()\n{checks}{upvalues}print('shared-constructor-ok')");
            let actual=if lua51{run_lua51(&script)}else{run_luau(&script)};
            assert_eq!(actual,"shared-constructor-ok\n");
        }
    }
}

#[test]
fn literal_bank_partial_evaluation_preserves_dynamic_fallbacks() {
    assert_eq!(
        bank_addresses("r[3]=r[0]", "r", 7, "1024+epoch"),
        "r[1045+epoch]=r[1024+epoch]"
    );
    assert_eq!(
        bank_addresses("r[index]", "r", 7, "1024+epoch"),
        "r[((index)*7+1024+epoch)]"
    );
    assert_eq!(
        bank_addresses("r[r[2]]", "r", 7, "1024+epoch"),
        "r[((r[1038+epoch])*7+1024+epoch)]"
    );
    for (index, base) in [
        ("-1", "1024+epoch"),
        ("1+2", "1024+epoch"),
        ("3", "base"),
        ("3", "1024+epoch+other"),
        ("3", "1024+call()"),
        ("3", "1024+1"),
    ] {
        assert!(
            literal_bank_address(index, 7, base).is_none(),
            "unexpected fold: {index} {base}"
        );
    }
}

#[test]
fn literal_bank_partial_evaluation_is_bounded_by_exact_double_intermediates() {
    assert_eq!(
        literal_bank_address("4503599627370495", 2, "2+epoch"),
        Some((1 << 53, "epoch"))
    );
    for (index, stride, base) in [
        ("4503599627370495", 3, "2+epoch"),
        ("4503599627370496", 2, "1+epoch"),
        ("9007199254740993", 1, "0+epoch"),
        ("1", 9007199254740993, "0+epoch"),
        ("0", 1, "9007199254740993+epoch"),
        (
            "18446744073709551615",
            18446744073709551615,
            "18446744073709551615+epoch",
        ),
    ] {
        assert!(
            literal_bank_address(index, stride, base).is_none(),
            "inexact/overflow fold: {index} {stride} {base}"
        );
    }
}

#[test]
fn literal_bank_physical_keys_preserve_false_nil_and_nested_dynamic_reads_on_both_runtimes() {
    let mut source = String::new();
    for stride in [3, 7, 31] {
        for offset in [1024, 1_000_003] {
            for index in [0, 1, 32, 199] {
                for epoch in [0, 1, 16_777_212] {
                    let base = format!("{offset}+epoch");
                    let write = bank_addresses(&format!("r[{index}]=false"), "r", stride, &base);
                    let clear = bank_addresses(&format!("r[{index}]=nil"), "r", stride, &base);
                    source.push_str(&format!("do local r={{}} local epoch={epoch} {write} assert(r[{index}*{stride}+{offset}+epoch]==false) {clear} assert(next(r)==nil) end\n"));
                }
            }
        }
    }
    let nested = bank_addresses("r[r[2]]=false", "r", 7, "1024+epoch");
    source.push_str(&format!("do local r={{}} local epoch=991 r[2*7+1024+epoch]=11 {nested} assert(r[11*7+1024+epoch]==false) end print('physical keys')"));
    for run in [run_luau as fn(&str) -> String, run_lua51] {
        assert_eq!(run(&source), "physical keys\n");
    }
}

macro_rules! case {
    ($name:ident,$source:expr) => {
        #[test]
        fn $name() {
            differential($source)
        }
    };
}
case!(
    arithmetic,
    "local function f(x) return (x+7)*3-x%4 end print(f(11))"
);
case!(
    division_power,
    "local function f(x) return x/4,2^x end print(f(4))"
);
case!(
    negative_modulus,
    "local function f(x) return -x%4,(-x)^2 end print(f(7))"
);
case!(
    nil_returns,
    "local function f() return nil,false,nil,9,nil end print(select('#',f()),f())"
);
case!(
    empty_return,
    "local function f() return end print(select('#',f()))"
);
case!(boolean_edges,"local function f(x) if x then return false else return nil end end print(f(0),f(false),f(nil))");
case!(nested_comparison,"local function f(a,b) if a<b then return 1 elseif a==b then return 2 else return 3 end end print(f(2,4),f(4,4),f(5,4))");
case!(
    all_comparisons,
    "local function f(a,b) return a==b,a~=b,a<b,a<=b,a>b,a>=b end print(f(2,3))"
);
case!(constant_edge,"local function f(x) if x<9 then return 11 end if x>=10 then return 12 end return 13 end print(f(8),f(9),f(10))");
case!(short_circuit,"local n=0 local function tick() n=n+1 return 7 end print(false and tick(),true or tick(),nil or tick(),n)");
case!(
    and_or_values,
    "local function f(a,b,c) return a and b or c end print(f(true,false,9),f(false,7,8),f(0,4,6))"
);
case!(
    while_loop,
    "local function f(n) local i,s=0,0 while i<n do i=i+1 s=s+i end return s end print(f(20))"
);
case!(
    repeat_loop,
    "local function f(n) local s=0 repeat s=s+1 n=n-1 until n==0 return s end print(f(9))"
);
case!(
    numeric_for,
    "local function f(n) local s=0 for i=1,n do s=s+i end return s end print(f(40))"
);
case!(
    negative_for,
    "local function f() local s=0 for i=12,-2,-2 do s=s+i end return s end print(f())"
);
case!(
    empty_for,
    "local function f() local n=0 for i=4,1 do n=n+1 end return n end print(f())"
);
case!(
    fractional_for,
    "local function f() local s=0 for i=0.25,1,0.25 do s=s+i end return s end print(f())"
);
case!(
    for_string_control,
    "local function f() local s=0 for i='1','4','1' do s=s+i end return s end print(f())"
);
case!(loop_break,"local function f(n) local s=0 for i=1,n do if i==7 then break end s=s+i end return s end print(f(100))");
case!(nested_loops,"local function f() local s=0 for i=1,9 do for j=1,4 do if j==3 then break end s=s+i*j end end return s end print(f())");
case!(ipairs_loop,"local function f() local s=0 for i,v in ipairs({2,4,7}) do s=s+i*v end return s end print(f())");
case!(custom_iterator,"local function f() local s=0 local function nextv(t,i) i=i+1 if i<=3 then return i,t[i] end end for i,v in nextv,{3,5,7},0 do s=s+i*v end return s end print(f())");
case!(
    table_fields,
    "local function f() local t={a=3,b=false,[4]=7} return t.a,t.b,t[4],t.no end print(f())"
);
case!(
    table_assignment,
    "local function f() local t={2,5} t[1],t[2]=t[2],t[1] return t[1],t[2] end print(f())"
);
case!(
    assignment_address,
    "local function f() local i=1 local t={4,8} i,t[i]=2,9 return i,t[1],t[2] end print(f())"
);
case!(
    multiple_assignment,
    "local function f() local a,b,c=1,2,3 a,b,c=c,a,b return a,b,c end print(f())"
);
case!(
    varargs_nil,
    "local function f(...) return select('#',...),... end print(f(1,nil,false,nil))"
);
case!(
    varargs_assignment,
    "local function f(...) local a,b,c,d=... return a,b,c,d end print(f(nil,8,false))"
);
case!(tail_call,"local function g(a,b) return a,nil,b,nil end local function f(...) return g(...) end print(select('#',f(2,9)),f(2,9))");
case!(expanded_argument,"local function g(...) return select('#',...),... end local function f() return nil,7,nil end print(g(3,f()))");
case!(
    expanded_table,
    "local function f() return 3,nil,7,nil end local t={1,f()} print(t[1],t[2],t[3],t[4],t[5])"
);
case!(
    call_discard,
    "local n=0 local function f(x) n=n+x return nil,9 end f(3) f(4) print(n)"
);
case!(fixed_call_arities,"local function f(a,b,c,d,e,g) return a+b+c+d+e+g,9 end local function run() local a,b=f(1,2,3,4,5,6) return a,b end print(run())");
case!(method_self,"local t={n=4} function t:add(x) self.n=self.n+x return self.n,nil end print(t:add(3),t:add(5))");
case!(nested_method,"local t={n=2} function t:make() return {run=function(_,x) return self.n+x end} end print(t:make():run(9))");
case!(capture_mutation,"local function make() local n=3 return function(x) n=n+x return n end end local f=make() print(f(2),f(4))");
case!(sibling_captures,"local function make() local n=3 return function(x)n=n+x end,function()return n end end local a,b=make() a(8) print(b())");
case!(
    recursive_local,
    "local function f(n) if n<2 then return 1 end return n*f(n-1) end print(f(8))"
);
case!(mutual_recursion,"local a,b a=function(n) if n==0 then return true end return b(n-1) end b=function(n) if n==0 then return false end return a(n-1) end print(a(12),b(12))");
case!(capture_after_callback,"local x=3 local function mutate() x=x+7 end local function f() local a=x mutate() return a,x end print(f())");
case!(
    closure_loop_cells,
    "local t={} for i=1,3 do local j=i t[i]=function()return j end end print(t[1](),t[2](),t[3]())"
);
case!(reentrant_call,"local f local depth=0 f=function(n) depth=depth+1 local d=depth if n>0 then f(n-1) end depth=depth-1 return d,n end print(f(6))");
case!(metamethod_add,"local log={} local m={__add=function(a,b) log[#log+1]='add' return a.n+b.n end} local a,b=setmetatable({n=2},m),setmetatable({n=5},m) local function f()return a+b end print(f(),table.concat(log,','))");
case!(metamethod_index,"local n=0 local t=setmetatable({},{__index=function(_,k)n=n+1 return k..n end}) local function f()return t.a,t.b end print(f(),n)");
case!(metamethod_newindex,"local log={} local t=setmetatable({},{__newindex=function(_,k,v)log[#log+1]=k..v end}) local function f()t.a=3 t.b=7 end f() print(table.concat(log,','))");
case!(metamethod_compare,"local m={__lt=function(a,b)return a.n<b.n end,__le=function(a,b)return a.n<=b.n end,__eq=function(a,b)return a.n==b.n end} local a,b=setmetatable({n=2},m),setmetatable({n=4},m) local function f()return a<b,a<=b,a==b end print(f())");
case!(metamethod_concat,"local m={__concat=function(a,b)return tostring(a.n)..tostring(b.n) end} local a,b=setmetatable({n=3},m),setmetatable({n=8},m) local function f()return a..b end print(f())");
case!(metamethod_unary,"local t=setmetatable({n=7},{__unm=function(a)return a.n+2 end}) local function f()return -t end print(f())");
case!(callable_table,"local t=setmetatable({n=4},{__call=function(a,x)return a.n+x,nil end}) local function f()return t(7) end print(f())");
case!(yield_resume,"local function f(x) local a,b=coroutine.yield(x,nil,9) return a,b,x+1 end local c=coroutine.create(f) print(coroutine.resume(c,4)) print(coroutine.resume(c,7,nil))");
case!(yield_iterator,"local function f() local s=0 for i,v in ipairs({2,4}) do s=s+v coroutine.yield(i,s) end return s end local c=coroutine.create(f) print(coroutine.resume(c)) print(coroutine.resume(c)) print(coroutine.resume(c))");
case!(yield_nested,"local function child(x) coroutine.yield(x) return x+3 end local function f(x)local a=child(x) return a*2 end local c=coroutine.create(f) print(coroutine.resume(c,4)) print(coroutine.resume(c))");
case!(
    pcall_success,
    "local function f(x)return x,nil,false end print(pcall(f,8))"
);
case!(
    pcall_number_error,
    "local function f()error(17,0)end local ok,e=pcall(f) print(ok,e)"
);
case!(
    operator_error,
    "local function f()return {}+3 end local ok,e=pcall(f) print(ok,type(e))"
);
case!(
    globals_update,
    "value=3 local function f() value=value+4 return value end print(f(),f())"
);
case!(environment_explicit,"local function f()return value end local e=setmetatable({value=13},{__index=getfenv()}) setfenv(f,e) print(f(),getfenv(f)==e)");
case!(environment_implicit,"local function f()return getfenv(),getfenv(1)end local e=setmetatable({},{__index=getfenv()}) setfenv(f,e) local a,b=f() print(a==e,b==e)");
case!(escaped_env_alias,"local read=getfenv local function f()return read().value end local e=setmetatable({value=21},{__index=getfenv()}) setfenv(f,e) print(f())");
case!(shadowed_global,"local math={max=function(a,b)return a-b end} local function f()return math.max(8,3)end print(f())");
case!(
    capture_nil_false,
    "local x=false local function f(v)local old=x x=v return old,x end print(f(nil)) print(f(7))"
);
case!(nested_vararg_closure,"local function f(...)local n=select('#',...) local a,b=... return function()return n,a,b end end print(f(nil,7)())");
case!(large_register_liveness,"local function f(x)local a,b,c,d,e=2,3,4,5,6 local sum=0 for i=1,x do sum=sum+a*b-c+d/e end return sum,a,b,c,d,e end print(f(8))");
