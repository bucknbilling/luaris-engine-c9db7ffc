use super::*;
const MACHINE: &str = "MICA";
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
fn fifty_two_distinct_programs_execute_the_actual_mica_machine_in_both_runtimes() {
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
        .any(|s| matches!(s, Step::Load(_))));
    assert!(a
        .blocks
        .iter()
        .flat_map(|b| &b.steps)
        .any(|s| matches!(s, Step::Save(_))));
    let first = render(&a, 1).unwrap();
    assert_eq!(first, render(&lower(compile(), 1).unwrap(), 1).unwrap());
    assert_ne!(first, render(&lower(compile(), 2).unwrap(), 2).unwrap());
}

#[test]
fn single_use_chains_stay_in_accumulator_without_spill_round_trips() {
    let plan = lower(owned_graph("return -(-7)"), 73).unwrap();
    let steps = plan
        .blocks
        .iter()
        .flat_map(|b| &b.steps)
        .collect::<Vec<_>>();
    assert_eq!(
        steps
            .iter()
            .filter(|s| matches!(s, Step::Evaluate { .. }))
            .count(),
        3
    );
    assert_eq!(
        steps.iter().filter(|s| matches!(s, Step::Load(_))).count(),
        0
    );
    assert_eq!(
        steps.iter().filter(|s| matches!(s, Step::Save(_))).count(),
        1
    );
    for lua51 in [false, true] {
        assert_eq!(
            language::tests::execute(&protected("return -(-7)", lua51, 73), lua51),
            language::tests::execute("return 7", lua51)
        );
    }
}

const TERMINAL_SOURCES:&[(&str,&str)]=&[
    ("nil","local shared=13 local function leaf(x,y) return nil end return leaf(7,2)"),
    ("false","local shared=13 local function leaf(x,y) return false end return leaf(7,2)"),
    ("true","local shared=13 local function leaf(x,y) return true end return leaf(7,2)"),
    ("zero","local shared=13 local function leaf(x,y) return 0 end return leaf(7,2)"),
    ("number","local shared=13 local function leaf(x,y) return 7 end return leaf(7,2)"),
    ("string","local shared=13 local function leaf(x,y) return \"word\" end return leaf(7,2)"),
    ("local_parameter","local shared=13 local function leaf(x,y) return x end return leaf(7,2)"),
    ("captured_cell","local shared=13 local function leaf(x,y) return shared end return leaf(7,2)"),
    ("add","local shared=13 local function leaf(x,y) return x+1 end return leaf(7,2)"),
    ("add_right","local shared=13 local function leaf(x,y) return 1+x end return leaf(7,2)"),
    ("subtract","local shared=13 local function leaf(x,y) return x-1 end return leaf(7,2)"),
    ("subtract_right","local shared=13 local function leaf(x,y) return 1-x end return leaf(7,2)"),
    ("multiply","local shared=13 local function leaf(x,y) return x*3 end return leaf(7,2)"),
    ("multiply_right","local shared=13 local function leaf(x,y) return 3*x end return leaf(7,2)"),
    ("divide","local shared=13 local function leaf(x,y) return x/2 end return leaf(7,2)"),
    ("divide_right","local shared=13 local function leaf(x,y) return 2/x end return leaf(7,2)"),
    ("modulo","local shared=13 local function leaf(x,y) return x%3 end return leaf(7,2)"),
    ("modulo_right","local shared=13 local function leaf(x,y) return 3%x end return leaf(7,2)"),
    ("power","local shared=13 local function leaf(x,y) return x^2 end return leaf(7,2)"),
    ("power_right","local shared=13 local function leaf(x,y) return 2^x end return leaf(7,2)"),
    ("equal","local shared=13 local function leaf(x,y) return x==7 end return leaf(7,2)"),
    ("unequal","local shared=13 local function leaf(x,y) return x~=7 end return leaf(7,2)"),
    ("less","local shared=13 local function leaf(x,y) return x<7 end return leaf(7,2)"),
    ("less_equal","local shared=13 local function leaf(x,y) return x<=7 end return leaf(7,2)"),
    ("greater","local shared=13 local function leaf(x,y) return x>7 end return leaf(7,2)"),
    ("greater_equal","local shared=13 local function leaf(x,y) return x>=7 end return leaf(7,2)"),
    ("concat","local shared=13 local function leaf(x,y) return x .. 3 end return leaf(7,2)"),
    ("concat_right","local shared=13 local function leaf(x,y) return 3 .. x end return leaf(7,2)"),
    ("two_locals_add","local shared=13 local function leaf(x,y) return x+y end return leaf(7,2)"),
    ("two_locals_subtract","local shared=13 local function leaf(x,y) return x-y end return leaf(7,2)"),
    ("two_locals_multiply","local shared=13 local function leaf(x,y) return x*y end return leaf(7,2)"),
    ("duplicate_local","local shared=13 local function leaf(x,y) return x+x end return leaf(7,2)"),
    ("two_math_recipe","local shared=13 local function leaf(x,y) return (x+1)*2 end return leaf(7,2)"),
    ("three_math_recipe","local shared=13 local function leaf(x,y) return (x+1)*2-3 end return leaf(7,2)"),
    ("four_math_recipe","local shared=13 local function leaf(x,y) return ((x+1)*2-3)%5 end return leaf(7,2)"),
    ("branchless_dag","local shared=13 local function leaf(x,y) return (x-y)*(x+y) end return leaf(7,2)"),
    ("capture_recipe","local shared=13 local function leaf(x,y) return (shared+x)*2 end return leaf(7,2)"),
    ("new_table_identity","local shared=13 local function leaf(x,y) return {} end local a=leaf(7,2) local b=leaf(7,2) return a~=b,next(a)==nil,next(b)==nil"),
    ("nil_operand_error","local shared=13 local function leaf(x,y) return x+1 end local ok,value=pcall(leaf,nil,2) return ok,type(value)"),
    ("metamethod_add_trace","local shared=13 local function leaf(x,y) return x+1 end local log={} local t=setmetatable({},{__add=function(_,v) log[#log+1]='A' return v+3 end}) local result=leaf(t,2) return result,table.concat(log)"),
    ("metamethod_concat_trace","local shared=13 local function leaf(x,y) return x .. 3 end local log={} local t=setmetatable({},{__concat=function() log[#log+1]='C' return 'joined' end}) local result=leaf(t,2) return result,table.concat(log)"),
    ("same_function_reentry","local shared=13 local function leaf(x,y) return x+1 end local log={} local t=setmetatable({},{__add=function(_,v) log[#log+1]='A' return leaf(7,2)+v end}) local result=leaf(t,2) return result,table.concat(log)"),
    ("native_metamethod_suspend_rules","local shared=13 local function leaf(x,y) return x+1 end local t=setmetatable({},{__add=function() coroutine.yield('pause') return 9 end}) local c=coroutine.create(function() return leaf(t,2) end) local a,b=coroutine.resume(c) if not a then return a,type(b),coroutine.status(c) end local d,e=coroutine.resume(c) return a,b,d,e,coroutine.status(c)"),
    ("multiple_results","local shared=13 local function leaf(x,y) return x,nil end return leaf(7,2)"),
    ("tuple_varargs","local shared=13 local function leaf(x,y,...) return ... end return leaf(7,2,nil,3)"),
    ("closure","local shared=13 local function leaf(x,y) return function() return x end end local f=leaf(7,2) return f()"),
    ("explicit_call","local shared=13 local function leaf(x,y) return math.abs(x) end return leaf(7,2)"),
    ("explicit_method","local shared=13 local function leaf(x,y) return (\"a\"):rep(x) end return leaf(7,2)"),
    ("if_branch","local shared=13 local function leaf(x,y) if x>3 then return y else return x end end return leaf(7,2)"),
    ("while_loop","local shared=13 local function leaf(x,y) local z=0 while z<x do z=z+1 end return z end return leaf(7,2)"),
    ("repeat_loop","local shared=13 local function leaf(x,y) local z=0 repeat z=z+1 until z>=x return z end return leaf(7,2)"),
    ("numeric_loop","local shared=13 local function leaf(x,y) local z=0 for i=1,x do z=z+i end return z end return leaf(7,2)"),
    ("generic_region","local shared=13 local function leaf(x,y) local z=0 for k,v in ipairs({2,3}) do z=z+k*v end return z end return leaf(7,2)"),
    ("local_declaration","local shared=13 local function leaf(x,y) local z=x return z+1 end return leaf(7,2)"),
    ("slot_write","local shared=13 local function leaf(x,y) x=x+1 return x end return leaf(7,2)"),
    ("capture_write","local shared=13 local function leaf(x,y) shared=x return shared end return leaf(7,2)"),
    ("table_index","local shared=13 local function leaf(x,y) local t={x} return t[1] end return leaf(7,2)"),
    ("and_control","local shared=13 local function leaf(x,y) return x and y end return leaf(7,2)"),
    ("or_control","local shared=13 local function leaf(x,y) return x or y end return leaf(7,2)"),
    ("no_result","local shared=13 local function leaf(x,y)  end return leaf(7,2)"),
    ("single_unary","local shared=13 local function leaf(x,y) return -x end return leaf(7,2)"),
];

#[test]
fn terminal_source_corpus_matches_native_without_weakening_generic_cases() {
    use crate::cell_vm::{self,Family};
    let config=crate::bytecode_vm::BytecodeVmConfig::default();
    for lua51 in [false,true] {
        for (index,(name,source)) in TERMINAL_SOURCES.iter().enumerate() {
            let generated=protected_with(source,lua51,8900+index as u64,&|graph,seed|cell_vm::render_configured(Family::Mica,graph,seed,&config).unwrap());
            assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute(source,lua51),"{name}/{lua51}");
        }
    }
}

const TERMINAL_EXPECTATIONS:&[bool]=&[true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,true,false,false,false,false,false,false,false,false,false,false,false,false,false,false,false,false,false,false];

#[test]
fn terminal_eligibility_matches_actual_normalized_leaf_shapes() {
    for lua51 in [false,true] {
        for (index,(name,source)) in TERMINAL_SOURCES.iter().enumerate() {
            let ast=luaris_ast::parse(source).unwrap();
            let program=language::compile_block(ast.nodes(),lua51).unwrap();
            let leaf=program.root.children.into_iter().next().expect("owned leaf prototype");
            let Body::Graph(mut graph)=leaf.body else { panic!("owned graph required") };
            language::specialize_recipes(&mut graph,&mut language::RecipeBudget::default()).unwrap();
            let plan=lower(graph,8900+index as u64).unwrap();
            let (driver,packets)=render_family(&[(&plan,73)],73,&crate::cell_vm::RenderPolicy::default()).unwrap();
            assert_eq!(driver.contains("MICA_TERMINAL"),TERMINAL_EXPECTATIONS[index],"{name}/{lua51}/{plan:?}");
            if TERMINAL_EXPECTATIONS[index] {
                assert!(!driver.contains("local banks={}"));
                assert!(packets[0].ends_with(",1}"));
            }
        }
    }
}

#[test]
fn compact_terminal_metadata_preserves_lines_shapes_and_lossless_wide_records() {
    for (header,operation) in [(0,0),(4095,4095),(4096,4096),(16383,16383),(16384,16383),(16383,16384),(16384,16384),(1_000_000,900_000),(1_073_741_823,1_073_741_822)] {
        let wide=header>=16384 || operation>=16384;
        let row=super::render::terminal_record(17,header,operation,23,29,&[31,37]).unwrap();
        assert_eq!(row.len(),if wide {8}else{6});assert_eq!(row[0],17);assert_eq!(&row[2..4],&[23,29]);
        if wide {assert_eq!(&row[1..2],&[-1]);assert_eq!(&row[4..],&[header as i64,operation as i64,31,37]);}
        else {assert_eq!(row[1],((header*16384+operation)*4) as i64);assert_eq!(&row[4..],&[31,37]);}
        for lua51 in [false,true] {
            let output=protected_with("return 7",lua51,73,&|graph,seed| {
                let mut plan=lower(graph,seed).unwrap();plan.blocks[0].source_line=header;
                for step in &mut plan.blocks[0].steps {if let Step::Evaluate {source_line,..}=step {*source_line=operation;}}
                let (driver,packets)=render_family(&[(&plan,seed)],seed,&Default::default()).unwrap();
                let driver=driver.replace("\r\n","\n");
                let marker="local acc\n";assert_eq!(driver.matches(marker).count(),1);
                let driver=driver.replace(marker,&format!("assert(headerLine=={header} and operationLine=={operation} and headerSize=={},'terminal lines') {marker}",if wide {6}else{4}));
                format!("({driver})({})",packets[0])
            });
            assert_eq!(language::tests::execute(&output,lua51),language::tests::execute("return 7",lua51),"{header}/{operation}/{lua51}");
        }
    }
    if usize::BITS>63 {assert!(super::render::terminal_record(17,usize::MAX,0,23,29,&[]).is_err());}
}

#[test]
fn compact_terminal_rejects_invalid_headers_before_arithmetic_or_customer_callbacks() {
    for fault in ["R[2]='bad'","R[2]=false","R[2]=1073741824","R[2]=-2","R[2]=0/0","R[2]=1/0",
        "R[2]=setmetatable({},{__mod=function() error('HEADER_ARITHMETIC',0) end})",
        "R[2]=-1 R[5]=0 R[6]=false R.n=6",
        "R[2]=-1 R[5]=setmetatable({},{__mod=function() error('HEADER_ARITHMETIC',0) end}) R[6]=0 R.n=6",
        "R[2]=-1 R[5]=0 R[6]=0 R[7]=1 R[8]=1 R.n=8",
        "R[2]=-1 R[5]=1073741824 R[6]=0 R.n=6"] {
        for lua51 in [false,true] {
            let mut script=terminal_instrumented("return 7",lua51,true,false);
            let marker="local packed=R[2]";assert_eq!(script.matches(marker).count(),1);
            script=script.replace(marker,&format!("{fault} {marker}"));
            script=terminal_setup(script,"env.__term_k=function() error('CUSTOMER',0) end", "local ok,value=pcall(F[1](U)) assert(not ok and value=='MICA_TERMINAL' and next(env.__term_words)==nil) return true");
            assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51),"{fault}/{lua51}");
        }
    }
}

#[test]
fn compact_terminal_header_type_callbacks_stop_before_lines_or_customer_values_after_denial() {
    for lua51 in [false,true] {for purge in [false,true] {for stop in 1..=3 {
        let mut script=terminal_instrumented("return 7",lua51,true,false);
        let marker="local packed=R[2]";assert_eq!(script.matches(marker).count(),1);
        let action=if purge {"alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end"}else{"live_key=18"};
        let wide=if stop==1 {""}else{"local immediate=R[5] R[2]=-1 R[5]=11 R[6]=23 R[7]=immediate R.n=7"};
        script=script.replace(marker,&format!("{wide} local originalType=__cv_T local calls=0 __cv_T=function(value) local kind=originalType(value) calls=calls+1 if calls=={stop} then {action} end return kind end {marker}"));
        script=terminal_setup(script,"env.__term_k=function() error('CUSTOMER',0) end","local value=F[1](U)() assert(next(env.__term_words)==nil) return value");
        assert_eq!(language::tests::execute(&script,lua51),"string\tVM_STOP\nN\t1\n","{lua51}/{purge}/{stop}");
    }}}
}

#[test]
fn terminal_partial_prefix_wipe_handles_missing_zero_and_inaccurate_lengths() {
    let plan=lower(owned_graph("return 7"),73).unwrap();
    let (template,_)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    let start=template.find("local function wipe_terminal(row)").unwrap();
    let tail=&template[start..];
    let end=tail.find("return function(packet)").unwrap();
    let wipe=tail[..end].replace("wipe_terminal","wipe");
    for length in ["nil","0","2","5"] {
        let source=format!("{wipe}\nlocal r={{11,22,33}} r.n={length} wipe(r) return next(r)==nil");
        for lua51 in [false,true] {
            assert_eq!(language::tests::execute(&source,lua51),language::tests::execute("return true",lua51));
        }
    }
}

#[test]
fn terminal_policy_paths_keep_lanes_chaining_decoys_and_intense_records() {
    use crate::cell_vm::RenderPolicy;
    let policies=[
        (false,false,0,false,1),(false,true,2,false,2),(false,true,2,true,3),(true,false,2,false,4),
        (true,true,2,true,4),(true,true,0,false,1),(false,false,3,true,4),(true,false,1,true,2),
    ];
    let source="local function leaf(x) return (x+1)*2 end return leaf(7)";
    for (intense_structure,state_chaining,decoy_block_count,poison_decoys,dispatch_lanes) in policies {
        let policy=RenderPolicy { intense_structure,state_chaining,decoy_block_count,poison_decoys,dispatch_lanes };
        for lua51 in [false,true] {
            let generated=protected_with(source,lua51,73,&|mut graph,seed| {
                language::specialize_recipes(&mut graph,&mut language::RecipeBudget::default()).unwrap();
                render_configured(&lower(graph,seed).unwrap(),seed,&policy).unwrap()
            });
            assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute(source,lua51));
        }
    }
}

#[test]
fn terminal_role_is_seeded_reproducible_and_not_a_handler_code() {
    let ast=luaris_ast::parse("return 7").unwrap();
    let Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
    let plan=lower(graph,73).unwrap();
    for seed in 1..=32 {
        let policy=crate::cell_vm::RenderPolicy { decoy_block_count:2,poison_decoys:seed%2==0,dispatch_lanes:(seed%4+1)as u8,..Default::default() };
        let a=render_family(&[(&plan,seed)],seed,&policy).unwrap();
        let b=render_family(&[(&plan,seed)],seed,&policy).unwrap();
        assert_eq!(a,b);
        let after=a.0.split("local terminal_role=").nth(1).unwrap();
        let role=after.chars().take_while(char::is_ascii_digit).collect::<String>();
        assert!(!role.is_empty());
        assert!(!a.0.contains(&format!("code=={role} then")));
    }
}

fn terminal_instrumented(source:&str,lua51:bool,intense:bool,origins:bool)->String {
    terminal_instrumented_mode(source,lua51,intense,origins,false)
}

fn terminal_instrumented_mode(source:&str,lua51:bool,intense:bool,origins:bool,global_read:bool)->String {
    let policy=crate::cell_vm::RenderPolicy { intense_structure:intense,..Default::default() };
    let mut generated=protected_with(source,lua51,73,&|mut graph,seed| {
        language::specialize_recipes(&mut graph,&mut language::RecipeBudget::default()).unwrap();
        if global_read {
            assert_eq!(graph.blocks.len(),1);
            assert_eq!(graph.blocks[0].instructions.len(),1);
            assert!(matches!(graph.blocks[0].instructions[0].operation,language::Operation::Constant(_)));
            graph.blocks[0].instructions[0].operation=language::Operation::ReadGlobal(language::ConstantId(1));
        }
        let mut plan=lower(graph,seed).unwrap();
        if origins {
            plan.blocks[0].source_line=11;
            for step in &mut plan.blocks[0].steps { if let Step::Evaluate {source_line,..}=step {*source_line=23;} }
        }
        render_configured(&plan,seed,&policy).unwrap()
    });
    assert!(generated.contains("local R=spare or {} spare=nil __cv_O(R)"));
    generated=generated.replace("local alive=true","local owned={} local live_key=17 local alive=true");
    generated=generated.replace("check=function() return alive end","check=function() return alive and live_key==17 end");
    generated=generated.replace("own=function(t) return t end","own=function(t) owned[#owned+1]=t if env.__term_own then env.__term_own(t) end return t end");
    generated=generated.replace("local R=spare or {} spare=nil __cv_O(R)","local R=spare or {} spare=nil env.__term_words=R env.__term_ctx=ctx if env.__term_zero then R.n=0 end __cv_O(R)");
    generated=generated.replace("if not fetch(ctx,terminal,R,104729) then","env.__term_fetch=true local allowed=fetch(ctx,terminal,R,104729) env.__term_fetch=false if not allowed then");
    generated=generated.replace("byte=string.byte","byte=function(blob,index) local value=string.byte(blob,index) if env.__term_fetch and env.__term_armed and env.__term_event=='byte' then env.__term_hook() end return value end");
    generated=generated.replace("type=type,floor=math.floor","type=function(value) local kind=type(value) if env.__term_fetch and env.__term_armed and env.__term_event=='type' then env.__term_hook() end return kind end,floor=math.floor");
    generated=generated.replace("K=function(i) return constants[i] end","K=function(i) local value=constants[i] if env.__term_k then return env.__term_k(i,value) end return value end");
    generated=generated.replace("pack=P,unpack=UN","pack=function(...) local values=P(...) if env.__term_pack then return env.__term_pack(values) end return values end,unpack=UN");
    generated=generated.replace("L=L,U=U,K=","L=L,U=(env.__term_capture or U),K=");
    generated=generated.replace("environment=env,byte=","environment=(env.__term_env or env),byte=");
    let nonce="local nonce=generations[id] local count=counts[id]";
    assert!(generated.contains(nonce));
    generated=generated.replace(nonce,&format!("{nonce} env.__term_generations=generations env.__term_cipher=cipher env.__term_tags=tags env.__term_witness=witnesses"));
    generated
}

fn terminal_setup(mut generated:String,setup:&str,tail:&str)->String {
    assert!(generated.contains("local U={}\n") && generated.contains("return F[1](U)(...)"));
    generated=generated.replace("local U={}\n",&format!("{setup}\nlocal U={{}}\n"));
    generated.replace("return F[1](U)(...)",tail)
}

#[test]
fn terminal_cold_and_cached_partial_reads_clear_nil_or_zero_lengths_on_denial_and_purge() {
    for lua51 in [false,true] { for intense in [false,true] { for zero in [false,true] { for purge in [false,true] { for cached in [false,true] {
        for (stop,prefix) in if cached {vec![(4,0),(5,1),(6,2)]} else {vec![(1,0),(6,1),(11,2)]} {
            let event=if cached {"type"} else {"byte"};
            let action=if purge {"alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end"} else {"live_key=18"};
            let setup=format!("env.__term_zero={zero} env.__term_event='{event}' env.__term_armed=false local calls=0 local hit=false env.__term_hook=function() calls=calls+1 if calls=={stop} then hit=true assert(#env.__term_words=={prefix}) {action} end end");
            let prime=if cached {"assert(run()==7)"} else {""};
            let generation=if purge {"assert(env.__term_generations[1]==nil)"} else {"assert(env.__term_generations[1]==previous)"};
            let script=terminal_setup(terminal_instrumented("return 7",lua51,intense,false),&setup,&format!("local run=F[1](U) {prime} local previous=env.__term_generations and env.__term_generations[1] env.__term_armed=true local value=run() assert(hit and next(env.__term_words)==nil) {generation} return value"));
            assert_eq!(language::tests::execute(&script,lua51),"string\tVM_STOP\nN\t1\n","{lua51}/{intense}/{zero}/{purge}/{cached}/{stop}");
        }
    } } } } }
}

#[test]
fn terminal_registration_pack_and_native_lookup_denial_never_return_a_value() {
    let cases=[
        "env.__term_own=function(t) if t==env.__term_words then live_key=18 end end",
        "env.__term_pack=function(values) assert(next(env.__term_words)==nil) live_key=18 return values end",
        "env.__term_k=function(_,value) assert(next(env.__term_words)==nil) live_key=18 return value end",
        "env.__term_k=function(_,value) assert(next(env.__term_words)==nil) alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end return value end",
    ];
    for lua51 in [false,true] { for setup in cases {
        let script=terminal_setup(terminal_instrumented("return 7",lua51,true,false),setup,"local value=F[1](U)() assert(next(env.__term_words)==nil) return value");
        assert_eq!(language::tests::execute(&script,lua51),"string\tVM_STOP\nN\t1\n");
    } }
}

#[test]
fn terminal_operation_and_header_origins_survive_lookup_or_pack_errors() {
    for lua51 in [false,true] { for (setup,line,reason) in [
        ("env.__term_k=function() assert(next(env.__term_words)==nil) error('READ_ERROR',0) end",23,"READ_ERROR"),
        ("env.__term_pack=function() assert(next(env.__term_words)==nil) error('PACK_ERROR',0) end",11,"PACK_ERROR"),
    ] {
        let script=terminal_setup(terminal_instrumented("return 7",lua51,false,true),setup,&format!("local ok,value=pcall(F[1](U)) assert(not ok and value=='{reason}' and next(env.__term_words)==nil) return env.__term_ctx.line"));
        assert_eq!(language::tests::execute(&script,lua51),format!("number\t{line}\nN\t1\n"));
    } }
}

#[test]
fn terminal_lookup_yields_and_reentry_keep_fresh_scratch_and_rotating_records() {
    for lua51 in [false,true] { for deny in ["","live_key=18","alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end"] {
        let setup="env.__term_k=function(_,value) assert(next(env.__term_words)==nil and env.__term_ctx.line==23) coroutine.yield('lookup') return value end";
        let stop=!deny.is_empty();
        let result=if stop {"'VM_STOP'"} else {"7"};
        let script=terminal_setup(terminal_instrumented("return 7",lua51,true,true),setup,&format!("local run=F[1](U) local co=coroutine.create(run) local ok,value=coroutine.resume(co) assert(ok and value=='lookup' and next(env.__term_words)==nil) {deny} local ok,value=coroutine.resume(co) assert(ok and value=={result} and next(env.__term_words)==nil) return value"));
        assert_eq!(language::tests::execute(&script,lua51),if stop {"string\tVM_STOP\nN\t1\n"} else {"number\t7\nN\t1\n"});
    }
        let setup="local nested=false env.__term_k=function(_,value) assert(next(env.__term_words)==nil) if not nested then local words,ctx=env.__term_words,env.__term_ctx nested=true assert(env.__term_run()==7) nested=false assert(next(words)==nil) env.__term_words,env.__term_ctx=words,ctx end return value end";
        let script=terminal_setup(terminal_instrumented("return 7",lua51,true,false),setup,"local run=F[1](U) env.__term_run=run for i=1,10 do assert(run()==7) end return true");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51));
    }
}

#[test]
fn terminal_captures_and_environment_remain_live_and_customer_tables_stay_unowned() {
    for lua51 in [false,true] {
        let script=terminal_setup(terminal_instrumented("return token",lua51,true,false),"env.token=7","local run=F[1](U) local a=run() env.token=false local b=run() env.token=nil local c=run() return a,b,c");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return 7,false,nil",lua51));
        let script=terminal_setup(terminal_instrumented("return token",lua51,true,true),"env.__term_capture={{}} setmetatable(env.__term_capture[1],{__index=function() assert(next(env.__term_words)==nil and env.__term_ctx.line==23) live_key=18 return 9 end})","local value=F[1](U)() assert(next(env.__term_words)==nil) return value");
        assert_eq!(language::tests::execute(&script,lua51),"string\tVM_STOP\nN\t1\n");
        let script=terminal_setup(terminal_instrumented("return {}",lua51,false,false),"","local value=F[1](U)() for _,t in ipairs(owned) do assert(t~=value) end value[1]=7 alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end return value[1],next(env.__term_words)==nil");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return 7,true",lua51));
    }
}

#[test]
fn terminal_controller_faults_reject_role_region_phi_width_challenge_and_unknown_codes() {
    for lua51 in [false,true] { for fault in ["R[1]=R[1]+1","R[2]=1","R[2]=2","R.n=R.n+1","R[3]=R[3]+1","R[4]=0"] {
        let mut script=terminal_instrumented("return 7",lua51,true,false);
        // Instrumentation wraps fetch; inject before the unchanged role gate.
        let marker="if R.n<4 or R[1]~=terminal_role";
        assert!(script.contains(marker));script=script.replace(marker,&format!("{fault}\n{marker}"));
        script=terminal_setup(script,"","local ok,value=pcall(F[1](U)) assert(not ok and string.find(tostring(value),'MICA_',1,true) and next(env.__term_words)==nil) return true");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51),"{fault}/{lua51}");
    } }
}

#[test]
fn terminal_metamethod_revocation_and_capture_errors_stop_after_empty_scratch() {
    for lua51 in [false,true] { for purge in [false,true] {
        let action=if purge {"alive=false for _,t in ipairs(owned) do for key in pairs(t) do t[key]=nil end end"} else {"live_key=18"};
        let setup=format!("local effects=0 env.__term_argument=setmetatable({{}},{{__add=function(_,value) assert(next(env.__term_words)==nil) effects=effects+1 {action} return value+7 end}})");
        let source="local function leaf(x) return x+1 end return leaf(__term_argument)";
        let script=terminal_setup(terminal_instrumented(source,lua51,true,false),&setup,"local value=F[1](U)() assert(effects==1 and next(env.__term_words)==nil) return value");
        assert_eq!(language::tests::execute(&script,lua51),"string\tVM_STOP\nN\t1\n");
    }
        let setup="env.__term_capture={{}} setmetatable(env.__term_capture[1],{__index=function() assert(next(env.__term_words)==nil) error('CAPTURE_ERROR',0) end})";
        let script=terminal_setup(terminal_instrumented("return token",lua51,false,true),setup,"local ok,value=pcall(F[1](U)) assert(not ok and value=='CAPTURE_ERROR' and next(env.__term_words)==nil) return env.__term_ctx.line");
        assert_eq!(language::tests::execute(&script,lua51),"number\t23\nN\t1\n");
    }
}

#[test]
fn terminal_global_reads_keep_live_environment_lookup_and_its_error_origin() {
    for lua51 in [false,true] {
        let source="return '__term_env_key'";
        let setup="local value=7 env.__term_env=setmetatable({},{__index=function(_,key) assert(key=='__term_env_key' and next(env.__term_words)==nil and env.__term_ctx.line==23) return value end})";
        let script=terminal_setup(terminal_instrumented_mode(source,lua51,true,true,true),setup,"local run=F[1](U) local a=run() value=false local b=run() value=nil local c=run() return a,b,c");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return 7,false,nil",lua51));
        let setup="env.__term_env=setmetatable({},{__index=function() assert(next(env.__term_words)==nil) error('ENV_ERROR',0) end})";
        let script=terminal_setup(terminal_instrumented_mode(source,lua51,false,true,true),setup,"local ok,value=pcall(F[1](U)) assert(not ok and value=='ENV_ERROR' and next(env.__term_words)==nil) return env.__term_ctx.line");
        assert_eq!(language::tests::execute(&script,lua51),"number\t23\nN\t1\n");
    }
}

#[test]
fn terminal_nonce_witness_and_reader_replay_contracts_remain_fail_closed() {
    for lua51 in [false,true] {
        let script=terminal_setup(terminal_instrumented("return 7",lua51,true,false),"","local run=F[1](U) local previous for i=1,50 do assert(run()==7) local nonce=env.__term_generations[1] assert(nonce~=previous and next(env.__term_words)==nil) previous=nonce end return true");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51));
        for intense in [false,true] {
            let tail=format!("local run=F[1](U) assert(run()==7) local old={{}} for j,column in ipairs(env.__term_cipher) do old[j]=column[1] end local generation=env.__term_generations[1] local tag=env.__term_tags[1] assert(type(tag)=='number') assert(run()==7) for j,value in ipairs(old) do env.__term_cipher[j][1]=value end env.__term_tags[1]=tag {} local ok,value=pcall(run) assert(not ok and value=='{}') return true",if intense {"env.__term_generations[1]=generation"} else {""},if intense {"LUARIS_VM_WITNESS"} else {"LUARIS_VM_RECORD"});
            let script=terminal_setup(terminal_instrumented("return 7",lua51,intense,false),"",&tail);
            assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51));
        }
        let mut script=terminal_instrumented("return 7",lua51,true,false);
        let marker="local fetch=make_reader(packet[1])";
        assert!(script.contains(marker));
        script=script.replace(marker,"local damaged=packet[1][1][1] damaged[1]=damaged[1]%2147483646+1 local fetch=make_reader(packet[1])");
        script=terminal_setup(script,"local effects=0 env.__term_k=function(_,value) effects=effects+1 return value end","local ok,value=pcall(F[1](U)) assert(not ok and string.find(tostring(value),'LUARIS_VM_RECORD',1,true) and effects==0) return true");
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51));
    }
}

#[test]
fn terminal_decoy_rows_execute_the_selected_poison_or_bounded_reject_policy() {
    for lua51 in [false,true] { for poison in [false,true] { for lanes in [1,2,3,4] {
        let policy=crate::cell_vm::RenderPolicy { intense_structure:true,poison_decoys:poison,decoy_block_count:2,dispatch_lanes:lanes,..Default::default() };
        let mut script=protected_with("return 7",lua51,73,&|graph,seed|render_configured(&lower(graph,seed).unwrap(),seed,&policy).unwrap());
        // Point the actual terminal reader at an authenticated decoy row.
        script=script.replace("local terminal=packet[10] ","local terminal=2 ");
        let tail=format!("local ok,value=pcall(F[1](U)) return ok,value=='{}'",if poison {"MICA_POISON"} else {"MICA_DECOY"});
        script=terminal_setup(script,"",&tail);
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return false,true",lua51),"{lua51}/{poison}/{lanes}");
    } } }
}

#[test]
fn terminal_challenge_check_follows_the_explicit_state_chaining_policy() {
    for chaining in [false,true] { for lua51 in [false,true] {
        let policy=crate::cell_vm::RenderPolicy { state_chaining:chaining,..Default::default() };
        let mut script=protected_with("return 7",lua51,73,&|graph,seed|render_configured(&lower(graph,seed).unwrap(),seed,&policy).unwrap());
        let marker="if R.n<4 or R[1]~=terminal_role";assert_eq!(script.matches(marker).count(),1);
        script=script.replace(marker,&format!("R[3]=R[3]+1\n{marker}"));
        script=terminal_setup(script,"","local ok,value=pcall(F[1](U)) return ok,value");
        let expected=if chaining {"return false,'MICA_CHAIN'"} else {"return true,7"};
        assert_eq!(language::tests::execute(&script,lua51),language::tests::execute(expected,lua51));
    } }
}

#[test]
fn terminal_and_generic_packets_share_a_family_driver_without_state_crossing() {
    for lua51 in [false,true] {
        let source_a="return 7"; let source_b="local x=1 return x+2";
        let make_plan=|source:&str| {
            let ast=luaris_ast::parse(source).unwrap();
            let Body::Graph(graph)=language::compile_block(ast.nodes(),lua51).unwrap().root.body else {panic!()};
            lower(graph,73).unwrap()
        };
        let a=make_plan(source_a);let b=make_plan(source_b);
        let (driver,packets)=render_family(&[(&a,73),(&b,991)],73,&crate::cell_vm::RenderPolicy::default()).unwrap();
        assert!(driver.contains("MICA_TERMINAL") && driver.contains("local banks={}"));
        for (index,source) in [source_a,source_b].iter().enumerate() {
            let script=protected_with(source,lua51,73,&|_,_|format!("({driver})({})",packets[index]));
            assert_eq!(language::tests::execute(&script,lua51),language::tests::execute(source,lua51));
        }
    }
}

#[test]
fn terminal_eligibility_does_not_hide_malformed_homes_phi_regions_or_extra_operations() {
    for case in 0..9 {
        let ast=luaris_ast::parse("return 7").unwrap();
        let Body::Graph(graph)=language::compile_block(ast.nodes(),false).unwrap().root.body else {panic!()};
        let mut plan=lower(graph,73).unwrap();
        match case {
            0=>plan.capacity=2,
            1=>plan.entry=BlockId(1),
            2=>plan.blocks[0].parameters.push(Spill(1)),
            3=>plan.blocks[0].region=Some(RegionId(0)),
            4=>plan.blocks[0].steps[1]=Step::Save(Spill(2)),
            5=>plan.blocks[0].control=Control::ReturnTuple(Spill(1)),
            6=>plan.blocks[0].steps.push(Step::Clear),
            7=>plan.regions.push(IterRegion { arity:1,entry:BlockId(0),body:BlockId(0),after:BlockId(0),parent:None }),
            8=>if let Step::Evaluate {produces,..}=&mut plan.blocks[0].steps[0] {*produces=false;},
            _=>unreachable!(),
        }
        let result=render_family(&[(&plan,73)],73,&crate::cell_vm::RenderPolicy::default());
        if case==1 || case==8 {assert!(result.is_err());}
        else {assert!(!result.unwrap().0.contains("MICA_TERMINAL"),"case{case}");}
    }
}

// Physical packed-move prototype gates. The unchanged-row control is test-only;
// it is not a public compiler option or an alternate customer execution path.
fn packed_eval(kind: KernelKind, operands: &[usize], immediates: &[i64], line: usize) -> Step {
    Step::Evaluate { kind, takes_accumulator: !operands.is_empty(),
        other_operands: operands.iter().skip(1).map(|&slot|Spill(slot)).collect(),
        immediates: immediates.to_vec(), produces: kind.shape().2, source_line: line }
}
fn packed_plan(steps: Vec<Step>, capacity: usize, control: Control) -> Plan {
    Plan { entry: BlockId(0), capacity, regions: vec![], blocks: vec![AccBlock {
        parameters: vec![], region: None, source_line: 53, steps, control }] }
}
fn packed_call_plan() -> Plan {
    packed_plan(vec![packed_eval(KernelKind::Constant,&[],&[1],50), Step::Save(Spill(1)),
        Step::Load(Spill(1)), packed_eval(KernelKind::CallFixed(0,language::CallResults::None),&[1],&[],51), Step::Clear,
        Step::Load(Spill(1)), packed_eval(KernelKind::CallFixed(0,language::CallResults::One),&[1],&[],52), Step::Save(Spill(2))],
        2,Control::ReturnOne(Spill(2)))
}
fn packed_binary_plan() -> Plan {
    packed_plan(vec![packed_eval(KernelKind::Constant,&[],&[1],80),Step::Save(Spill(1)),
        packed_eval(KernelKind::Constant,&[],&[2],81),Step::Save(Spill(2)),Step::Load(Spill(1)),
        packed_eval(KernelKind::Binary(language::Binary::Add),&[1,2],&[],82),
        Step::Retire(Spill(1)),Step::Retire(Spill(2)),Step::Save(Spill(1))],
        2,Control::ReturnOne(Spill(1)))
}
fn packed_site_count(plan: &Plan) -> usize {
    if super::render::terminal_kernel_for_test(plan) { return 0; }
    plan.blocks.iter().map(|block| {
        let mut at=0; let mut count=0;
        while at<block.steps.len() {
            if let Some(window)=super::render::packed_window(&block.steps,at,plan.capacity) {
                count+=1; at=window.end;
            } else {at+=1;}
        }
        count
    }).sum()
}
fn packed_fixture(plan: &Plan, lua51: bool, folded: bool,
    policy: &crate::cell_vm::RenderPolicy, setup: &str, finish: &str) -> String {
    let (mut driver,packets)=if folded {super::render::render_family_forced(&[(plan,73)],73,policy)}
        else {super::render::render_family_unpacked(&[(plan,73)],73,policy)}.unwrap();
    let marker="local fetch=make_reader(packet[1])"; assert_eq!(driver.matches(marker).count(),1);
    driver=driver.replace(marker,"local __mica_observed_fetch=make_reader(packet[1]) local fetch=function(...) env.fetches=env.fetches+1 return __mica_observed_fetch(...) end");
    assert_eq!(driver.matches("local code=R[1]").count(),1);
    driver=driver.replace("local code=R[1]","env.words=R env.spills=S env.ctx=ctx local code=R[1]");
    // This observer is inside the unchanged native DO only. Reader/physical
    // boundary guard calls are counted separately and are expected to decrease.
    let native="do\nif not __cv_G()"; assert!(driver.contains(native));
    driver=driver.replace(native,"do\nlocal __mica_native_check=__cv_G local function __cv_G() env.nativeChecks=env.nativeChecks+1 return __mica_native_check() end\nif not __cv_G()");
    driver=driver.replace("acc=nil end\n","acc=nil assert(acc==nil) env.clears=env.clears+1 end\n");
    let mut script=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packets[0]));
    let marker="K=function(i) return constants[i] end"; assert!(script.contains(marker));
    script=script.replace(marker,"K=function(i) assert((env.words.n or 0)==0) if env.khook then return env.khook(i) end if env.values then return env.values[i] end return env.probe end");
    script=script.replace("check=function() return alive end","check=function() env.checks=env.checks+1 return alive end");
    script=script.replace("own=function(t) return t end","own=function(t) assert(t~=env.customerResult) env.owned[#env.owned+1]=t return t end");
    let init=format!("env.owned={{}} env.fetches=0 env.checks=0 env.nativeChecks=0 env.clears=0 env.calls=0 {setup}\nlocal U={{}}\n");
    assert!(script.contains("local U={}\n")); script=script.replace("local U={}\n",&init);
    assert!(script.contains("return F[1](U)(...)")); script.replace("return F[1](U)(...)",finish)
}
fn packed_protected(source: &str, lua51: bool, seed: u64, policy: &crate::cell_vm::RenderPolicy) -> String {
    protected_with(source,lua51,seed,&|graph,packet_seed| {
        let plan=lower(graph,packet_seed).unwrap();
        let (driver,packets)=super::render::render_family_forced(&[(&plan,packet_seed)],packet_seed,policy).unwrap();
        format!("({driver})({})",packets[0])
    })
}
fn packed_numbers(output: &str) -> Vec<f64> {
    output.lines().filter_map(|line|line.strip_prefix("number\t")
        .map(|value|value.parse::<f64>().unwrap())).collect()
}

#[test]
fn packed_moves_select_all_bounded_shapes_and_keep_retire_before_save() {
    for load in [0usize,63] { for retires in 0..=2 { for suffix in 0..=2 {
        let mut steps=Vec::new(); if load!=0 {steps.push(Step::Load(Spill(load)));}
        let evaluate=steps.len(); steps.push(packed_eval(KernelKind::Binary(language::Binary::Add),&[63,62],&[],9));
        for slot in [63,62].into_iter().take(retires) {steps.push(Step::Retire(Spill(slot)));}
        if suffix==1 {steps.push(Step::Save(Spill(63)));} else if suffix==2 {steps.push(Step::Clear);}
        let selected=super::render::packed_window(&steps,0,63);
        if load==0 && retires==0 && suffix==0 {assert!(selected.is_none());continue;}
        let selected=selected.unwrap(); assert_eq!(selected.evaluate,evaluate); assert_eq!(selected.end,steps.len());
        let expected=load as i64+(if retires>0 {63*64}else{0})+(if retires>1 {62*4096}else{0})
            +(if suffix==1 {63*262144}else{0})+(if suffix==2 {16777216}else{0});
        assert_eq!(selected.descriptor,expected); assert!(selected.descriptor>0 && selected.descriptor<(1<<25));
        assert!(super::render::packed_window(&steps,0,64).is_none());
    }}}
    let mut steps=vec![packed_eval(KernelKind::ForAdvance,&[],&[1],7),Step::Clear];
    assert!(super::render::packed_window(&steps,0,1).is_some());
    steps[1]=Step::Save(Spill(1)); assert!(super::render::packed_window(&steps,0,1).is_none());
    let many=vec![packed_eval(KernelKind::Binary(language::Binary::Add),&[1,2],&[],7),
        Step::Retire(Spill(1)),Step::Retire(Spill(2)),Step::Retire(Spill(3)),Step::Save(Spill(1))];
    assert!(super::render::packed_window(&many,0,3).is_none());
    for invalid in [0usize,64,usize::MAX] {
        let steps=vec![Step::Load(Spill(invalid)),packed_eval(KernelKind::Unary(language::Unary::Not),&[1],&[],7),Step::Save(Spill(1))];
        assert!(super::render::packed_window(&steps,0,63).is_none());
    }
    for invalid in [Step::Retire(Spill(0)),Step::Save(Spill(0))] {
        let steps=vec![packed_eval(KernelKind::Constant,&[],&[1],7),invalid];
        assert!(super::render::packed_window(&steps,0,63).is_none());
    }
    let wide=vec![packed_eval(KernelKind::CallFixed(2,language::CallResults::None),&[1,2,3],&[],7),Step::Clear];
    assert!(super::render::packed_window(&wide,0,3).is_none());
}

#[test]
fn packed_moves_no_site_driver_packets_and_terminal_path_match_original_bytes() {
    let terminal=lower(owned_graph("return 7"),73).unwrap();
    let mut large=packed_call_plan();large.capacity=64;
    let wide=packed_plan(vec![packed_eval(KernelKind::CallFixed(2,language::CallResults::None),&[1,2,3],&[],7),Step::Clear],3,Control::ReturnNone);
    let boundary=Plan {entry:BlockId(0),capacity:1,regions:vec![],blocks:vec![
        AccBlock {parameters:vec![],region:None,source_line:7,steps:vec![packed_eval(KernelKind::Constant,&[],&[1],7)],control:Control::Jump(Edge {target:Target::Block(BlockId(1)),arguments:vec![],unwind:vec![]})},
        AccBlock {parameters:vec![],region:None,source_line:8,steps:vec![Step::Clear],control:Control::ReturnNone}]};
    for plan in [&terminal,&large,&wide,&boundary] {assert_eq!(packed_site_count(plan),0);}
    for seed in [73,334462] {for intense in [false,true] {
        let policy=crate::cell_vm::RenderPolicy {intense_structure:intense,state_chaining:true,
            decoy_block_count:2,poison_decoys:true,dispatch_lanes:4};
        let plans=[(&terminal,seed),(&large,seed+1),(&wide,seed+2),(&boundary,seed+3)];
        let actual=render_family(&plans,seed,&policy).unwrap();
        assert_eq!(actual,super::render::render_family_unpacked(&plans,seed,&policy).unwrap());
        assert!(!actual.0.contains("local __mica_load"));
        assert_eq!(actual,super::render::render_family_forced(&plans,seed,&policy).unwrap());
        let regular=packed_call_plan();let hybrid=[(&terminal,seed),(&regular,seed+1)];
        let a=super::render::render_family_forced(&hybrid,seed,&policy).unwrap();
        let b=super::render::render_family_unpacked(&hybrid,seed,&policy).unwrap();
        assert_eq!(a.1[0],b.1[0]); assert_ne!(a.1[1],b.1[1]);
        let start="local RET,ESC,CONT,BRK=";assert_eq!(a.0.split(start).next(),b.0.split(start).next());
        assert_eq!(a.0.matches("local __mica_load").count(),3,"one native handler per eligible kind");
    }}
}

#[test]
fn packed_moves_remove_real_reads_but_preserve_native_checks_and_exact_call_effects() {
    let plan=packed_call_plan();assert_eq!(packed_site_count(&plan),3);
    for lua51 in [false,true] {let mut counts=Vec::new();for folded in [false,true] {
        let setup="env.probe=function() assert(env.words.n==0) env.calls=env.calls+1 if env.calls==1 then return nil,false,'ignored' end return 42,nil,false end";
        let finish="local run=F[1](U) assert(run()==42) env.fetches=0 env.checks=0 env.nativeChecks=0 env.calls=0 local value=run() return value,env.fetches,env.nativeChecks,env.checks,env.calls";
        let output=language::tests::execute(&packed_fixture(&plan,lua51,folded,&Default::default(),setup,finish),lua51);
        let n=packed_numbers(&output);assert_eq!(n.len(),5,"{output}"); assert_eq!(n[0],42.0);
        assert_eq!(n[1],if folded {5.0}else{10.0});assert_eq!(n[4],2.0);counts.push(n);
    }assert!(counts[0][2]>0.0);assert_eq!(counts[0][2],counts[1][2]);assert!(counts[1][3]<counts[0][3]);}
}

#[test]
fn packed_moves_two_input_shared_home_retirement_and_nil_false_identity_are_exact() {
    for lua51 in [false,true] {
        let plan=packed_binary_plan();assert_eq!(packed_site_count(&plan),3);
        for folded in [false,true] {
            let setup="env.values={17,25}";
            let finish="local run=F[1](U) assert(run()==42) env.fetches=0 local value=run() return value,env.fetches,env.spills[1],env.spills[2]==nil";
            assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,folded,&Default::default(),setup,finish),lua51),
                language::tests::execute(if folded {"return 42,5,42,true"}else{"return 42,11,42,true"},lua51));
        }
        let plan=packed_plan(vec![packed_eval(KernelKind::Constant,&[],&[1],61),Step::Save(Spill(1))],2,Control::ReturnOne(Spill(1)));
        for value in ["nil","false","{}"] {
            let setup=format!("env.customerResult={value} env.probe=env.customerResult");
            let finish="local value=F[1](U)() return value==env.customerResult,type(value),env.words.n==0";
            let expected=format!("local value={value} return true,type(value),true");
            assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&Default::default(),&setup,finish),lua51),language::tests::execute(&expected,lua51));
        }
    }
}

#[test]
fn packed_moves_yield_reentry_errors_and_revoked_resume_do_not_commit_saved_results() {
    let plan=packed_call_plan();let policy=crate::cell_vm::RenderPolicy {intense_structure:true,..Default::default()};
    for lua51 in [false,true] {for deny in [false,true] {
        let setup="env.probe=function() assert(env.words.n==0) env.calls=env.calls+1 if env.calls==1 then coroutine.yield('pause') return nil,false end return 42 end";
        let revoke=if deny {"alive=false for _,t in ipairs(env.owned) do for k in pairs(t) do t[k]=nil end end"}else{""};
        let finish=format!("local run=F[1](U) local c=coroutine.create(run) local a,b=coroutine.resume(c) {revoke} local d,e=coroutine.resume(c) return a,b,d,e,env.calls,next(env.words)==nil");
        let expected=if deny {"return true,'pause',true,'VM_STOP',1,true"}else{"return true,'pause',true,42,2,false"};
        assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&policy,setup,&finish),lua51),language::tests::execute(expected,lua51));
    }
        let setup="env.probe=function() assert(env.words.n==0) env.calls=env.calls+1 if env.calls==1 then assert(env.reenter()==42) end return 42 end";
        let finish="local run=F[1](U) env.reenter=run return run(),env.calls,env.fetches";
        assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&policy,setup,finish),lua51),language::tests::execute("return 42,4,10",lua51));
        for failure in ["'EXPECTED'","{}"] {
            let setup=format!("env.failure={failure} env.probe=function() assert(env.words.n==0) error(env.failure,0) end");
            let finish="local ok,value=pcall(F[1](U)) return ok,value==env.failure,env.words.n==0,env.spills[2]==nil,env.ctx.line";
            assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&policy,&setup,finish),lua51),language::tests::execute("return false,true,true,true,51",lua51));
        }
    }
}

#[test]
fn packed_moves_bad_descriptor_width_and_address_fail_with_empty_scratch_before_call() {
    let plan=packed_call_plan();
    for lua51 in [false,true] {for (corrupt,error) in [
        ("R[R.n]=0","MICA_RECORD"),("R[R.n]=-1","MICA_RECORD"),("R[R.n]=33554432","MICA_RECORD"),
        ("R[R.n]=0.5","MICA_RECORD"),("R[R.n]='bad'","MICA_RECORD"),("R[R.n]=3","MICA_SPILL"),
        ("R[R.n]=262144+16777216","MICA_RECORD"),("R[R.n]=262144","MICA_RECORD"),
        ("R[R.n]=4096","MICA_RECORD"),("R.n=R.n+1 R[R.n]=0","MICA_RECORD")
    ] {
        let setup="env.probe=function() env.calls=env.calls+1 return 42 end";
        let finish="local ok,value=pcall(F[1](U)) return ok,value,env.calls,env.words.n==0 and env.words[1]==nil";
        let mut source=packed_fixture(&plan,lua51,true,&Default::default(),setup,finish);
        let marker="env.words=R env.spills=S env.ctx=ctx local code=R[1]";assert!(source.contains(marker));
        source=source.replace(marker,&format!("if R[2]==51 then {corrupt} end {marker}"));
        assert_eq!(language::tests::execute(&source,lua51),language::tests::execute(&format!("return false,'{error}',0,true"),lua51),"{lua51}/{corrupt}");
    }}
}

#[test]
fn packed_moves_real_effects_captures_regions_and_fault_origins_keep_native_order() {
    let sources=[
        "local n=0 local function add(v) n=n+v return n,nil,false end local a,b,c=add(2) add(3) return a,b,c,n",
        "local a,b=false,nil local function f() a,b=b,a return a,b end local x,y=f() local z,w=f() return x,y,z,w",
        "local log={} local t=setmetatable({},{__index=function(_,k) log[#log+1]=k return 2 end}) local x=t.a+t.b local y=t.c return x,y,table.concat(log,',')",
        "local n=0 for k,v in ipairs({2,3}) do for i=1,v do if i==2 then break end n=n+i end end return n,nil,false",
        "local function f() for i=1,2 do coroutine.yield(i,nil,false) end return 9 end local c=coroutine.create(f) local a,b,d,e=coroutine.resume(c) local h,i,j,k=coroutine.resume(c) local m,n=coroutine.resume(c) return a,b,d,e,h,i,j,k,m,n",
    ];
    for lua51 in [false,true] {for lanes in [1,4] {for source in sources {
        let policy=crate::cell_vm::RenderPolicy {intense_structure:lanes==4,state_chaining:lanes==4,
            decoy_block_count:2,poison_decoys:lanes==4,dispatch_lanes:lanes};
        let generated=packed_protected(source,lua51,73,&policy);
        assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute(source,lua51));
    }}}
    let source="local n=0\nfor i=1,2 do\n n=n+i\nend\nreturn nil+n";
    for lua51 in [false,true] {
        let generated=packed_protected(source,lua51,73,&Default::default()).replace("local result=execute(ctx)","local ok,result=pcall(execute,ctx) if not ok then return ctx.line end");
        assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute("return 5",lua51));
    }
}

#[test]
fn packed_moves_denial_inside_call_or_metamethod_prevents_every_postmove_write() {
    let plan=packed_binary_plan();let policy=crate::cell_vm::RenderPolicy::default();
    for lua51 in [false,true] {for purge in [false,true] {
        let denied=if purge {"for _,t in ipairs(env.owned) do for k in pairs(t) do t[k]=nil end end"}else{""};
        let setup=format!("local mt={{__add=function() assert(env.words.n==0) alive=false {denied} return 99 end}} env.values={{setmetatable({{}},mt),setmetatable({{}},mt)}}");
        let finish="local result=F[1](U)() return result,env.spills[1]==nil,env.spills[2]==nil";
        let expected=if purge {"return 'VM_STOP',true,true"}else{"return 'VM_STOP',false,false"};
        assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&policy,&setup,finish),lua51),language::tests::execute(expected,lua51));
    }}
}

#[test]
fn packed_moves_six_bit_addresses_execute_exactly_on_both_numeric_runtimes() {
    for lua51 in [false,true] {for clear in [false,true] {
        let mut plan=if clear {packed_call_plan()} else {packed_binary_plan()};
        plan.capacity=63;
        let remap=|slot:&mut Spill|slot.0=match slot.0 {1=>63,2=>62,other=>other};
        for step in &mut plan.blocks[0].steps {match step {
            Step::Load(slot)|Step::Save(slot)|Step::Retire(slot)=>remap(slot),
            Step::Evaluate {other_operands,..}=>for slot in other_operands {remap(slot)},
            Step::Clear=>{},
        }}
        if let Control::ReturnOne(slot)=&mut plan.blocks[0].control {remap(slot)} else {panic!()};
        let setup=if clear {"env.probe=function() env.calls=env.calls+1 return 42 end"}else{"env.values={17,25}"};
        let finish="local run=F[1](U) local first=run() env.fetches=0 local second=run() return first,second,env.fetches";
        assert_eq!(language::tests::execute(&packed_fixture(&plan,lua51,true,&Default::default(),setup,finish),lua51),language::tests::execute("return 42,42,5",lua51));
    }}
}

#[test]
fn packed_moves_each_load_kill_and_save_boundary_rechecks_current_owner() {
    let plan=packed_binary_plan();let policy=crate::cell_vm::RenderPolicy::default();
    let markers=[
        ("if __mica_load~=0 then if not __cv_G()","R[2]==82","false,false"),
        ("if __mica_r1~=0 then if not __cv_G()","ctx.line==82","false,false"),
        ("if __mica_r2~=0 then if not __cv_G()","ctx.line==82","true,false"),
        ("if __mica_save~=0 then if not __cv_G()","ctx.line==82","true,true"),
    ];
    for lua51 in [false,true] {for (marker,when,empty) in markers {
        let finish="local value=F[1](U)() return value,env.spills[1]==nil,env.spills[2]==nil";
        let mut source=packed_fixture(&plan,lua51,true,&policy,"env.values={17,25}",finish);
        assert!(source.contains(marker));
        let replacement=marker.replace("if not __cv_G()",&format!("if {when} then alive=false end if not __cv_G()"));
        source=source.replace(marker,&replacement);
        assert_eq!(language::tests::execute(&source,lua51),language::tests::execute(&format!("return 'VM_STOP',{empty}"),lua51),"{lua51}/{marker}");
    }}
}

#[test]
fn packed_moves_clear_boundary_cannot_run_after_current_owner_is_denied() {
    let plan=packed_call_plan();
    for lua51 in [false,true] {
        let finish="local value=F[1](U)() return value,env.calls,type(env.clear_before),env.clears";
        let mut source=packed_fixture(&plan,lua51,true,&Default::default(),"env.probe=function() env.calls=env.calls+1 return 42 end",finish);
        let marker="elseif __mica_clear then if not __cv_G()";assert!(source.contains(marker));
        source=source.replace(marker,"elseif __mica_clear then env.clear_before=acc alive=false if not __cv_G()");
        assert_eq!(language::tests::execute(&source,lua51),language::tests::execute("return 'VM_STOP',1,'function',0",lua51));
    }
}

fn packed_budget_plan(original_steps: usize) -> Plan {
    assert!(original_steps >= 2);
    let mut steps=vec![packed_eval(KernelKind::Constant,&[],&[1],61),Step::Save(Spill(1))];
    steps.extend(std::iter::repeat_with(||Step::Clear).take(original_steps-2));
    packed_plan(steps,2,Control::ReturnOne(Spill(1)))
}

#[test]
fn packed_moves_budget_is_overflow_safe_and_short_circuits_on_original_lengths() {
    use super::render::packing_budget;
    assert!(!packing_budget(64,[]));
    assert!(!packing_budget(64,[0,31,0,32]));
    assert!(packing_budget(64,[32,32]));
    assert!(packing_budget(64,[63,1]));
    assert!(packing_budget(64,[usize::MAX,usize::MAX]));
    assert!(packing_budget(64,[63,usize::MAX]));
    assert!(!packing_budget(usize::MAX,[usize::MAX-1]));
    assert!(packing_budget(usize::MAX,[usize::MAX-1,1]));
    assert!(packing_budget(0,std::iter::once_with(||panic!("zero budget must not inspect steps"))));
    assert!(packing_budget(64,[63,1].into_iter().chain(std::iter::once_with(||panic!("threshold already met")))));
}

#[test]
fn packed_moves_production_budget_keeps_63_step_bytes_and_packs_at_64_across_blocks() {
    let terminal=lower(owned_graph("return 7"),73).unwrap();
    for split in [false,true] {for count in [38,63,64] {for seed in [73,334462] {
        let mut plan=if split {packed_budget_plan(count/2)}else{packed_budget_plan(count)};
        if split {
            let tail=packed_budget_plan(count-count/2);
            plan.blocks[0].control=Control::Jump(Edge {target:Target::Block(BlockId(1)),arguments:vec![],unwind:vec![]});
            plan.blocks.extend(tail.blocks);
        }
        assert_eq!(plan.blocks.iter().map(|block|block.steps.len()).sum::<usize>(),count);
        assert!(packed_site_count(&plan)>0,"budget cases must have a strict eligible window");
        for intense in [false,true] {
            let policy=crate::cell_vm::RenderPolicy {intense_structure:intense,state_chaining:true,
                decoy_block_count:2,poison_decoys:true,dispatch_lanes:4};
            let plans=[(&terminal,seed),(&plan,seed+1)];
            let actual=render_family(&plans,seed,&policy).unwrap();
            let unchanged=super::render::render_family_unpacked(&plans,seed,&policy).unwrap();
            let forced=super::render::render_family_forced(&plans,seed,&policy).unwrap();
            assert_eq!(actual.1[0],unchanged.1[0],"existing terminal packet is unaffected");
            if count<64 {
                assert_eq!(actual,unchanged,"subthreshold group must be byte exact");
                assert_ne!(actual,forced,"forced test mode must actually exercise the same macro implementation");
                assert!(!actual.0.contains("local __mica_load"));
            } else {
                assert_eq!(actual,forced);assert_ne!(actual,unchanged);
                assert!(actual.0.contains("local __mica_load"));
            }
        }
    }}}
    // Reaching the budget never bypasses capacity or kernel-shape admission.
    let mut excluded=packed_budget_plan(64);excluded.capacity=64;
    assert_eq!(render_family(&[(&excluded,73)],73,&Default::default()).unwrap(),
        super::render::render_family_unpacked(&[(&excluded,73)],73,&Default::default()).unwrap());
}

#[test]
fn packed_moves_production_budget_admits_a_real_large_frontend_graph_in_both_runtimes() {
    let mut source=String::from("local x=0\n");
    for _ in 0..48 {source.push_str("x=x+1\n");}
    source.push_str("return x,nil,false");
    for lua51 in [false,true] {for seed in [73,334462] {
        let generated=protected_with(&source,lua51,seed,&|graph,packet_seed| {
            let plan=lower(graph,packet_seed).unwrap();
            let steps=plan.blocks.iter().map(|block|block.steps.len()).sum::<usize>();
            assert!(steps>=64 && plan.capacity<=63 && packed_site_count(&plan)>0,
                "real frontend graph must prove production admission, not merely use the forced test wrapper");
            let plans=[(&plan,packet_seed)];let policy=crate::cell_vm::RenderPolicy::default();
            let actual=render_family(&plans,packet_seed,&policy).unwrap();
            let unchanged=super::render::render_family_unpacked(&plans,packet_seed,&policy).unwrap();
            assert_ne!(actual.1,unchanged.1);assert!(actual.0.contains("local __mica_load"));
            format!("({})({})",actual.0,actual.1[0])
        });
        assert_eq!(language::tests::execute(&generated,lua51),language::tests::execute(&source,lua51));
    }}
}


#[test]
fn scalar_channel_shared_corpus_covers_fifty_two_programs() {
    crate::cell_vm::iolite::tests::scalar_shared_corpus(crate::bytecode_vm::VmImplementation::Mica);
}
#[test]
fn scalar_channel_preserves_arity_identity_and_genuine_tuples() {
    crate::cell_vm::iolite::tests::scalar_shared_arity_and_identity(crate::bytecode_vm::VmImplementation::Mica);
}
#[test]
fn scalar_channel_preserves_nested_iterator_returns_break_and_continue() {
    crate::cell_vm::iolite::tests::scalar_shared_nested_returns(crate::bytecode_vm::VmImplementation::Mica);
}
#[test]
fn scalar_channel_preserves_yield_identity_reentry_and_error_objects() {
    crate::cell_vm::iolite::tests::scalar_shared_yield_reentry_and_errors(crate::bytecode_vm::VmImplementation::Mica);
}
#[test]
fn scalar_channel_preserves_explicit_original_line_mapping() {
    crate::cell_vm::iolite::tests::scalar_shared_mapped_errors(crate::bytecode_vm::VmImplementation::Mica);
}
#[test]
fn scalar_channel_avoids_result_pack_and_keeps_old_contexts_and_stop_data() {
    crate::cell_vm::iolite::tests::scalar_target_pack_fallback_and_stop_data(
        &|g,s|render(&lower(g,s).unwrap(),s).unwrap());
}
#[test]
fn scalar_channel_rejects_bad_modes_after_owner_gate() {
    crate::cell_vm::iolite::tests::scalar_target_bad_modes_and_denial(
        &|g,s|render(&lower(g,s).unwrap(),s).unwrap(),"MICA_RETURN");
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
        assert!(output.contains("MICA_FLOW"));
        let probe=format!("local ok,reason=pcall(function(...) {output}\nend) return ok,reason");
        assert_eq!(language::tests::execute(&probe,lua51),"boolean\tfalse\nstring\tMICA_RETURN\nN\t2\n",
            "generic malformed mode/{lua51}/{mode}");
    }}}
}

#[test]
fn scalar_terminal_preserves_all_three_return_owner_checkpoints_and_empty_scratch() {
    use crate::cell_vm::iolite::tests::scalar_target_fixture;
    for lua51 in [false,true] {for stop in 1..=3 {for purge in [false,true] {
        let setup=format!(r#"local owned={{}} local oldown=ctx.own
ctx.own=function(t) assert(type(t)=='table') owned[#owned+1]=t return oldown(t) end
local armed=false local hits=0 local oldcheck=ctx.check
ctx.check=function()
 if armed then hits=hits+1 env.__scalar_hits=hits if hits=={stop} then alive=false
  if {purge} then for _,t in ipairs(owned) do for k in pairs(t) do t[k]=nil end end end
 end end return oldcheck()
end
local oldone=ctx.one local function one(value)
 local result=oldone(value) assert(next(ctx.__scalar_words)==nil) armed=true return result,one
end ctx.one=one
"#);
        let output=scalar_target_fixture("return 7",lua51,&|g,s| {
            let output=render(&lower(g,s).unwrap(),s).unwrap();
            assert!(output.contains("MICA_TERMINAL"));
            assert_eq!(output.matches("local R=spare or {} spare=nil __cv_O(R)").count(),1);
            output.replace("local R=spare or {} spare=nil __cv_O(R)","local R=spare or {} spare=nil ctx.__scalar_words=R __cv_O(R)")
        },&setup);
        let output=output.replace("return F[1](U)(...)",&format!("local result=F[1](U)() assert(result=='VM_STOP' and env.__scalar_hits=={stop}) return true"));
        assert_eq!(language::tests::execute(&output,lua51),language::tests::execute("return true",lua51));
    }}}
}

#[test]
fn scalar_terminal_transports_customer_objects_without_owning_them() {
    use crate::cell_vm::iolite::tests::scalar_target_fixture;
    for lua51 in [false,true] {
        let setup=r#"local object=setmetatable({value=19},{__index=function() error('CUSTOMER_INDEX',0) end,__eq=function() error('CUSTOMER_EQUALITY',0) end})
env.__scalar_customer=object local oldown=ctx.own
ctx.own=function(t) assert(not rawequal(t,object),'owned customer result') return oldown(t) end
ctx.K=function() return object end"#;
        let output=scalar_target_fixture("return 7",lua51,&|g,s|render(&lower(g,s).unwrap(),s).unwrap(),setup);
        let output=output.replace("return F[1](U)(...)","local result=F[1](U)() return rawequal(result,env.__scalar_customer),rawget(result,'value')");
        assert_eq!(language::tests::execute(&output,lua51),"boolean\ttrue\nnumber\t19\nN\t2\n");
    }
}

#[test]
fn terminal_scratch_reuse_is_clean_bounded_and_excludes_suspended_or_failed_activations() {
    let plan=lower(owned_graph("return 7"),73).unwrap();
    let (driver,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    crate::cell_vm::iolite::tests::terminal_scratch_reuse(&driver,&packets[0]);
}
