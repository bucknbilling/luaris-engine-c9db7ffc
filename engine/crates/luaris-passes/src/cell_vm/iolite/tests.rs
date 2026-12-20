use super::*;
use crate::onyx_vm::language::{self, Body, CaptureRoute, Program, Prototype, SlotId};

fn graph(source: &str, lua51: bool) -> Graph {
    let ast = luaris_ast::parse(source).unwrap();
    match language::compile_block(ast.nodes(), lua51)
        .unwrap()
        .root
        .body
    {
        Body::Graph(graph) => graph,
        Body::External(_) => panic!("expected an owned language graph"),
    }
}

/// Exercise the target expression against the outer context ABI, including
/// actual native for loops, recursive child closures, and live capture cells.
pub(crate) fn harness_with(
    program: Program,
    seed: u64,
    target: &dyn Fn(Graph, u64) -> String,
) -> String {
    fn factory(
        proto: Prototype,
        seed: u64,
        factories: &mut Vec<String>,
        target: &dyn Fn(Graph, u64) -> String,
    ) -> usize {
        let id = factories.len() + 1;
        factories.push(String::new());
        let routes = proto
            .children
            .iter()
            .map(|p| p.captures.clone())
            .collect::<Vec<_>>();
        let children = proto
            .children
            .into_iter()
            .enumerate()
            .map(|(i, p)| factory(p, seed.wrapping_add(i as u64 + 1), factories, target))
            .collect::<Vec<_>>();
        let Body::Graph(graph) = proto.body else {
            panic!("the VM harness never substitutes an external machine");
        };
        let arities = graph
            .regions
            .iter()
            .map(|r| r.arity)
            .collect::<HashSet<_>>();
        let target = target(graph, seed);
        let mut out = format!("F[{id}]=function(U) local execute={target}\nlocal constants={{{}}}\nreturn function(...) local incoming=P(...) local L={{}}\n", proto.constants.join(","));
        for parameter in 1..=proto.parameters {
            writeln!(
                out,
                "L[{parameter}]={} ",
                if proto.cells.contains(&SlotId(parameter)) {
                    format!("{{incoming[{parameter}]}}")
                } else {
                    format!("incoming[{parameter}]")
                }
            )
            .unwrap();
        }
        writeln!(out,"local ctx={{L=L,U=U,K=function(i) return constants[i] end,varargs=P(UN(incoming,{},incoming.n)),pack=P,unpack=UN,check=function() return alive end,own=function(t) return t end,number=tonumber,type=type,floor=math.floor,interpolate=string.format,fail=error,cell=function(value) return {{value}} end,STOP=STOP,environment=env,byte=string.byte,line=1,iterate={{}}}}",proto.parameters+1).unwrap();
        out.push_str("ctx.childFactory=function(id)\n");
        for (index, child) in children.into_iter().enumerate() {
            let cells = routes[index]
                .iter()
                .map(|route| match route {
                    CaptureRoute::ParentCell(slot) => format!("L[{}]", slot.0),
                    CaptureRoute::ParentUpvalue(slot) => format!("U[{}]", slot.0),
                })
                .collect::<Vec<_>>()
                .join(",");
            writeln!(
                out,
                "{} id=={} then return F[{child}]({{{cells}}})",
                if index == 0 { "if" } else { "elseif" },
                index + 1
            )
            .unwrap();
        }
        if !routes.is_empty() {
            out.push_str("end\n");
        }
        out.push_str("error('bad child',0) end\n");
        for arity in arities {
            let names = (1..=arity)
                .map(|i| format!("v{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let carrier = if arity > 32 { "local carrier={} " } else { "" };
            let stage = if arity > 32 {
                (1..=arity)
                    .map(|i| format!("carrier[{i}]=v{i} "))
                    .collect::<String>()
            } else {
                String::new()
            };
            let args = if arity > 32 {
                format!("UN(carrier,1,{arity})")
            } else {
                names.clone()
            };
            writeln!(out,"ctx.iterate[{arity}]=function(tuple,line,callback) {carrier} ctx.line=line for {names} in UN(tuple,1,tuple.n) do if not ctx.check() then return STOP end {stage} local k,a,b,c=callback({args}) if k~=nil then return k,a,b,c end if not ctx.check() then return STOP end ctx.line=line end end").unwrap();
        }
        out.push_str("local result=execute(ctx) if result==STOP then return 'VM_STOP' end return UN(result,1,result.n) end end\n");
        factories[id - 1] = out;
        id
    }
    let free = program.root.free_names.clone();
    let mut factories = Vec::new();
    let root = factory(program.root, seed, &mut factories, target);
    let mut out = String::from("local UN=unpack or table.unpack local function P(...) return {n=select('#',...),...} end local env=(getfenv and getfenv()) or _ENV or _G local alive=true local STOP={} local F={}\n");
    out.push_str(&factories.join("\n"));
    out.push_str("local U={}\n");
    for (index, name) in free.iter().enumerate() {
        let name = crate::string_encrypt::lua_bytes(name.as_bytes());
        writeln!(out,"U[{}]=setmetatable({{}},{{__index=function() return env[{name}] end,__newindex=function(_,_,value) env[{name}]=value end}})",index+1).unwrap();
    }
    writeln!(out, "return F[{root}](U)(...)").unwrap();
    out
}

fn protected(source: &str, lua51: bool, seed: u64) -> String {
    protected_with(source, lua51, seed, &|graph, seed| {
        render(&lower(graph, seed).unwrap(), seed).unwrap()
    })
}

pub(crate) fn protected_with(
    source: &str,
    lua51: bool,
    seed: u64,
    target: &dyn Fn(Graph, u64) -> String,
) -> String {
    let _scope = luaris_ast::source_map::Scope::enter(source);
    let ast = luaris_ast::source_map::mark_original(luaris_ast::parse(source).unwrap());
    harness_with(
        language::compile_block(ast.nodes(), lua51).unwrap(),
        seed,
        target,
    )
}

#[test]
fn fifty_two_semantic_fixtures_execute_the_actual_iolite_backend_in_both_runtimes() {
    use language::tests::{execute, CASES};
    assert_eq!(CASES.len(), 52);
    for lua51 in [false, true] {
        for (index, (name, source)) in CASES.iter().enumerate() {
            let generated = protected(source, lua51, 0x10_117e + index as u64);
            assert_eq!(
                execute(&generated, lua51),
                execute(source, lua51),
                "{name}/{lua51}"
            );
        }
    }
}

#[test]
fn tokens_are_immutable_distinct_and_seeded_not_virtual_stack_positions() {
    let first = lower(graph("local a,b=1,2 return (a+b)*(a-b)", false), 7).unwrap();
    let second = lower(graph("local a,b=1,2 return (a+b)*(a-b)", false), 8).unwrap();
    let token_order = |p: &Plan| {
        p.blocks
            .iter()
            .flat_map(|b| {
                b.nodes
                    .iter()
                    .filter_map(|n| n.output.map(|t| (n.kernel.source_line, t)))
            })
            .collect::<Vec<_>>()
    };
    assert_ne!(token_order(&first), token_order(&second));
    for block in &first.blocks {
        let outputs = block
            .nodes
            .iter()
            .filter_map(|n| n.output)
            .collect::<Vec<_>>();
        assert_eq!(outputs.len(), outputs.iter().collect::<HashSet<_>>().len());
        assert!(block.nodes.iter().any(|n| !n.dependencies.is_empty()));
    }
    let mut tokens = Tokens::new(2, &mut Rng::new(7));
    assert_ne!(
        tokens.define(ValueId(0)).unwrap(),
        tokens.define(ValueId(1)).unwrap()
    );
    assert!(tokens.define(ValueId(0)).is_err());
    assert!(tokens.read(ValueId(9)).is_err());
}

#[test]
fn malformed_dependencies_outputs_and_control_edges_fail_before_emission() {
    let make = || lower(graph("local x=1 local y=2 return x+y", false), 7).unwrap();
    let mut plan = make();
    plan.blocks[0].nodes[0].dependencies.push(usize::MAX);
    assert!(render(&plan, 7).unwrap_err().contains("dependency"));
    let mut plan = make();
    let id = plan.blocks[0].nodes[0].id;
    plan.blocks[0].nodes[0].dependencies = vec![id];
    assert!(render(&plan, 7).unwrap_err().contains("dependency"));
    let mut plan = make();
    plan.blocks[0].nodes[0].output = Some(Token(plan.capacity + 1));
    assert!(render(&plan, 7).unwrap_err().contains("token"));
    let mut plan = make();
    plan.blocks[0].control = Control::Jump(Edge {
        target: Target::Block(BlockId(9999)),
        arguments: vec![],
        unwind: vec![],
    });
    assert!(render(&plan, 7).unwrap_err().contains("target"));
    let mut plan = make();
    let ids = plan.blocks[0]
        .nodes
        .iter()
        .take(2)
        .map(|n| n.id)
        .collect::<Vec<_>>();
    plan.blocks[0].nodes[0].dependencies = vec![ids[1]];
    plan.blocks[0].nodes[1].dependencies = vec![ids[0]];
    assert!(render(&plan, 7).is_err());
}

#[test]
fn decoder_scratch_is_empty_before_customer_calls_errors_and_suspension() {
    use language::tests::execute;
    let setup="local function empty() local words=env.__iolite_test_words assert(words and words.n==0) for key in pairs(words) do assert(type(key)~='number') end end env.__iolite_test_probe=function() empty() return 42 end env.__iolite_test_fail=function() empty() error('EXPECTED',0) end env.__iolite_test_yield=function() empty() coroutine.yield('pause') empty() return 7 end";
    for lua51 in [false, true] {
        let mut generated = protected("return __iolite_test_probe()", lua51, 7);
        generated = generated.replace(
            "wipe(n)\n",
            "wipe(n) ctx.environment.__iolite_test_words=n\n",
        );
        generated = generated.replace("local U={}\n", &format!("{setup}\nlocal U={{}}\n"));
        assert_eq!(execute(&generated, lua51), "number\t42\nN\t1\n");
        let mut generated = protected("return __iolite_test_fail()", lua51, 8);
        generated = generated.replace(
            "wipe(n)\n",
            "wipe(n) ctx.environment.__iolite_test_words=n\n",
        );
        generated = generated.replace("local U={}\n", &format!("{setup}\nlocal U={{}}\n"));
        generated=generated.replace("return F[1](U)(...)","local ok=pcall(F[1](U)) return ok,env.__iolite_test_words.n,rawget(env.__iolite_test_words,1)");
        assert_eq!(
            execute(&generated, lua51),
            "boolean\tfalse\nnumber\t0\nnil\tnil\nN\t3\n"
        );
        let mut generated=protected("local c=coroutine.create(function() return __iolite_test_yield() end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e",lua51,9);
        generated = generated.replace(
            "wipe(n)\n",
            "wipe(n) ctx.environment.__iolite_test_words=n\n",
        );
        generated = generated.replace("local U={}\n", &format!("{setup}\nlocal U={{}}\n"));
        assert_eq!(
            execute(&generated, lua51),
            "boolean\ttrue\nstring\tpause\nboolean\ttrue\nnumber\t7\nN\t4\n"
        );
    }
}
#[test]
fn dataflow_epochs_parallel_edges_and_effect_order_survive_many_seeds() {
    use language::tests::execute;
    let source="local log={} local n=0 local t=setmetatable({},{__index=function(_,key) n=n+1 log[n]=key return n end}) local a,b=1,2 for i=1,5 do a,b=b,a local x=t[a] local y=t[b] log[#log+1]=x*10+y end return a,b,table.concat(log,',')";
    for lua51 in [false, true] {
        let expected = execute(source, lua51);
        for seed in [0, 1, 7, 83, u64::MAX] {
            assert_eq!(
                execute(&protected(source, lua51, seed), lua51),
                expected,
                "{lua51}/{seed}"
            );
        }
    }
}

#[test]
fn luau_control_regions_generalized_iterators_and_typed_expressions_execute() {
    use language::tests::execute;
    let cases = [
        "local n=0 for i=1,6 do if i%2==0 then continue end n+=i end return n",
        "local n,x=0,0 while x<6 do x+=1 if x%2==0 then continue end n+=x end return n",
        "local n,x=0,0 repeat x+=1 if x%2==0 then continue end n+=x until x==6 return n",
        "local n=0 for k,v in ipairs({2,3,5,7}) do if k==2 then continue end n+=v end return n",
        "local n=0 for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do if j==2 then break end n+=v*w end end return n",
        "for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do if k==2 then return v*w,nil,false end end end",
        "local t=setmetatable({4,5},{__iter=function(t) return next,t end,__metatable='hidden'}) local n=0 for k,v in t do n+=k*v end return n",
        "local it=setmetatable({},{__call=function(_,state,key) key=(key or 0)+1 if key<=3 then return key,key*2 end end}) local n=0 for k,v in it,nil,nil do n+=v end return n",
        "local function f() local n=0 for k,v in ipairs({2,3}) do coroutine.yield(k,nil,v) n+=v end return n end local c=coroutine.create(f) local a,b,h,d=coroutine.resume(c) local e,f1,g,h1=coroutine.resume(c) local i,j=coroutine.resume(c) return a,b,h,d,e,f1,g,h1,i,j",
        "local function f(x:number,...:number):...number return x,... end return f(3,4,5)",
        "local t={x=7} return (t::any).x",
        "local x=3 return if x>2 then 7 else 9",
        "local x=3 local s=`value {x} {false}` return s",
        "local function id<T>(x:T):T return x end return id(7)",
        "local n=0 local t=setmetatable({},{__index=function(_,key) n+=1 return function(self,x) return n,x end end}) local function arg() n+=10 return 4 end return t:f(arg())",
        "local fs={} for k,v in ipairs({2,3}) do if k==1 then fs[k]=function() v+=1 return v end else fs[k]=function() return v end end end return fs[1](),fs[1](),fs[2]()",
    ];
    for (index, source) in cases.into_iter().enumerate() {
        assert_eq!(
            execute(&protected(source, false, 1000 + index as u64), false),
            execute(source, false),
            "Luau case {index}"
        );
    }
}

#[test]
fn corruption_of_actual_emitted_words_fails_before_customer_effects() {
    use language::tests::execute;
    for lua51 in [false, true] {
        let generated=protected("print('CUSTOMER_EFFECT') return 7",lua51,7)
            .replace("byte=string.byte","byte=function(blob,index) local v=string.byte(blob,index) if index==1 then return v==117 and 33 or v+1 end return v end");
        let guarded = format!(
            "local ok,value=pcall(function(...) {generated} end) return ok,tostring(value)"
        );
        let actual = execute(&guarded, lua51);
        assert!(actual.contains("LUARIS_VM_RECORD"), "{actual}");
        assert!(!actual.contains("CUSTOMER_EFFECT"), "{actual}");
    }
}

#[test]
fn revocation_during_calls_metamethods_and_suspension_stops_before_commit() {
    use language::tests::execute;
    for lua51 in [false, true] {
        for (source,injection) in [
            ("local state=__iolite_test_state state.after=__iolite_test_kill() return 7","local state={} env.__iolite_test_state=state env.__iolite_test_kill=function() alive=false return 42 end"),
            ("local state=__iolite_test_state local value=state.trigger state.after=value return value","local state=setmetatable({},{__index=function() alive=false return 42 end}) env.__iolite_test_state=state"),
        ] {
            let mut generated=protected(source,lua51,73);
            generated=generated.replace("local U={}\n",&format!("{injection}\nlocal U={{}}\n"));
            generated=generated.replace("return F[1](U)(...)","local result=F[1](U)(...) return result,rawget(state,'after')");
            assert_eq!(execute(&generated,lua51),"string\tVM_STOP\nnil\tnil\nN\t2\n");
        }
        let source =
            "local state=__iolite_test_state coroutine.yield('pause') state.after=1 return 7";
        let mut generated = protected(source, lua51, 99);
        generated = generated.replace(
            "local U={}\n",
            "local state={} env.__iolite_test_state=state\nlocal U={}\n",
        );
        generated=generated.replace("return F[1](U)(...)","local run=F[1](U) local c=coroutine.create(run) local ok,value=coroutine.resume(c) alive=false local resumed,result=coroutine.resume(c) return ok,value,resumed,result,state.after");
        assert_eq!(
            execute(&generated, lua51),
            "boolean\ttrue\nstring\tpause\nboolean\ttrue\nstring\tVM_STOP\nnil\tnil\nN\t5\n"
        );
    }
}

#[test]
fn runtime_bank_allocations_are_bounded_independently_of_loop_iterations() {
    use language::tests::execute;
    for lua51 in [false, true] {
        let mut counts = Vec::new();
        let generated = protected("local limit=... local n=0 for i=1,limit do n=n+1 end return n", lua51, 7)
            .replace("local alive=true", "local allocations=0 local alive=true")
            .replace("own=function(t) return t end", "own=function(t) allocations=allocations+1 return t end")
            .replace("return F[1](U)(...)", "F[1](U)(...) return allocations");
        for limit in [1, 10, 10000] {
            counts.push(execute(&format!("local function entry(...) {generated} end return entry({limit})"), lua51));
        }
        assert_eq!(counts[0], counts[1]);
        assert_eq!(counts[1], counts[2]);
    }
}

#[test]
fn wide_calls_returns_and_generic_bindings_use_bounded_banks_without_local_overflow() {
    use language::tests::execute;
    let values = (1..=180)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let bindings = (1..=180)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let cases=[
        format!("local function f(...) return select('#',...),select(180,...) end return f({values})"),
        format!("local function f() return {values} end local t={{f()}} return #t,t[1],t[90],t[180]"),
        format!("local function iter(_,n) if n==nil then return {values} end end local result=0 for {bindings} in iter,nil,nil do result=v180 end return result"),
    ];
    for lua51 in [false, true] {
        for (index, source) in cases.iter().enumerate() {
            assert_eq!(
                execute(&protected(source, lua51, 250 + index as u64), lua51),
                execute(source, lua51),
                "wide {index}/{lua51}"
            );
        }
    }
}

#[test]
fn instruction_and_native_iteration_faults_keep_their_original_source_lines() {
    use language::tests::execute;
    for lua51 in [false, true] {
        for (source,line) in [
            ("local prefix=1\nlocal other=prefix+2\nreturn nil+other",3),
            ("local prefix=1\nlocal other=prefix+2\nfor key,value in false do\n return key,value\nend",3),
            ("local prefix=1\nlocal other=prefix+2\nlocal value={}\nreturn value:missing(other)",4),
        ] {
            let mut generated=protected(source,lua51,73);
            generated=generated.replace("local result=execute(ctx)","local ok,result=pcall(execute,ctx) if not ok then return ctx.line end");
            assert_eq!(execute(&generated,lua51),format!("number\t{line}\nN\t1\n"));
        }
    }
}

#[test]
fn one_family_driver_executes_multiple_packets_with_a_union_of_kernel_shapes() {
    use language::tests::execute;
    let sources = [
        "return 2+3",
        "local t={answer=7} return t.answer",
        "return not false",
    ];
    let plans = sources
        .iter()
        .enumerate()
        .map(|(i, s)| lower(graph(s, false), 100 + i as u64).unwrap())
        .collect::<Vec<_>>();
    let inputs = plans
        .iter()
        .enumerate()
        .map(|(i, p)| (p, 100 + i as u64))
        .collect::<Vec<_>>();
    let (driver, packets) =
        render_family(&inputs, 73, &crate::cell_vm::RenderPolicy::default()).unwrap();
    let separately = inputs
        .iter()
        .map(|(p, s)| render(p, *s).unwrap().len())
        .sum::<usize>();
    assert!(driver.len() + packets.iter().map(String::len).sum::<usize>() < separately);
    assert_eq!(driver.matches("local make_read=").count(), 1);
    assert!(packets.iter().all(|p| !p.contains("function(ctx)")));
    for lua51 in [false, true] {
        let mut source = format!("local shared={driver}\n");
        for (i, original) in sources.iter().enumerate() {
            let ast = luaris_ast::parse(original).unwrap();
            let generated = harness_with(
                language::compile_block(ast.nodes(), lua51).unwrap(),
                100 + i as u64,
                &|_, _| format!("shared({})", packets[i]),
            );
            writeln!(source, "local function case{}(...) {generated} end", i + 1).unwrap();
        }
        source.push_str("return case1(),case2(),case3()");
        assert_eq!(
            execute(&source, lua51),
            "number\t5\nnumber\t7\nboolean\ttrue\nN\t3\n"
        );
    }
}

#[test]
fn policy_modes_keep_semantics_with_real_lanes_challenges_and_sealed_decoys() {
    use crate::cell_vm::RenderPolicy;
    use language::tests::execute;
    let source="local n=0 local function f(x) return x*2 end for k,v in ipairs({2,3,5}) do if k==2 then break end n=n+f(v) end return n,nil,false";
    let policies = [
        RenderPolicy {
            intense_structure: false,
            state_chaining: false,
            decoy_block_count: 0,
            poison_decoys: false,
            dispatch_lanes: 1,
        },
        RenderPolicy {
            intense_structure: false,
            state_chaining: true,
            decoy_block_count: 5,
            poison_decoys: false,
            dispatch_lanes: 2,
        },
        RenderPolicy {
            intense_structure: true,
            state_chaining: true,
            decoy_block_count: 6,
            poison_decoys: true,
            dispatch_lanes: 4,
        },
    ];
    for lua51 in [false, true] {
        let expected = execute(source, lua51);
        for policy in policies {
            let actual = protected_with(source, lua51, 73, &|g, s| {
                render_configured(&lower(g, s).unwrap(), s, &policy).unwrap()
            });
            assert_eq!(execute(&actual, lua51), expected, "{lua51}/{policy:?}");
        }
    }
    let p = lower(graph("return 7", false), 73).unwrap();
    for policy in policies {
        let mut encoding = Encoding::new(73, &policy);
        let packet = encode_plan(&p, 73, &mut encoding, &policy).unwrap();
        assert_eq!(encoding.decoys.len(), policy.decoy_block_count as usize);
        assert_eq!(
            packet.records.len(),
            1 + policy.decoy_block_count as usize
        );
        let driver = emit_driver(&mut encoding, &policy, false, true).unwrap();
        assert_eq!(
            driver.matches(" lane==").count(),
            policy.dispatch_lanes as usize
        );
        if policy.poison_decoys {
            assert!(driver.contains("LUARIS_VM_DECOY"));
        }
    }
    assert!(render_configured(
        &p,
        73,
        &RenderPolicy {
            dispatch_lanes: 0,
            ..Default::default()
        }
    )
    .is_err());
    assert!(render_configured(
        &p,
        73,
        &RenderPolicy {
            decoy_block_count: 65,
            ..Default::default()
        }
    )
    .is_err());
}

#[test]
fn state_chaining_rejects_a_forged_incoming_block_challenge_before_execution() {
    use language::tests::execute;
    for lua51 in [false, true] {
        for enabled in [false, true] {
            let policy = crate::cell_vm::RenderPolicy {
                state_chaining: enabled,
                ..Default::default()
            };
            let generated = protected_with("return 7", lua51, 73, &|g, s| {
                short_leaf_render(&lower(g, s).unwrap(), s, &policy, false)
            })
            .replace(
                "run=function(pc,active,depth,argumentCount,expected)",
                "run=function(pc,active,depth,argumentCount,expected) expected=expected+1",
            );
            let observed = execute(
                &format!("local ok,value=pcall(function(...) {generated} end) return ok,value"),
                lua51,
            );
            if enabled {
                assert!(observed.contains("LUARIS_VM_CONTROL"), "{observed}");
                assert!(observed.starts_with("boolean\tfalse"));
            } else {
                assert_eq!(observed, "boolean\ttrue\nnumber\t7\nN\t2\n");
            }
        }
    }
}

// Private test baseline retains the previous activation constructor, not a public mode.
const PREVIOUS_IOLITE_BANKS: &str = "for i=1,depthLimit do local bank={{},{},{},{},{},{},{},{},{},{},{}} bank.epoch=0 __cv_O(bank) for j=1,11 do __cv_O(bank[j]) end banks[i]=bank end";
const BUDGETED_IOLITE_BANKS: &str = r#"for i=1,depthLimit do
 local bank={{},{},{},{},{},false,{},{},false,false,{}}
 if regionCount>0 then bank[6]={} bank[9]={} bank[10]={} end
 bank.epoch=0 __cv_O(bank)
 for j=1,11 do if bank[j] then __cv_O(bank[j]) elseif __cv_G() then if __cv_G() then end end end
 if not __cv_G() then return __cv_STOP end
 banks[i]=bank
end"#;

// Model real own's conditional pre/post checks, registry and purge without owning non-tables.
fn observe_iolite_banks(mut generated: String) -> String {
    assert!(generated.contains(BUDGETED_IOLITE_BANKS) || generated.contains(PREVIOUS_IOLITE_BANKS));
    generated=generated.replace("local alive=true",r#"local alive=true
local checks,allocations,bankCount,omittedCount=0,0,0,0
local owned={} local bankSnapshots={} local checkHook
local function clear(t) for key in pairs(t) do t[key]=nil end end
local function purge() for t in pairs(owned) do clear(t) end end"#);
    generated=generated.replace("ctx.childFactory=function(id)",r#"ctx.check=function() checks=checks+1 if checkHook then checkHook() end return alive end
ctx.own=function(t)
 assert(type(t)=='table','own received a non-table')
 if not ctx.check() then clear(t) return t end
 allocations=allocations+1 owned[t]=true
 if not ctx.check() then owned[t]=nil clear(t) end
 return t
end
ctx.childFactory=function(id)"#);
    generated=generated.replace("bank.epoch=0 __cv_O(bank)","bank.epoch=0 env.__iolite_budget_phase='parent' __cv_O(bank) env.__iolite_budget_phase=nil");
    generated=generated.replace("for j=1,11 do","for j=1,11 do env.__iolite_budget_slot=j");
    generated.replace("banks[i]=bank", "env.__iolite_budget_slot=nil bankCount=bankCount+1 if regionCount==0 then omittedCount=omittedCount+1 end bankSnapshots[#bankSnapshots+1]={bank,regionCount} banks[i]=bank")
}

#[test]
fn noniterating_bank_budget_preserves_real_own_checks_and_native_outcomes() {
    use language::tests::execute;
    let cases=[
        "return 7,nil,false",
        "local function f(x) return x+1 end return f(3),f(8)",
        "local n=0 for k,v in ipairs({2,3,5}) do n=n+k*v end return n",
        "local function f() local n=0 for k,v in ipairs({2,3}) do n=n+v end return n end return f()",
    ];
    for lua51 in [false,true] {for seed in [1,73] {for source in cases {
        let native=execute(source,lua51);
        let generated=protected(source,lua51,seed);
        let mut observations=Vec::new();
        for previous in [true,false] {
            let variant=if previous {generated.replace(BUDGETED_IOLITE_BANKS,PREVIOUS_IOLITE_BANKS)}else{generated.clone()};
            let mut observed=observe_iolite_banks(variant);
            let verify=if previous {""}else{r#"for _,entry in ipairs(bankSnapshots) do
 local bank,regions=entry[1],entry[2] assert(#bank==11)
 for j=1,11 do
  if regions==0 and (j==6 or j==9 or j==10) then assert(bank[j]==false)
  else assert(type(bank[j])=='table') end
 end
end"#};
            let driver=format!("local values=P(F[1](U)(...)) {verify} print('ALLOCATION_COUNTS',checks,allocations,bankCount,omittedCount) return UN(values,1,values.n)");
            observed=observed.replace("return F[1](U)(...)",&driver);
            let result=execute(&observed,lua51);
            let (counts,actual)=result.split_once('\n').expect("instrumented count line");
            assert_eq!(actual,native,"{lua51}/{seed}/{previous}/{source}");
            let counts=counts.split('\t').collect::<Vec<_>>();
            assert_eq!(counts[0],"ALLOCATION_COUNTS");
            observations.push(counts[1..].iter().map(|n|n.parse::<usize>().unwrap()).collect::<Vec<_>>());
        }
        let (before,after)=(&observations[0],&observations[1]);
        assert_eq!(&after[2..],&before[2..]);
        assert_eq!(after[0],before[0]+after[2],"one added final guard per activation bank");
        assert_eq!(before[1],after[1]+3*after[3],"three omitted private tables per region-free bank");
    }}}
}

#[test]
fn omitted_and_parent_bank_owner_denial_purges_without_republishing_or_customer_calls() {
    use language::tests::execute;
    for lua51 in [false,true] {for seed in [1,73] {for slot in [0,6,9,10] {for stop_at in [1,2] {
        let mut generated=observe_iolite_banks(protected("return __iolite_budget_customer()",lua51,seed));
        let setup=format!(r#"local customerCalls=0 local hits=0
env.__iolite_budget_customer=function() customerCalls=customerCalls+1 return 99 end
checkHook=function()
 local reached={slot}==0 and env.__iolite_budget_phase=='parent' or {slot}~=0 and env.__iolite_budget_slot=={slot}
 if reached then hits=hits+1 if hits=={stop_at} then alive=false purge() end end
end
local U={{}}
"#);
        generated=generated.replace("local U={}\n",&setup);
        generated=generated.replace("return F[1](U)(...)",r#"local result=F[1](U)(...)
assert(result=='VM_STOP' and hits>0 and customerCalls==0 and bankCount==0)
for t in pairs(owned) do assert(next(t)==nil,'purged table repopulated') end
return true"#);
        assert_eq!(execute(&generated,lua51),execute("return true",lua51),"{lua51}/{seed}/{slot}/{stop_at}");
    }}}}
}

#[test]
fn region_banks_preserve_nested_iterator_yield_captures_break_and_returns() {
    use language::tests::execute;
    let cases=[
        "local n=0 local function f() for k,v in ipairs({2,3}) do for j,w in ipairs({5,7}) do n=n+v*w if j==2 then break end end end return n,nil,false end return f(),n",
        "local n=0 local function f() for k,v in ipairs({2,3}) do coroutine.yield(k,nil,v) n=n+v end return n end local co=coroutine.create(f) local a,b,h,d=coroutine.resume(co) local e,f1,g,h1=coroutine.resume(co) local i,j=coroutine.resume(co) return a,b,h,d,e,f1,g,h1,i,j,n",
    ];
    for lua51 in [false,true] {for seed in [1,73] {for source in cases {
        let generated=observe_iolite_banks(protected(source,lua51,seed));
        assert_eq!(execute(&generated,lua51),execute(source,lua51),"{lua51}/{seed}/{source}");
    }}}
    let source="local n=0 for k,v in ipairs({2,3,5}) do if k==2 then continue end n+=v end return n";
    assert_eq!(execute(&observe_iolite_banks(protected(source,false,73)),false),execute(source,false));
}

#[test]
fn shared_iolite_family_budgets_iteration_banks_per_packet() {
    use language::tests::execute;
    let sources=["return 7","local n=0 for k,v in ipairs({2,3}) do n=n+k*v end return n"];
    let plans=sources.iter().enumerate().map(|(i,s)|lower(graph(s,true),73+i as u64).unwrap()).collect::<Vec<_>>();
    assert!(plans[0].regions.is_empty());assert!(!plans[1].regions.is_empty());
    let inputs=plans.iter().enumerate().map(|(i,p)|(p,73+i as u64)).collect::<Vec<_>>();
    let (driver,packets)=render_family(&inputs,73,&super::super::RenderPolicy::default()).unwrap();
    assert_eq!(driver.matches(BUDGETED_IOLITE_BANKS).count(),1);
    for lua51 in [false,true] {
        let mut source=format!("local shared={driver}\n");
        for (i,original) in sources.iter().enumerate() {
            let ast=luaris_ast::parse(original).unwrap();
            let generated=harness_with(language::compile_block(ast.nodes(),lua51).unwrap(),73+i as u64,&|_,_|format!("shared({})",packets[i]));
            writeln!(source,"local function case{}(...) {generated} end",i+1).unwrap();
        }
        source.push_str("return case1(),case2()");
        assert_eq!(execute(&source,lua51),"number\t7\nnumber\t8\nN\t2\n");
    }
}

#[test]
fn optional_bank_guards_remain_valid_after_real_shared_guard_specialization() {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
    use luaris_ast::Transform;
    use language::tests::execute;
    for lua51 in [false,true] {for source in ["return 7,nil,false","local n=0 for k,v in ipairs({2,3}) do n=n+k*v end return n"] {
        let native=execute(source,lua51);
        let source=source.to_owned();
        let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
            let _origins=luaris_ast::source_map::Scope::enter(&source);
            let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&source).unwrap()).update_positions();
            let pass=BytecodeVm::with_config(73,BytecodeVmConfig {
                implementation:VmImplementation::Iolite,lua51,anti_emulation:true,
                revocation_key:"__iolite_budget_specialized".into(),..Default::default()
            });
            let output=luaris_ast::print(&pass.apply(ast));
            assert!(output.contains("LUARIS_VM_DATAFLOW"));
            assert!(luaris_ast::parse(&output).is_ok(),"specialized guards must remain expression conditions");
            output
        }).unwrap().join().unwrap();
        assert_eq!(execute(&output,lua51),native);
    }}
}

#[test]
fn omitted_bank_checkpoint_reentry_keeps_activation_arguments_separate() {
    use language::tests::execute;
    for lua51 in [false,true] {for seed in [1,73] {
        let mut generated=observe_iolite_banks(protected("local x=... return x,nil,false",lua51,seed));
        generated=generated.replace("return F[1](U)(...)",r#"local run=F[1](U) local entered=false
checkHook=function()
 if not entered and env.__iolite_budget_slot==6 then
  entered=true local value=P(run(19))
  assert(value.n==3 and value[1]==19 and value[2]==nil and value[3]==false)
 end
end
local value=P(run(7))
assert(entered and value.n==3 and value[1]==7 and value[2]==nil and value[3]==false)
assert(bankCount==2 and omittedCount==2 and #bankSnapshots==2)
local outer,inner=bankSnapshots[1][1],bankSnapshots[2][1]
assert(not rawequal(outer,inner) and not rawequal(outer[1],inner[1]) and not rawequal(outer[8],inner[8]))
return true"#);
        assert_eq!(execute(&generated,lua51),execute("return true",lua51));
    }}
}

#[test]
fn denied_record_type_callback_does_not_recreate_purged_scratch_metadata() {
    use language::tests::execute;
    let source="return __iolite_test_number(3)";
    for lua51 in [false,true] {for fixed in [false,true] {
        let mut output=protected(source,lua51,73);
        if !fixed {
            let marker="local function wipe(words) local count=words.n for i=1,count or 0 do words[i]=nil end if count~=nil then words.n=0 end end";
            assert_eq!(output.matches(marker).count(),1);
            output=output.replace(marker,"local function wipe(words) for i=1,words.n or 0 do words[i]=nil end words.n=0 end");
        }
        output=observe_iolite_banks(output)
            .replace("local alive=true","local revoked=false local afterDenial=0 local numberCalls=0 local originalType=type local alive=true")
            .replace("type=type,",r#"type=function(value)
 if not alive then afterDenial=afterDenial+1 error('TYPE_AFTER_DENIAL',0) end
 local kind=originalType(value)
 if env.__iolite_wipe_stop and not revoked then revoked=true alive=false purge() end
 return kind
end,"#)
            .replace("byte=string.byte,",r#"byte=function(...)
 if not alive then afterDenial=afterDenial+1 error('BYTE_AFTER_DENIAL',0) end return string.byte(...)
end,"#)
            .replace("ctx.own=function(t)\n","ctx.own=function(t)\n if not alive then afterDenial=afterDenial+1 error('OWN_AFTER_DENIAL',0) end\n")
            .replace("local U={}\n","env.__iolite_test_number=function(x) numberCalls=numberCalls+1 return x end\nlocal U={}\n");
        let marker="   if not read(ctx,row,n,epoch+completed+invocation) then wipe(n) return __cv_STOP end";
        assert_eq!(output.matches(marker).count(),1);
        output=output.replace(marker,&format!("env.__iolite_wipe_words=n env.__iolite_wipe_stop=true {marker}"));
        let driver=format!(r#"local value=F[1](U)()
assert(value=='VM_STOP' and revoked and afterDenial==0 and numberCalls==0)
local words=env.__iolite_wipe_words assert(words and owned[words])
for object in pairs(owned) do
 if {fixed} or object~=words then assert(next(object)==nil,'metadata republished after type denial') end
end
if not {fixed} then assert(words.n==0 and next(words)=='n','negative control missed scratch metadata recreation') end
return true"#);
        output=output.replace("return F[1](U)(...)",&driver);
        assert_eq!(execute(&output,lua51),execute("return true",lua51),"{fixed}/{lua51}");
    }}
}

pub(crate) fn shared_scalar_output(
    source: &str, lua51: bool, seed: u64,
    implementation: crate::bytecode_vm::VmImplementation,
) -> String {
    shared_scalar_output_configured(source,lua51,seed,implementation,false)
}

fn shared_scalar_output_configured(
    source: &str, lua51: bool, seed: u64,
    implementation: crate::bytecode_vm::VmImplementation, error_handling: bool,
) -> String {
    use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig};
    use luaris_ast::Transform;
    let source=source.to_owned();
    std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
        let _origins=luaris_ast::source_map::Scope::enter(&source);
        let _provenance=luaris_ast::provenance::build_scope(&source);
        let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&source).unwrap()).update_positions();
        let pass=BytecodeVm::with_config(seed,BytecodeVmConfig {
            implementation,lua51,error_handling,anti_emulation:true,
            revocation_key:"__scalar_channel_revoke".into(),..Default::default()
        });
        let output=luaris_ast::print(&pass.apply(ast));
        assert!(luaris_ast::parse(&output).is_ok(),"scalar channel emitted invalid Lua");
        output
    }).unwrap().join().unwrap()
}

pub(crate) fn shared_scalar_calls_output(output: &str) -> String {
    let mut observed=output.to_owned();
    let entry=",one=";
    let mut helpers=std::collections::BTreeMap::<String,usize>::new();
    for (offset,_) in output.match_indices(entry) {
        let tail=&output[offset+entry.len()..];
        let name=tail.chars().take_while(|c|c.is_ascii_alphanumeric()||*c=='_').collect::<String>();
        assert!(!name.is_empty() && !name.chars().next().unwrap().is_ascii_digit());
        *helpers.entry(name).or_default()+=1;
    }
    assert!(!helpers.is_empty(),"shared one helper field missing");
    let mut insertions=Vec::new();
    for (name,references) in helpers {
        let declaration=format!("local function {name}(");
        let definitions=output.match_indices(&declaration).collect::<Vec<_>>();
        assert!(!definitions.is_empty() && definitions.len()<=references,"shared helper declaration/reference mismatch");
        for (offset,_) in definitions {
            let start=offset+declaration.len();
            insertions.push(start+output[start..].find(')').unwrap()+1);
        }
    }
    insertions.sort_unstable();
    for close in insertions.into_iter().rev() {
        observed.insert_str(close," __scalar_one_calls=__scalar_one_calls+1 ");
    }
    format!("local __scalar_one_calls=0\nlocal function __scalar_boot(...)\n{observed}\nend\nlocal function __scalar_finish(...) assert(__scalar_one_calls>0,'one channel not exercised') return ... end return __scalar_finish(__scalar_boot(...))")
}

pub(crate) fn scalar_shared_corpus(implementation: crate::bytecode_vm::VmImplementation) {
    use language::tests::{execute,CASES};
    assert_eq!(CASES.len(),52);
    for lua51 in [false,true] {for (index,(name,source)) in CASES.iter().enumerate() {
        let output=shared_scalar_output(source,lua51,73+index as u64,implementation);
        assert_eq!(execute(&output,lua51),execute(source,lua51),"scalar corpus {implementation:?}/{name}/{lua51}");
    }}
}

pub(crate) fn scalar_shared_arity_and_identity(implementation: crate::bytecode_vm::VmImplementation) {
    use language::tests::execute;
    let source=r#"local function capture(...) return {n=select('#',...),...} end
local function empty() end local function nilvalue() return nil end local function falsevalue() return false end
local object=setmetatable({value=19},{__index=function() error('RETURN_OBJECT_INDEX',0) end,__eq=function() error('RETURN_OBJECT_EQUALITY',0) end})
local function objectvalue() return object end local function functionvalue() return objectvalue end
local function many(...) return ... end
local a,b,c=capture(empty()),capture(nilvalue()),capture(falsevalue())
assert(a.n==0 and b.n==1 and b[1]==nil and c.n==1 and c[1]==false)
assert(rawequal(objectvalue(),object) and rawequal(functionvalue(),objectvalue))
local tuple=capture(many(7,nil,false,nil)) assert(tuple.n==4 and tuple[1]==7 and tuple[2]==nil and tuple[3]==false and tuple[4]==nil)
return a.n,b.n,c[1],rawequal(objectvalue(),object),rawequal(functionvalue(),objectvalue),tuple.n,tuple[1],tuple[2],tuple[3],tuple[4]"#;
    assert!(!source.contains(",one="));
    for lua51 in [false,true] {for seed in [1,73] {
        let output=shared_scalar_output(source,lua51,seed,implementation);
        let observed=shared_scalar_calls_output(&output);
        assert_eq!(execute(&observed,lua51),execute(source,lua51),"scalar identities {implementation:?}/{lua51}/{seed}");
    }}
}

pub(crate) fn scalar_shared_nested_returns(implementation: crate::bytecode_vm::VmImplementation) {
    use language::tests::execute;
    let source=r#"local function capture(...) return {n=select('#',...),...} end
local function nested(mode)
 local total=0
 for k,v in ipairs({2,3,5}) do for j,w in ipairs({7,11}) do
  if mode==1 then return elseif mode==2 then return nil elseif mode==3 then return false elseif mode==4 then return v*w end
  if j==2 then break end total=total+v*w
 end end
 return total,nil,false
end
local a,b,c,d,e=capture(nested(0)),capture(nested(1)),capture(nested(2)),capture(nested(3)),capture(nested(4))
assert(a.n==3 and a[1]==70 and a[2]==nil and a[3]==false)
assert(b.n==0 and c.n==1 and c[1]==nil and d.n==1 and d[1]==false and e.n==1 and e[1]==14)
return a.n,a[1],a[2],a[3],b.n,c.n,d[1],e[1]"#;
    for lua51 in [false,true] {for seed in [1,334462] {
        let output=shared_scalar_output(source,lua51,seed,implementation);
        assert_eq!(execute(&output,lua51),execute(source,lua51),"scalar nested return {implementation:?}/{lua51}/{seed}");
    }}
    let source="local n=0 for k,v in ipairs({2,3,5}) do if k==2 then continue end for j,w in ipairs({7,11}) do if j==2 then break end n=n+v*w end end return n";
    let output=shared_scalar_output(source,false,73,implementation);
    assert_eq!(execute(&output,false),execute(source,false),"scalar continue {implementation:?}");
}

pub(crate) fn scalar_shared_yield_reentry_and_errors(implementation: crate::bytecode_vm::VmImplementation) {
    use language::tests::execute;
    let source=r#"local function capture(...) return {n=select('#',...),...} end
local n=0 local function reenter(callback) n=n+1 if callback then callback() end return n end
assert(reenter(function() assert(reenter()==2) end)==2)
local function worker(current)
 assert(coroutine.running()==current)
 for _,value in ipairs({7,9}) do coroutine.yield(value,nil,false) end
 return false
end
local co co=coroutine.create(function() return worker(co) end)
local a,b,c=capture(coroutine.resume(co)),capture(coroutine.resume(co)),capture(coroutine.resume(co))
assert(a.n==4 and a[1] and a[2]==7 and a[3]==nil and a[4]==false)
assert(b.n==4 and b[1] and b[2]==9 and b[3]==nil and b[4]==false)
assert(c.n==2 and c[1] and c[2]==false and coroutine.status(co)=='dead')
local marker=setmetatable({},{__eq=function() error('ERROR_OBJECT_EQUALITY',0) end})
local function fail() error(marker,0) end local ok,reason=pcall(fail) assert(not ok and rawequal(reason,marker))
return n,a.n,a[2],b[2],c.n,c[2],rawequal(reason,marker)"#;
    for lua51 in [false,true] {
        let output=shared_scalar_output(source,lua51,73,implementation);
        assert_eq!(execute(&output,lua51),execute(source,lua51),"scalar yield/reentry {implementation:?}/{lua51}");
    }
}

pub(crate) fn scalar_shared_mapped_errors(implementation: crate::bytecode_vm::VmImplementation) {
    use language::tests::execute;
    let source=r#"local function good(--[[!luaris:function:errors:true]]) return 7 end
local function empty(--[[!luaris:function:errors:true]]) end
local function bad(--[[!luaris:function:errors:true]]) error('SCALAR_MAPPED_USER') end
local function raw(--[[!luaris:function:errors:true]]) error('SCALAR_RAW_USER',0) end
local function badnil(--[[!luaris:function:errors:true]]) error(nil,0) end
assert(select('#',good())==1 and good()==7 and select('#',empty())==0)
local ok,reason=pcall(bad)
assert(not ok and reason=='Luaris source line 3: SCALAR_MAPPED_USER',reason)
local rawok,rawreason=pcall(raw) assert(not rawok and rawreason=='SCALAR_RAW_USER',rawreason)
local nilok,nilreason=pcall(badnil) return nilok,type(nilreason)"#;
    for lua51 in [false,true] {
        let output=shared_scalar_output_configured(source,lua51,73,implementation,true);
        let expected=execute("local ok,reason=pcall(function() error(nil,0) end) return ok,type(reason)",lua51);
        assert_eq!(execute(&output,lua51),expected,"scalar mapped error {implementation:?}/{lua51}");
    }
}

pub(crate) fn scalar_target_fixture(
    source: &str, lua51: bool, target: &dyn Fn(Graph,u64)->String, setup: &str,
) -> String {
    let output=protected_with(source,lua51,73,target);
    let marker="ctx.childFactory=function(id)";
    assert!(output.contains(marker));
    let helpers=r#"local function one(value) if ctx.check() then if ctx.check() then end end return value,one end
ctx.one=one
"#;
    let output=output.replace(marker,&format!("{helpers}{setup}\n{marker}"));
    let old="local result=execute(ctx) if result==STOP then return 'VM_STOP' end return UN(result,1,result.n) end end\n";
    assert!(output.contains(old));
    output.replace(old,"local result,mode=execute(ctx) if result==STOP and mode==nil then return 'VM_STOP' end if not ctx.check() then return 'VM_STOP' end if mode~=nil then if ctx.one and mode==ctx.one then return result end error('SCALAR_FIXTURE_MODE',0) end return UN(result,1,result.n) end end\n")
}

pub(crate) fn scalar_target_pack_fallback_and_stop_data(target: &dyn Fn(Graph,u64)->String) {
    use language::tests::execute;
    for lua51 in [false,true] {for source in ["return","return 7"] {for enabled in [false,true] {
        let setup=format!("env.__scalar_pack_calls=0 local original=ctx.pack ctx.pack=function(...) env.__scalar_pack_calls=env.__scalar_pack_calls+1 return original(...) end {}",if enabled {""}else{"ctx.one=nil"});
        let output=scalar_target_fixture(source,lua51,target,&setup);
        let root="return F[1](U)(...)";
        assert!(output.contains(root));
        // An empty source return lowers to TupleEmpty followed by ReturnMany.
        let expected=if source=="return" {2} else {usize::from(!enabled)};
        let output=output.replace(root,&format!("local function finish(...) assert(env.__scalar_pack_calls=={expected},'unexpected result pack count: '..tostring(env.__scalar_pack_calls)..' expected {expected}; {source}; one={enabled}') return ... end return finish(F[1](U)(...))"));
        assert_eq!(execute(&output,lua51),execute(source,lua51),"scalar direct fallback {source}/{lua51}/{enabled}");
    }}}
    let source="local function value() return __scalar_stop_data end return rawequal(value(),__scalar_stop_data)";
    for lua51 in [false,true] {
        let output=scalar_target_fixture(source,lua51,target,"env.__scalar_stop_data=STOP");
        assert_eq!(execute(&output,lua51),execute("return true",lua51),"scalar ordinary STOP value/{lua51}");
    }
}

pub(crate) fn scalar_target_bad_modes_and_denial(target: &dyn Fn(Graph,u64)->String, failure: &str) {
    use language::tests::execute;
    let sources=["return 7","for _,v in ipairs({2,3}) do for _,w in ipairs({4}) do return v*w end end return 7"];
    for lua51 in [false,true] {for mode in ["nil","0","false","{}","function() end"] {for source in sources {
        let setup=format!("ctx.one=function(value) return {{n=1,[1]=7}},{mode} end");
        let output=scalar_target_fixture(source,lua51,target,&setup);
        let probe=format!("local ok,reason=pcall(function(...) {output}\nend) return ok,reason");
        let expected=format!("boolean\tfalse\nstring\t{failure}\nN\t2\n");
        assert_eq!(execute(&probe,lua51),expected,"malformed scalar one/{mode}/{lua51}/{source}");
    }}}
    for lua51 in [false,true] {
        let output=scalar_target_fixture("return 7",lua51,target,"ctx.one=function(value) ctx.one=false return {n=1,[1]=7},0 end");
        let probe=format!("local ok,reason=pcall(function(...) {output}\nend) return ok,reason");
        assert_eq!(execute(&probe,lua51),format!("boolean\tfalse\nstring\t{failure}\nN\t2\n"),"disabled helper must not match false mode/{lua51}");
        let setup="ctx.one=function(value) alive=false return {n=1,[1]=7},0 end";
        let output=scalar_target_fixture("return 7",lua51,target,setup);
        assert_eq!(execute(&output,lua51),execute("return 'VM_STOP'",lua51),"owner denial precedes malformed one/{lua51}");
    }
}

pub(crate) fn scalar_target_manual_none_packed(target: &dyn Fn(Graph,u64)->String) {
    use language::tests::execute;
    let none_target=|mut graph:Graph,seed| {
        let entry=graph.entry.0;
        graph.blocks[entry].terminator=language::Terminator::Return(language::ReturnValues::None);
        target(graph,seed)
    };
    for lua51 in [false,true] {
        let setup="ctx.one=function() error('ONE_USED_FOR_NONE',0) end env.__scalar_pack_calls=0 local original=ctx.pack ctx.pack=function(...) env.__scalar_pack_calls=env.__scalar_pack_calls+1 return original(...) end";
        let output=scalar_target_fixture("return 7",lua51,&none_target,setup);
        let root="return F[1](U)(...)"; assert!(output.contains(root));
        let output=output.replace(root,"local function finish(...) assert(env.__scalar_pack_calls==1,'legacy None must pack once') return ... end return finish(F[1](U)(...))");
        assert_eq!(execute(&output,lua51),execute("return",lua51),"manual IR None stays packed/{lua51}");
    }
}

#[test]
fn scalar_channel_shared_corpus_covers_fifty_two_programs() {
    scalar_shared_corpus(crate::bytecode_vm::VmImplementation::Iolite);
}
#[test]
fn scalar_channel_preserves_arity_identity_and_genuine_tuples() {
    scalar_shared_arity_and_identity(crate::bytecode_vm::VmImplementation::Iolite);
}
#[test]
fn scalar_channel_preserves_nested_iterator_returns_break_and_continue() {
    scalar_shared_nested_returns(crate::bytecode_vm::VmImplementation::Iolite);
}
#[test]
fn scalar_channel_preserves_yield_identity_reentry_and_error_objects() {
    scalar_shared_yield_reentry_and_errors(crate::bytecode_vm::VmImplementation::Iolite);
}
#[test]
fn scalar_channel_preserves_explicit_original_line_mapping() {
    scalar_shared_mapped_errors(crate::bytecode_vm::VmImplementation::Iolite);
}
#[test]
fn scalar_channel_avoids_result_pack_and_keeps_old_contexts_and_stop_data() {
    scalar_target_pack_fallback_and_stop_data(&|g,s|render(&lower(g,s).unwrap(),s).unwrap());
}
#[test]
fn scalar_channel_rejects_bad_modes_after_owner_gate() {
    scalar_target_bad_modes_and_denial(&|g,s|render(&lower(g,s).unwrap(),s).unwrap(),"LUARIS_VM_CONTROL");
}

#[test]
fn scalar_channel_keeps_manual_ir_empty_returns_packed() {
    scalar_target_manual_none_packed(&|g,s|render(&lower(g,s).unwrap(),s).unwrap());
}

fn short_leaf_render(plan:&Plan,seed:u64,policy:&crate::cell_vm::RenderPolicy,enabled:bool)->String {
    let fallback=lower(graph("local x=1 return x+2",false),991).unwrap();
    assert!(!terminal::eligible(&fallback));
    let mut general=plan.clone();
    if !enabled && terminal::eligible(plan) { general.capacity=2; }
    let plan=if enabled {plan}else{&general};
    let (driver,packets)=render_family(&[(plan,seed),(&fallback,991)],seed,policy).unwrap();
    format!("({driver})({})",packets[0])
}

#[test]
fn short_leaf_only_families_omit_general_banks_and_reject_a_false_packet_role() {
    use language::tests::execute;
    let plan=lower(graph("return 7",false),73).unwrap();
    let policy=crate::cell_vm::RenderPolicy {decoy_block_count:2,poison_decoys:true,..Default::default()};
    let (driver,packets)=render_family(&[(&plan,73)],73,&policy).unwrap();
    assert!(!driver.contains("local banks={}"));assert!(driver.contains("LUARIS_VM_DECOY"));
    let prefix=packets[0].strip_suffix(",true}").unwrap();
    for lua51 in [false,true] {
        let good=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packets[0]));
        assert_eq!(execute(&good,lua51),execute("return 7",lua51));
        let bad=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({prefix},false}})"));
        let observed=execute(&format!("local ok,value=pcall(function(...) {bad} end) return ok,value"),lua51);
        assert_eq!(observed,execute("return false,'LUARIS_VM_CONTROL'",lua51));
    }
}

#[test]
fn short_leaf_only_real_sealed_decoys_keep_both_rejection_policies() {
    use language::tests::execute;
    let plan=lower(graph("return 7",false),73).unwrap();
    for poison in [false,true] {for lua51 in [false,true] {
        let policy=crate::cell_vm::RenderPolicy {decoy_block_count:2,poison_decoys:poison,..Default::default()};
        let mut encoding=Encoding::new(73,&policy);
        let mut packet=encode_plan(&plan,73,&mut encoding,&policy).unwrap();
        let decoy=packet.records.iter().position(|r|r.get(3)==Some(&encoding.decoys[0])).unwrap()+1;
        packet.block_rows[0]=decoy;
        let driver=emit_driver(&mut encoding,&policy,true,false).unwrap();
        let source=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packet.lua(&policy).unwrap()));
        let observed=execute(&format!("local ok,value=pcall(function(...) {source} end) return ok,value"),lua51);
        assert_eq!(observed,execute(if poison {"return false,'LUARIS_VM_DECOY'"} else {"return false,'LUARIS_VM_CONTROL'"},lua51));
    }}
}

#[test]
fn short_leaf_proof_requires_one_ready_producer_and_its_exact_return_token() {
    let make=||lower(graph("return 7",false),73).unwrap();
    assert!(terminal::eligible(&make()));
    let mut plan=make();plan.entry=BlockId(1);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.capacity=2;assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].parameters.push(Token(1));assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].nodes[0].dependencies.push(1);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].nodes[0].effect=Some(1);assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].nodes[0].output=Some(Token(2));assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].control=Control::ReturnTuple(Token(1));assert!(!terminal::eligible(&plan));
    let mut plan=make();plan.blocks[0].nodes[0].kernel.immediates.clear();assert!(!terminal::eligible(&plan));
    for source in ["return", "return 1,2", "return math.abs(7)","local n=0 for i=1,3 do n=n+i end return n"] {
        assert!(!terminal::eligible(&lower(graph(source,false),73).unwrap()),"{source}");
    }
}

#[test]
fn record_roles_are_seeded_unique_and_use_the_high_seed_bits() {
    let policy=Default::default();
    let first=Encoding::new(73,&policy);
    let again=Encoding::new(73,&policy);
    let high=Encoding::new(73|(1<<50),&policy);
    assert_eq!(first.wire.roles,again.wire.roles);
    assert_ne!(first.wire.roles,high.wire.roles);
    let values=first.wire.roles.into_iter().chain(first.wire.control).chain(first.wire.edge).collect::<Vec<_>>();
    assert_eq!(values.iter().collect::<HashSet<_>>().len(),values.len());
}

#[test]
fn compact_record_rejects_invalid_roles_producers_and_returns_before_customer_code() {
    use language::tests::execute;
    let plan=lower(graph("return 7",false),73).unwrap();
    for fault in 0..9 {for lua51 in [false,true] {
        let policy=Default::default();let mut encoding=Encoding::new(73,&policy);
        let mut packet=encode_plan(&plan,73,&mut encoding,&policy).unwrap();
        let row=&mut packet.records[packet.block_rows[0]-1];
        let packed=row[1];
        let (index,value,control)=match fault {
            0=>(0,0,true),1=>(4,0,true),
            2=>(1,packed-1,false),3=>(1,packed-2,false),4=>(1,packed-4,false),
            5=>(1,-2,true),6=>(1,packed+4,false),7=>(1,-1,false),
            _=>(3,0,false),
        };
        row[index]=value;
        let driver=emit_driver(&mut encoding,&policy,true,false).unwrap();
        let source=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packet.lua(&policy).unwrap()))
            .replace("K=function(i) return constants[i] end","K=function(i) error('CUSTOMER',0) end");
        let expected=if control {"return false,'LUARIS_VM_CONTROL'"}else{"return false,'LUARIS_VM_RECORD'"};
        assert_eq!(execute(&format!("local ok,value=pcall(function(...) {source} end) return ok,value"),lua51),execute(expected,lua51),"fault={fault}/{lua51}");
    }}
}

#[test]
fn compact_terminal_lines_round_trip_with_lossless_wide_escape() {
    use language::tests::execute;
    for (control_line,operation_line) in [(0,0),(4095,4095),(4096,4095),(4095,4096),(4096,4096),(1_000_000,900_000)] {
        let mut plan=lower(graph("return 7",false),73).unwrap();
        plan.blocks[0].source_line=control_line;
        plan.blocks[0].nodes[0].kernel.source_line=operation_line;
        let policy=Default::default();let mut encoding=Encoding::new(73,&policy);
        let packet=encode_plan(&plan,73,&mut encoding,&policy).unwrap();
        let row=&packet.records[packet.block_rows[0]-1];
        let wide=control_line>=4096 || operation_line>=4096;
        assert_eq!(row.len(),if wide {9}else{6});
        assert_eq!(row[1]==-1,wide);
        let driver=emit_driver(&mut encoding,&policy,true,false).unwrap();
        let marker="local row=blockRows[entry]";
        assert_eq!(driver.matches(marker).count(),1);
        let driver=driver.replace(marker,&format!("assert(line=={control_line} and operationLine=={operation_line},'line packing') {marker}"));
        for lua51 in [false,true] {
            let output=protected_with("return 7",lua51,73,&|_,_|format!("({driver})({})",packet.lua(&policy).unwrap()));
            assert_eq!(execute(&output,lua51),execute("return 7",lua51));
        }
    }
}

#[test]
fn compact_terminal_rejects_non_numeric_headers_before_arithmetic_or_customer_code() {
    use language::tests::execute;
    for value in ["'bad'","false","1073741824","setmetatable({},{__mod=function() error('HEADER_ARITHMETIC',0) end})"] {
        for lua51 in [false,true] {
            let output=protected_with("return 7",lua51,73,&|g,s|render(&lower(g,s).unwrap(),s).unwrap());
            let marker="local packed=n[2]";assert_eq!(output.matches(marker).count(),1);
            let output=output.replace(marker,&format!("n[2]={value} {marker}"))
                .replace("K=function(i) return constants[i] end","K=function(i) error('CUSTOMER',0) end");
            assert_eq!(execute(&format!("local ok,value=pcall(function(...) {output} end) return ok,value"),lua51),execute("return false,'LUARIS_VM_CONTROL'",lua51));
        }
    }
}

#[test]
fn short_leaf_authenticates_the_exact_producer_and_return_once_and_removes_nine_owned_tables() {
    use language::tests::execute;
    for lua51 in [false,true] {for intense in [false,true] {for chaining in [false,true] {
        let policy=crate::cell_vm::RenderPolicy {intense_structure:intense,state_chaining:chaining,..Default::default()};
        let mut observations=Vec::new();
        for enabled in [false,true] {
            let generated=protected_with("return 7",lua51,73,&|g,s|short_leaf_render(&lower(g,s).unwrap(),s,&policy,enabled));
            let mut observed=observe_iolite_banks(generated);
            observed=observed.replace("local alive=true","local leaf_reads=0 local alive=true");
            observed=observed.replace("local read=make_read(packet[1])","local decoder=make_read(packet[1]) local function read(...) leaf_reads=leaf_reads+1 return decoder(...) end");
            observed=observed.replace("return F[1](U)(...)","local run=F[1](U) assert(run()==7) checks,allocations,leaf_reads=0,0,0 assert(run()==7) return checks,allocations,leaf_reads");
            let result=execute(&observed,lua51);
            let numbers=result.lines().filter_map(|line|line.strip_prefix("number\t")).map(|n|n.parse::<usize>().unwrap()).collect::<Vec<_>>();
            assert_eq!(numbers.len(),3,"{result}");observations.push(numbers);
        }
        assert!(observations[1][0]<observations[0][0],"fewer authenticated words/{lua51}/{intense}/{chaining}");
        assert_eq!(observations[0][1],observations[1][1]+9,"activation tables/{lua51}/{intense}/{chaining}");
        assert_eq!(observations[1][1],1);
        assert_eq!(observations[0][2],3);assert_eq!(observations[1][2],1);
    }}}
}

#[test]
fn short_leaf_owner_cutoffs_keep_scratch_clear_and_never_republish_customer_values() {
    use language::tests::execute;
    for lua51 in [false,true] {for intense in [false,true] {
        let policy=crate::cell_vm::RenderPolicy {intense_structure:intense,..Default::default()};
        let generated=protected_with("return 7",lua51,73,&|g,s|short_leaf_render(&lower(g,s).unwrap(),s,&policy,true));
        let mut observed=observe_iolite_banks(generated);
        let root="return F[1](U)(...)";
        assert!(observed.contains(root));
        observed=observed.replace(root,r#"local run=F[1](U) assert(run()==7) checks=0 assert(run()==7) local maximum=checks
for cutoff=1,maximum do
 alive=true owned={} checkHook=nil local run=F[1](U) assert(run()==7) checks=0
 checkHook=function() if checks==cutoff then alive=false purge() end end
 assert(run()=='VM_STOP','owner cutoff '..cutoff) checkHook=nil
 for t in pairs(owned) do for key in pairs(t) do assert(type(key)~='number','partial scratch survived') end end
end return true"#);
        assert_eq!(execute(&observed,lua51),execute("return true",lua51),"{lua51}/{intense}");
    }}
}

#[test]
fn short_leaf_rows_share_a_family_with_general_control_and_obey_chaining_policy() {
    use language::tests::execute;
    let leaf=lower(graph("return 7",false),73).unwrap();
    let general=lower(graph("local x=1 return x+2",false),991).unwrap();
    assert!(terminal::eligible(&leaf));assert!(!terminal::eligible(&general));
    let (driver,packets)=render_family(&[(&leaf,73),(&general,991)],73,&crate::cell_vm::RenderPolicy::default()).unwrap();
    for lua51 in [false,true] {for (i,source) in ["return 7","local x=1 return x+2"].iter().enumerate() {
        let output=protected_with(source,lua51,73,&|_,_|format!("({driver})({})",packets[i]));
        assert_eq!(execute(&output,lua51),execute(source,lua51));
    }}
    for lua51 in [false,true] {for enabled in [false,true] {
        let policy=crate::cell_vm::RenderPolicy {state_chaining:enabled,..Default::default()};
        let output=protected_with("return 7",lua51,73,&|g,s|short_leaf_render(&lower(g,s).unwrap(),s,&policy,true));
        let marker="local row=blockRows[entry]";
        assert!(output.contains(marker));
        // Change the expected incoming challenge before the real header read.
        let output=output.replace("local epoch=1","entryChallenge=entryChallenge+1 local epoch=1");
        let observed=execute(&format!("local ok,value=pcall(function(...) {output} end) return ok,value"),lua51);
        if enabled {assert!(observed.starts_with("boolean\tfalse")&&observed.contains("LUARIS_VM_CONTROL"),"{observed}");}
        else {assert_eq!(observed,execute("return true,7",lua51));}
    }}
}

pub(crate) fn terminal_scratch_reuse(driver:&str,packet:&str) {
    let marker=if driver.contains("local R=spare or {} spare=nil __cv_O(R)") {"local R=spare or {} spare=nil __cv_O(R)"} else {"local n=spare or {} spare=nil __cv_O(n)"};
    assert!(driver.contains(marker));
    let replacement=marker.replace(" __cv_O(",if marker.contains("local R=") {" traceScratch(R) __cv_O("}else{" traceScratch(n) __cv_O("});
    let driver=driver.replace(marker,&replacement);
    let source=format!(r#"
local rows={{}} local function traceScratch(row)
 for key,value in pairs(row) do assert(key=='n' and value==0,'dirty idle scratch') end
 rows[#rows+1]=row
end
local work=({driver})({packet})
local function context()
 local ctx={{type=type,byte=string.byte,own=function(t)return t end,check=function()return true end,fail=error,L={{}},U={{}},K=function()return 7 end,varargs={{n=0}},pack=function(...)return{{n=select('#',...),...}}end,unpack=unpack or table.unpack,number=tonumber,floor=math.floor,interpolate=string.format,cell=function(v)return{{v}}end,STOP={{}},iterate={{}},environment=_G}}
 ctx.one=function(v)return v,ctx.one end return ctx
end
local ctx=context() assert(work(ctx)==7) assert(work(ctx)==7)
assert(rows[1]==rows[2],'idle scratch not reused')
local outer=context() outer.one=function(v) coroutine.yield(v) return v,outer.one end
local co=coroutine.create(function()return work(outer) end)
local ok,value=coroutine.resume(co) assert(ok and value==7)
local nested=context() assert(work(nested)==7)
assert(rows[3]~=rows[4],'suspended activation shared scratch')
ok,value=coroutine.resume(co) assert(ok and value==7)
local broken=context() local reason={{}} broken.one=function()error(reason,0)end
ok,value=pcall(work,broken) assert(not ok and value==reason)
assert(work(context())==7) assert(rows[5]~=rows[6],'errored scratch returned to pool')
return true
"#);
    for lua51 in [false,true] {assert_eq!(language::tests::execute(&source,lua51),language::tests::execute("return true",lua51));}
}


#[test]
fn terminal_scratch_reuse_is_clean_bounded_and_excludes_suspended_or_failed_activations() {
    let plan=lower(graph("return 7",false),73).unwrap();
    let (driver,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    terminal_scratch_reuse(&driver,&packets[0]);
}
