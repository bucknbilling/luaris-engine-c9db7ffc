//! Test contracts shared by the memory-capability and FIFO targets only.
use crate::cell_vm::iolite::tests::protected_with;
use crate::onyx_vm::language::{self, Graph};
use language::tests::{execute, CASES};

pub(super) type Target = dyn Fn(Graph, u64) -> String;
pub(super) type ShortLeafTarget = dyn Fn(Graph,u64,&crate::cell_vm::RenderPolicy,bool)->String;
pub(super) fn terminal_record_case(driver:&str,packet:&str,layout:crate::cell_vm::record::Layout,words:&[i64],error:Option<&str>,calls:usize,line:usize) {
    let decoder=crate::cell_vm::record::factory(layout);
    let sealed=crate::cell_vm::record::packet_configured(&[words.to_vec()],73,false).unwrap();
    let replacement=format!("(function(_) return ({decoder})({sealed}) end)");
    assert!(driver.contains(&decoder));
    let driver=driver.replacen(&decoder,&replacement,1);
    let outcome=error.map(|reason|format!("assert(not ok and value=='{reason}',tostring(ok)..'/'..tostring(value))"))
        .unwrap_or_else(||format!("assert(ok and value==7 and mode==one and ctx.line=={line},tostring(value))"));
    let source=format!(r#"local touched=0 local owned={{}}
local function one(value) return value,one end
local ctx={{L={{}},U={{}},K=function() touched=touched+1 return 7 end,environment={{}},check=function() return true end,own=function(t) owned[#owned+1]=t return t end,type=type,number=tonumber,floor=math.floor,byte=string.byte,fail=function(reason) error(reason,0) end,STOP=function() end,one=one,pack=function(...) return {{n=select('#',...),...}} end,unpack=unpack or table.unpack}}
local work=({driver})({packet}) local ok,value,mode=pcall(work,ctx)
{outcome} assert(touched=={calls},'customer calls '..touched) return true"#);
    for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}/{error:?}");}
}

fn protect(source: &str, lua51: bool, seed: u64, target: &Target) -> String {
    protected_with(source, lua51, seed, target)
}

fn short_leaf_observe(mut source:String)->String {
    source=source.replace("local alive=true",r#"local alive=true
local leaf_checks,leaf_allocations,leaf_reads=0,0,0 local leaf_hook
local leaf_owned={}
local function leaf_clear(t) for key in pairs(t) do t[key]=nil end end
local function leaf_purge() for t in pairs(leaf_owned) do leaf_clear(t) end end"#);
    source=source.replace("ctx.childFactory=function(id)",r#"ctx.check=function() leaf_checks=leaf_checks+1 if leaf_hook then leaf_hook() end return alive end
ctx.own=function(t)
 assert(type(t)=='table','own received a scalar')
 if not ctx.check() then leaf_clear(t) return t end
 leaf_allocations=leaf_allocations+1 leaf_owned[t]=true
 if not ctx.check() then leaf_owned[t]=nil leaf_clear(t) end return t
end
ctx.childFactory=function(id)"#);
    source.replace("local fetch=make_reader(packet[1])","local decode=make_reader(packet[1]) local function fetch(...) leaf_reads=leaf_reads+1 return decode(...) end")
}

pub(super) fn short_leaf_allocations(target:&ShortLeafTarget,saved:usize) {
    use crate::cell_vm::RenderPolicy;
    for lua51 in [false,true] {for intense in [false,true] {for chaining in [false,true] {for lanes in [1,2,3,4] {
        let policy=RenderPolicy {intense_structure:intense,state_chaining:chaining,dispatch_lanes:lanes,..Default::default()};
        let mut counts=Vec::new();
        for enabled in [false,true] {
            let source=protected_with("return 7",lua51,73,&|g,s|target(g,s,&policy,enabled));
            let observed=short_leaf_observe(source).replace("return F[1](U)(...)","local run=F[1](U) assert(run()==7) leaf_checks,leaf_allocations,leaf_reads=0,0,0 assert(run()==7) return leaf_checks,leaf_allocations,leaf_reads");
            let result=execute(&observed,lua51);
            let values=result.lines().filter_map(|line|line.strip_prefix("number\t")).map(|n|n.parse::<usize>().unwrap()).collect::<Vec<_>>();
            assert_eq!(values.len(),3,"{result}");counts.push(values);
        }
        assert!(counts[1][0]<counts[0][0],"fewer authenticated words/{lua51}/{intense}/{chaining}/{lanes}");
        assert_eq!(counts[0][1],counts[1][1]+saved,"owned tables/{lua51}/{intense}/{chaining}/{lanes}");
        assert_eq!(counts[1][1],1);assert_eq!(counts[0][2],3);assert_eq!(counts[1][2],1);
    }}}}
}

pub(super) fn short_leaf_owner_cutoffs(target:&ShortLeafTarget) {
    use crate::cell_vm::RenderPolicy;
    for lua51 in [false,true] {for intense in [false,true] {
        let policy=RenderPolicy {intense_structure:intense,..Default::default()};
        let source=protected_with("return 7",lua51,73,&|g,s|target(g,s,&policy,true));
        let observed=short_leaf_observe(source).replace("return F[1](U)(...)",r#"local run=F[1](U) assert(run()==7) leaf_checks=0 assert(run()==7) local maximum=leaf_checks
for cutoff=1,maximum do
 alive=true leaf_owned={} leaf_hook=nil local run=F[1](U) assert(run()==7) leaf_checks=0
 leaf_hook=function() if leaf_checks==cutoff then alive=false leaf_purge() end end
 assert(run()=='VM_STOP','owner cutoff '..cutoff) leaf_hook=nil
 for t in pairs(leaf_owned) do for key in pairs(t) do assert(type(key)~='number','partial scratch survived') end end
end return true"#);
        assert_eq!(execute(&observed,lua51),execute("return true",lua51),"{lua51}/{intense}");
    }}
}

pub(super) fn short_leaf_customer_values_yield_reentry_and_errors(target:&ShortLeafTarget) {
    for lua51 in [false,true] {
        let mut source=protected_with("return 7",lua51,73,&|g,s|target(g,s,&Default::default(),true));
        let marker="local R=spare or {} spare=nil __cv_O(R)";assert!(source.contains(marker));
        source=source.replace(marker,"local R=spare or {} spare=nil env.__leaf_words=R __cv_O(R)");
        let kernel="K=function(i) return constants[i] end";assert!(source.contains(kernel));
        source=source.replace(kernel,"K=function(i) for key in pairs(env.__leaf_words) do assert(type(key)~='number','scratch before primitive') end return env.__leaf_value() end");
        source=source.replace("return F[1](U)(...)",r#"local run=F[1](U)
local object=setmetatable({keep=17},{__eq=function() error('unexpected equality',0) end}) local callback=function() end
for _,value in ipairs({false,object,callback}) do env.__leaf_value=function() return value end local packed=P(run()) assert(packed.n==1 and rawequal(packed[1],value)) end
env.__leaf_value=function() return nil end assert(P(run()).n==1)
env.__leaf_value=function() error(object,0) end local ok,reason=pcall(run) assert(not ok and rawequal(reason,object))
local current env.__leaf_value=function() assert(coroutine.running()==current) coroutine.yield('pause',nil,false) return object end
local co=coroutine.create(run) current=co local first=P(coroutine.resume(co)) assert(first.n==4 and first[1] and first[2]=='pause' and first[3]==nil and first[4]==false)
local last=P(coroutine.resume(co)) assert(last.n==2 and last[1] and rawequal(last[2],object))
local inner=false env.__leaf_value=function() if not inner then inner=true assert(rawequal(run(),object)) end return object end assert(rawequal(run(),object))
env.__leaf_value=function() coroutine.yield('stop') return object end co=coroutine.create(run) assert(select(2,coroutine.resume(co))=='stop') alive=false
last=P(coroutine.resume(co)) assert(last.n==2 and last[1] and last[2]=='VM_STOP' and object.keep==17) return true"#);
        assert_eq!(execute(&source,lua51),execute("return true",lua51),"{lua51}");
    }
}

pub(super) fn corpus(target: &Target) {
    assert_eq!(CASES.len(), 52);
    for lua51 in [false, true] {
        for (index, (name, source)) in CASES.iter().enumerate() {
            assert_eq!(
                execute(&protect(source, lua51, 73 + index as u64, target), lua51),
                execute(source, lua51),
                "{name}/{lua51}"
            );
        }
    }
}

pub(super) fn regions(target: &Target) {
    for source in [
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
    ] {
        assert_eq!(execute(&protect(source, false, 73, target), false), execute(source, false), "{source}");
    }
}

pub(super) fn wide(target: &Target) {
    let values = (1..=180)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let bindings = (1..=180)
        .map(|i| format!("v{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let cases = [
        format!("local function f(...) return select('#',...),select(180,...) end return f({values})"),
        format!("local function f() return {values} end local t={{f()}} return #t,t[1],t[90],t[180]"),
        format!("local function iter(_,n) if n==nil then return {values} end end local result=0 for {bindings} in iter,nil,nil do result=v180 end return result"),
        "local function f(...) return select('#',...),... end return f(nil,false,nil,0,nil)".into(),
    ];
    for lua51 in [false, true] {
        for (index, source) in cases.iter().enumerate() {
            assert_eq!(
                execute(&protect(source, lua51, 200 + index as u64, target), lua51),
                execute(source, lua51),
                "wide {index}/{lua51}"
            );
        }
    }
}

pub(super) fn seeded_effects(target: &Target) {
    let source="local log={} local n=0 local t=setmetatable({},{__index=function(_,key) n=n+1 log[n]=key return n end}) local a,b=1,2 for i=1,5 do a,b=b,a local x=t[a] local y=t[b] log[#log+1]=x*10+y end return a,b,table.concat(log,',')";
    for lua51 in [false, true] {
        let expected = execute(source, lua51);
        for seed in [0, 1, 7, 83, u64::MAX] {
            assert_eq!(
                execute(&protect(source, lua51, seed, target), lua51),
                expected,
                "seed {seed}/{lua51}"
            );
        }
    }
}

pub(super) fn scratch(target: &Target) {
    let setup="local function empty() local words=env.__storage_words assert(words and words.n==0) for key in pairs(words) do assert(type(key)~='number') end end env.__storage_probe=function() empty() return 42 end env.__storage_fail=function() empty() error('EXPECTED',0) end env.__storage_yield=function() empty() coroutine.yield('pause') empty() return 7 end";
    let expose = |source: &str, lua51, seed| {
        let generated = protect(source, lua51, seed, target);
        assert!(generated.contains("\nrelease_inputs()\n"));
        generated
            .replace(
                "\nrelease_inputs()\n",
                "\nrelease_inputs() ctx.environment.__storage_words=R\n",
            )
            .replace("local U={}\n", &format!("{setup}\nlocal U={{}}\n"))
    };
    for lua51 in [false, true] {
        assert_eq!(
            execute(&expose("return __storage_probe()", lua51, 7), lua51),
            "number\t42\nN\t1\n"
        );
        let generated = expose("return __storage_fail()", lua51, 8).replace(
            "return F[1](U)(...)",
            "local ok=pcall(F[1](U)) return ok,env.__storage_words.n,rawget(env.__storage_words,1)",
        );
        assert_eq!(
            execute(&generated, lua51),
            "boolean\tfalse\nnumber\t0\nnil\tnil\nN\t3\n"
        );
        let generated=expose("local c=coroutine.create(function() return __storage_yield() end) local a,b=coroutine.resume(c) local d,e=coroutine.resume(c) return a,b,d,e",lua51,9);
        assert_eq!(
            execute(&generated, lua51),
            "boolean\ttrue\nstring\tpause\nboolean\ttrue\nnumber\t7\nN\t4\n"
        );
    }
}

pub(super) fn revocation(target: &Target) {
    for lua51 in [false, true] {
        for(source,injection)in[
            ("local state=__storage_state state.after=__storage_kill() return 7","local state={} env.__storage_state=state env.__storage_kill=function() alive=false return 42 end"),
            ("local state=__storage_state local value=state.trigger state.after=value return value","local state=setmetatable({},{__index=function() alive=false return 42 end}) env.__storage_state=state"),
        ] {
            let generated=protect(source,lua51,73,target).replace("local U={}\n",&format!("{injection}\nlocal U={{}}\n")).replace("return F[1](U)(...)","local result=F[1](U)(...) return result,rawget(state,'after')");
            assert_eq!(execute(&generated,lua51),"string\tVM_STOP\nnil\tnil\nN\t2\n");
        }
        let generated=protect("local state=__storage_state coroutine.yield('pause') state.after=1 return 7",lua51,99,target).replace("local U={}\n","local state={} env.__storage_state=state\nlocal U={}\n").replace("return F[1](U)(...)","local run=F[1](U) local c=coroutine.create(run) local ok,value=coroutine.resume(c) alive=false local resumed,result=coroutine.resume(c) return ok,value,resumed,result,state.after");
        assert_eq!(
            execute(&generated, lua51),
            "boolean\ttrue\nstring\tpause\nboolean\ttrue\nstring\tVM_STOP\nnil\tnil\nN\t5\n"
        );
    }
}

pub(super) fn tamper(target: &Target) {
    for lua51 in [false, true] {
        let generated = protect("error('CUSTOMER_EFFECT',0)", lua51, 73, target);
        // Corrupt a real fetched cipher byte while preserving valid radix85
        // and Lua syntax; this does not depend on literal escaping/layout.
        let corrupted = generated.replace(
            "byte=string.byte",
            "byte=function(blob,index) local value=string.byte(blob,index) if index==1 then return value==117 and 33 or value+1 end return value end",
        );
        assert_ne!(corrupted, generated);
        let actual = execute(
            &format!(
                "local ok,value=pcall(function(...) {corrupted} end) return ok,tostring(value)"
            ),
            lua51,
        );
        assert!(actual.contains("LUARIS_VM_RECORD"), "{actual}");
        assert!(!actual.contains("CUSTOMER_EFFECT"), "{actual}");
    }
}

pub(super) fn allocations(target: &Target) {
    for lua51 in [false, true] {
        let mut counts = Vec::new();
        // Measure one compiled program; different literal pools own different record counts.
        let generated = protect(
            "local limit=... local n=0 for i=1,limit do n=n+1 end return n", lua51, 7, target,
        ).replace("local alive=true", "local allocations=0 local alive=true")
            .replace("own=function(t) return t end", "own=function(t) allocations=allocations+1 return t end")
            .replace("return F[1](U)(...)", "F[1](U)(...) return allocations");
        for limit in [1, 10, 10000] {
            counts.push(execute(&format!("local function entry(...) {generated} end return entry({limit})"), lua51));
        }
        assert_eq!(counts[0], counts[1]);
        assert_eq!(counts[1], counts[2]);
    }
}

pub(super) fn origins(target: &Target) {
    for lua51 in [false, true] {
        for(source,line)in[
        ("local prefix=1\nlocal other=prefix+2\nreturn nil+other",3),
        ("local prefix=1\nlocal other=prefix+2\nfor key,value in false do\n return key,value\nend",3),
        ("local prefix=1\nlocal other=prefix+2\nlocal value={}\nreturn value:missing(other)",4),
    ] {
        let generated=protect(source,lua51,73,target).replace("local result=execute(ctx)","local ok,result=pcall(execute,ctx) if not ok then return ctx.line end");
        assert_eq!(execute(&generated,lua51),format!("number\t{line}\nN\t1\n"));
    }
    }
}

pub(super) fn configured(
    target: &dyn Fn(Graph, u64, &crate::cell_vm::RenderPolicy) -> String,
    family: &str,
) {
    use crate::cell_vm::RenderPolicy;
    let source = "local n=0 for i=1,8 do n=n+i end local t={x=n} return t.x,nil,false";
    for lua51 in [false, true] {
        let expected = execute(source, lua51);
        for lanes in 1..=4 {
            for intense in [false, true] {
                let policy = RenderPolicy {
                    intense_structure: intense,
                    state_chaining: lanes % 2 == 0,
                    decoy_block_count: 3,
                    poison_decoys: intense,
                    dispatch_lanes: lanes,
                };
                let generated = protected_with(source, lua51, 73, &|g, s| target(g, s, &policy));
                assert_eq!(
                    execute(&generated, lua51),
                    expected,
                    "{family}/{lua51}/{lanes}/{intense}"
                );
                if lanes > 1 {
                    assert!(generated.contains(&format!("R[1]%{lanes}==")));
                }
                assert!(generated.contains(&format!(
                    "{family}_{}",
                    if intense { "POISON" } else { "DECOY" }
                )));
            }
        }
    }
    for state in [false, true] {
        let policy = RenderPolicy {
            state_chaining: state,
            decoy_block_count: 0,
            dispatch_lanes: 2,
            ..Default::default()
        };
        let generated = protected_with(
            "local n=0 while n<3 do n=n+1 end return n",
            false,
            99,
            &|g, s| target(g, s, &policy),
        );
        let marker = "local expected=A.challenge A.challenge=nil";
        assert!(generated.contains(marker));
        let changed = generated.replace(
            marker,
            &format!("{marker} if expected~=nil then expected=expected+1 end"),
        );
        if state {
            let actual = execute(
                &format!(
                    "local ok,value=pcall(function(...) {changed} end) return ok,tostring(value)"
                ),
                false,
            );
            assert!(actual.contains(&format!("{family}_FLOW")), "{actual}");
        } else {
            assert_eq!(execute(&changed, false), "number\t3\nN\t1\n");
        }
    }
}

pub(super) fn shared_family(family: &dyn Fn(Vec<(Graph, u64)>) -> (String, Vec<String>)) {
    use std::cell::{Cell, RefCell};
    let source="local function make(x) return function(y) x=x+y return x,nil end end local a,b=make(2),make(7) return a(3),b(4),a(5)";
    for lua51 in [false, true] {
        let graphs = RefCell::new(Vec::new());
        let _ = protected_with(source, lua51, 73, &|g, s| {
            graphs.borrow_mut().push((g, s));
            "function(ctx) return ctx.pack() end".into()
        });
        let (driver, packets) = family(graphs.into_inner());
        assert!(packets.len() >= 3);
        assert_eq!(driver.matches("local make_reader=").count(), 1);
        assert_eq!(driver.matches("local function release_inputs()").count(), 1);
        let index = Cell::new(0usize);
        let generated = protected_with(source, lua51, 73, &|_, _| {
            let i = index.get();
            index.set(i + 1);
            format!("__storage_execute[{}]", i + 1)
        });
        assert_eq!(index.get(), packets.len());
        let instances = packets
            .iter()
            .map(|packet| format!("__storage_driver({packet})"))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "local __storage_driver={driver}\nlocal __storage_execute={{{instances}}}\n{generated}"
        );
        assert_eq!(script.matches("local make_reader=").count(), 1);
        assert_eq!(execute(&script, lua51), execute(source, lua51));
    }
}

/// Redirect a valid metadata record reference to an actual sealed decoy. The
/// test never damages Lua syntax or confuses a parser rejection with a guard.
pub(super) fn decoy(
    family: &dyn Fn(Graph, u64, &crate::cell_vm::RenderPolicy) -> (String, Vec<String>),
    name: &str,
) {
    use crate::cell_vm::RenderPolicy;
    fn fields(source: &str) -> Vec<std::ops::Range<usize>> {
        let mut ranges = Vec::new();
        let mut depth = 0;
        let mut quote = false;
        let mut escaped = false;
        let mut start = 1;
        for (i, c) in source.char_indices() {
            if quote {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quote = false;
                }
                continue;
            }
            if c == '"' {
                quote = true;
            } else if c == '{' {
                depth += 1;
            } else if c == '}' {
                depth -= 1;
                if depth == 0 {
                    ranges.push(start..i);
                }
            } else if c == ',' && depth == 1 {
                ranges.push(start..i);
                start = i + 1;
            }
        }
        ranges
    }
    for poison in [false, true] {
        let policy = RenderPolicy {
            decoy_block_count: 2,
            poison_decoys: poison,
            dispatch_lanes: 3,
            ..Default::default()
        };
        let ast = luaris_ast::parse("return 7").unwrap();
        let language::Body::Graph(graph) = language::compile_block(ast.nodes(), false)
            .unwrap()
            .root
            .body
        else {
            panic!()
        };
        let (driver, mut packets) = family(graph, 73, &policy);
        assert_eq!(packets.len(), 1);
        let packet = packets.remove(0);
        let packet_fields = fields(&packet);
        let directory_range = packet_fields[1].clone();
        let directory = &packet[directory_range.clone()];
        let rows = fields(directory);
        let first = directory[rows[0].clone()].trim();
        let first = first.trim_start_matches('{').trim_end_matches('}');
        let mut metadata = first
            .split(',')
            .map(|s| s.parse::<usize>().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(metadata.len(), 4);
        // This fixture seals one compact instruction and two shuffled decoys.
        assert_eq!(metadata[0],metadata[1]);assert_eq!(metadata[0],metadata[3]);
        let decoy=metadata[0]%3+1;
        metadata=vec![decoy,decoy,1,decoy];
        let replacement = format!(
            "{{{}}}",
            metadata
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut changed = packet.clone();
        let row_range = directory_range.start + rows[0].start..directory_range.start + rows[0].end;
        changed.replace_range(row_range, &replacement);
        let actual=execute(&format!("local ok,value=pcall(function() local execute=({driver})({changed}) local ctx={{type=type,byte=string.byte,own=function(t)return t end,check=function()return true end,fail=error,L={{}},U={{}},K=function(i)return 7 end,varargs={{n=0}},pack=function(...)return{{n=select('#',...),...}}end,unpack=unpack or table.unpack,number=tonumber,floor=math.floor,interpolate=string.format,cell=function(v)return{{v}}end,STOP={{}},iterate={{}},environment=_G}} return execute(ctx) end) return ok,tostring(value)"),false);
        assert!(
            actual.contains(&format!(
                "{name}_{}",
                if poison { "POISON" } else { "DECOY" }
            )),
            "{actual}"
        );
    }
}
