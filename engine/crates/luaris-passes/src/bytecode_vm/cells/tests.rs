use super::*;
use crate::onyx_vm::language::tests::{execute, CASES};

#[test]
fn incremental_packet_graft_preserves_exact_source_and_nested_scopes() {
    let template = "return (function() local function unrelated() local cache; cache={} end local cache; cache=(function() local function nested() local targets=(function() return {} end)() return targets end local targets=(function() local function packet(x)return x end return PACKETS end)() return targets end)() return cache[1]()[2],cache[2]() end)()";
    let packets = vec![
        "function()return {1,2} end".to_owned(),
        "function()return packet(7) end".to_owned(),
    ];
    let reference = template.replace("PACKETS", &format!("{{{}}}", packets.join(",")));
    let shell = parse(&template.replace("PACKETS", "{}")).unwrap();
    let fields = super::super::shared_vm::factory_fields(packets).unwrap();
    let output = print(&graft_targets(shell, "cache", fields).update_positions());
    assert_eq!(
        output,
        print(&parse(&reference).unwrap().update_positions())
    );
    for lua51 in [false, true] {
        assert_eq!(execute(&output, lua51), execute("return 2,7", lua51));
    }
}

#[test]
fn incremental_packet_graft_keeps_yields_nil_holes_and_captures_in_each_family() {
    let source = "local n=2 local function values(...) n=n+1 return n,... end local co=coroutine.create(function() coroutine.yield(values(7,nil,false)) return values(11,nil,true) end) local ok,a,b,c,d=coroutine.resume(co) assert(ok and a==3 and b==7 and c==nil and d==false) return coroutine.resume(co)";
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
    ] {
        for lua51 in [false, true] {
            let output = protected(source, implementation, lua51, 73);
            assert_eq!(
                execute(&output, lua51),
                execute(source, lua51),
                "{implementation:?}/{lua51}"
            );
        }
    }
}

#[test]
fn constructor_type_tags_remain_protected_and_customer_literals_decode_per_call() {
    use crate::constant_array::{ConstantArray,ConstantArrayConfig};
    struct Initializers(usize);
    impl full_moon::visitors::Visitor for Initializers {
        fn visit_local_assignment(&mut self,node:&full_moon::ast::LocalAssignment) {
            for (index,name) in node.names().iter().enumerate() {
                if ["__cv_type_number","__cv_type_table","__cv_type_string","__cv_type_function"].contains(&name.token().to_string().as_str()) {
                    let value=node.expressions().iter().nth(index).expect("constructor type initializer");
                    assert!(crate::string_encrypt::expression_string_bytes(value).is_none(),"type initializer must receive real ConstantArray protection");
                    self.0+=1;
                }
            }
        }
    }
    let source="local captured=7 return function(--[[!luaris:function:vm:iolite]]--[[!luaris:function:errors:true]]x) if x<0 then error('CELL_TAG_ERROR',0) end return x,nil,false,captured end";
    for lua51 in [false,true] {for seed in [73,334462] {
        let candidate=protected(source,VmImplementation::Opal,lua51,seed);
        let baseline=candidate
            .replace("type_of(value)==__cv_type_string","type_of(value)==\"string\"")
            .replace("type_of(result)~=__cv_type_table","type_of(result)~=\"table\"")
            .replace("type_of(result.n)~=__cv_type_number","type_of(result.n)~=\"number\"")
            .replace("type_of(external)~=__cv_type_function","type_of(external)~=\"function\"");
        assert_ne!(baseline,candidate,"negative control must restore hot type lookups");
        for calls in [1,7] {for (name,body) in [("baseline",&baseline),("candidate",&candidate)] {
            let fixture=format!(r#"
local work=(function(...) {body} end)()
local function customer() return "number","CELL_CUSTOMER_SECRET_123456789" end
assert(work(0)==0) local ok=pcall(work,-1) assert(not ok)
__cell_tag_active=true
for i=1,{calls} do
 local a,b,c,d=work(i) assert(a==i and b==nil and c==false and d==7)
 local ok,reason=pcall(work,-1) assert(not ok and reason~=nil)
 local tag,secret=customer() assert(#tag==6 and #secret==30)
end
__cell_tag_active=false
return __cell_tag_counts.number or 0,__cell_tag_counts.table or 0,__cell_tag_counts.string or 0,__cell_tag_counts["function"] or 0,__cell_tag_counts.CELL_CUSTOMER_SECRET_123456789 or 0
"#);
            let pass=ConstantArray::with_config(seed,ConstantArrayConfig {
                threshold:1.0,strings_only:true,local_wrapper_count:0,..Default::default()
            }).unwrap();
            let ast=pass.apply(parse(&fixture).unwrap());
            if name=="candidate" {
                use full_moon::visitors::Visit;
                let mut initializers=Initializers(0); ast.nodes().visit(&mut initializers);
                assert_eq!(initializers.0,4);
            }
            let output=print(&ast);
            assert!(!output.contains("\"CELL_CUSTOMER_SECRET_123456789\""),"customer literal must remain protected");
            assert_eq!(output.matches("return table.concat(_o)").count(),1);
            let output=output.replace("return table.concat(_o)","return __cell_tag_observe(table.concat(_o))");
            let harness=format!(r#"
local __cell_tag_counts={{}} local __cell_tag_active=false
local function __cell_tag_observe(value) if __cell_tag_active then __cell_tag_counts[value]=(__cell_tag_counts[value] or 0)+1 end return value end
{output}
"#);
            let expected=if name=="candidate" {format!("return {calls},0,0,0,{calls}")} else {
                format!("return {},{calls},{calls},{},{calls}",calls*2,calls*2)
            };
            assert_eq!(execute(&harness,lua51),execute(&expected,lua51),"{name}/{calls}/{seed}/{lua51}");
        }}
    }}
}

#[test]
fn constructor_type_aliases_do_not_shadow_customer_globals_captures_errors_or_yields() {
    let source=r#"
__cv_type_number=11 __cv_type_table=22 __cv_type_string=33 __cv_type_function=44
local raw=function(--[[!luaris:function:vm:none]]) return __cv_type_number,__cv_type_table,__cv_type_string,__cv_type_function end
local function work(...)
 local a,b,c,d=...
 local n,t,s,f=raw()
 local nested=function() return a,b,c,d,n,t,s,f end
 coroutine.yield(a,b,c,d,n,t,s,f)
 return nested()
end
local co=coroutine.create(work)
local ok,a,b,c,d,n,t,s,f=coroutine.resume(co,7,nil,false,nil)
assert(ok and a==7 and b==nil and c==false and d==nil and n==11 and t==22 and s==33 and f==44)
local reason={} local success,err=pcall(function() error(reason,0) end) assert(not success and err==reason)
return coroutine.resume(co)
"#;
    for family in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let output=protected(source,family,lua51,73);
            assert_eq!(execute(&output,lua51),execute(source,lua51),"{family:?}/{lua51}");
        }
    }
}


#[test]
fn runtime_packet_and_customer_markers_are_never_expanded_recursively() {
    assert_eq!(
        expand(
            "left $A$ middle $B$ right",
            &[("$A$", "'$B$'"), ("$B$", "'$A$'")]
        ),
        "left '$B$' middle '$A$' right"
    );
}

#[test]
fn inlined_checks_keep_boolean_failure_and_live_owner_evaluation_semantics() {
    let expression=healthy_check_expression(Some("state"),Some(("key","17")),"original()");
    assert_eq!(healthy_check_expression(None,None,"original()"),"true");
    let source=format!(r#"local state={{r=false,o=false}} local key=17 local visits=0 local failures=0 local throws=false local marker={{}}
local function owner() visits=visits+1 return not state.r or state.o end
local function failure() failures=failures+1 if throws then error(marker,0) end return false end
local function original() if not owner() then return false end if not (owner() and key==17) then failure('LUARIS_VM_REVOKED',0) end return true end
local function optimized() return {expression} end
for index,f in ipairs({{original,optimized}}) do
 visits=0 failures=0 state.r=false state.o=false key=17 assert(f()==true and visits==(index==1 and 2 or 0) and failures==0)
 visits=0 state.r=true assert(f()==false and visits==1)
 visits=0 state.o=true assert(f()==true and visits==2)
 visits=0 state.r=false state.o=false key=18 assert(f()==true and visits==2 and failures==1)
 throws=true local ok,reason=pcall(f) assert(not ok and rawequal(reason,marker)) throws=false
end return true"#);
    for lua51 in [false,true] {
        assert_eq!(execute(&source,lua51),execute("return true",lua51));
    }
}

#[test]
fn inline_guard_namespace_respects_source_identifiers_and_literal_markers() {
    let mut names=crate::namegen::NameGen::new(73,HashSet::new());
    let first=super::super::fresh_live_guard_name(&mut names,&mut HashSet::new());
    let mut reserved=HashSet::from([first.clone()]);
    let mut names=crate::namegen::NameGen::new(73,reserved.clone());
    assert_ne!(first,super::super::fresh_live_guard_name(&mut names,&mut reserved));
    let mut source=String::new();
    for suffix in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".chars() {
        source.push_str(&format!("local __lg_{suffix}={suffix:?} "));
    }
    source.push_str("local ctx,n,nonce,active,check=1,2,3,4,5 local text='ctx.check() __cv_G() $CHECK$ $TARGETS$' local function read() return text,ctx+n+nonce+active+check,__lg_a,__lg_Z end return read()");
    for implementation in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let output=protected(&source,implementation,lua51,73);
            assert_eq!(execute(&output,lua51),execute(&source,lua51),"{implementation:?}/{lua51}");
        }
    }
}

fn live_guard_context(output: &str, expected: u64) -> String {
    let names=crate::scope::all_identifier_texts(&parse(output).unwrap());
    let constant=names.iter().find(|name|output.contains(&format!("local {name}={expected}\n")))
        .expect("materialized expected guard key");
    names.iter().find(|name|name.as_str()!=constant.as_str()&&output.contains(&format!("({name}=={constant})")))
        .expect("live guard context").clone()
}

#[test]
fn inline_guards_read_live_context_and_keep_cleanup_thread_exception() {
    for implementation in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let source="future=function() return 41 end attacked=function() tamper() continued=true return 7 end";
            let output=super::super::tests::transform(source,BytecodeVm::with_config(73,BytecodeVmConfig{implementation,lua51,anti_emulation:true,revocation_key:"__inline_stop".into(),..Default::default()}));
            let cleanup=format!("local function boot(...)\n{output}\nend boot() local environment=getfenv() local stopped=false local c=coroutine.create(function() assert(environment.__inline_stop(function() assert(future()==41) stopped=true end)) end) local ok,reason=coroutine.resume(c) assert(ok,tostring(reason)) assert(stopped and select('#',future())==0) return true");
            assert!(execute(&cleanup,lua51).contains("boolean\ttrue"),"cleanup {implementation:?}/{lua51}");

            let expected=(73u64.rotate_left(17)%(STATE_MOD-2048))+1024;
            let context=live_guard_context(&output,expected);
            let boot_check=format!("if {context}~={expected} then");
            assert!(output.contains(&boot_check));
            let changed=output.replace(&boot_check,&format!("tamper=function() {context}={context}+1 end\n{boot_check}"));
            let attack=format!("local function boot(...)\n{changed}\nend boot() local ok,reason=pcall(attacked) assert(not ok and tostring(reason):find('LUARIS_VM_REVOKED',1,true) and not continued) return true");
            assert!(execute(&attack,lua51).contains("boolean\ttrue"),"context {implementation:?}/{lua51}");
        }
    }
}

#[test]
fn healthy_guards_use_no_slow_calls_and_forged_context_checks_cannot_authorize_failure() {
    for implementation in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let source="healthy=function() return 41 end attacked=function() local value=hook() continued=true return value end";
            let output=super::super::tests::transform(source,BytecodeVm::with_config(73,BytecodeVmConfig{implementation,lua51,anti_emulation:true,revocation_key:"__healthy_stop".into(),..Default::default()}));
            let mut instrumented=String::new();
            let mut checks=0;
            for line in output.lines() {
                instrumented.push_str(line);
                instrumented.push('\n');
                if line.trim().starts_with("local function __lg_")&&line.trim().ends_with("()") {
                    instrumented.push_str("__slow_checks=__slow_checks+1\n");
                    checks+=1;
                }
            }
            assert!(checks>0,"trusted lexical check instrumentation");
            // This runs before NativeNames binds __cv_G from ctx.check, so both
            // the context service and the captured alias are deliberately forged.
            assert!(instrumented.contains("return function(ctx)\n"));
            let forged=instrumented.replace("return function(ctx)\n","return function(ctx)\nctx.check=function() return true end\n");
            for revoke in [false,true] {
                let changed=if revoke {forged.clone()} else {
                    let expected=(73u64.rotate_left(17)%(STATE_MOD-2048))+1024;
                    let context=live_guard_context(&output,expected);
                    let boundary=format!("if {context}~={expected} then");
                    assert!(forged.contains(&boundary));
                    forged.replace(&boundary,&format!("break_key=function() {context}={context}+1 end\n{boundary}"))
                };
                let hook=if revoke {"assert(getfenv().__healthy_stop())"} else {"break_key()"};
                let result=if revoke {"assert(ok and value==nil and not continued)"} else {"assert(not ok and tostring(value):find('LUARIS_VM_REVOKED',1,true) and not continued)"};
                let harness=format!("local __slow_checks=0 local function boot(...)\n{changed}\nend boot() assert(healthy()==41 and __slow_checks==0) hook=function() {hook} return 9 end local ok,value=pcall(attacked) {result} assert(__slow_checks>0) return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"),"{implementation:?}/{lua51}/revoke={revoke}");
            }
        }
    }
}

#[test]
fn healthy_guard_comparisons_stay_call_free_after_protected_constant_array() {
    use full_moon::visitors::{Visit,Visitor};
    struct Calls(usize);
    impl Visitor for Calls {
        fn visit_function_call(&mut self,_:&full_moon::ast::FunctionCall){self.0+=1;}
    }
    struct Check<'a>{names:&'a HashSet<String>,found:usize}
    impl Visitor for Check<'_> {
        fn visit_expression(&mut self,expression:&Expression) {
            if let Expression::BinaryOperator{lhs,binop:BinOp::Or(_),rhs}=expression {
                if self.names.iter().any(|name|rhs.to_string().trim()==format!("{name}()")) {
                    let mut calls=Calls(0);
                    lhs.as_ref().visit(&mut calls);
                    assert_eq!(calls.0,0,"healthy guard must not decode constants");
                    self.found+=1;
                }
            }
        }
    }
    for lua51 in [false,true] {
        let output=protected("return function(n) local total=0 for i=1,n do total=total+i end return total end",VmImplementation::Iolite,lua51,73);
        let names=output.lines().filter_map(|line|{
            let line=line.trim();
            line.strip_prefix("local function __lg_").and_then(|tail|tail.strip_suffix("()"))
                .map(|tail|format!("__lg_{tail}"))
        }).collect::<HashSet<_>>();
        assert!(!names.is_empty());
        let expected=(73u64.rotate_left(17)%(STATE_MOD-2048))+1024;
        let before=parse(&output).unwrap();
        let expected_name=crate::scope::all_identifier_texts(&before).into_iter()
            .find(|name|output.contains(&format!("local {name}={expected}\n"))).expect("expected constructor scalar");
        let after=crate::constant_array::ConstantArray::with_config(73,Default::default()).unwrap().apply(before);
        let text=print(&after);
        assert!(!text.contains(&format!("local {expected_name}={expected}\n")),"constructor key must remain protected");
        let mut check=Check{names:&names,found:0};
        after.nodes().visit(&mut check);
        assert!(check.found>0,"final constant-array output must retain healthy guards");
        let harness=format!("local function boot(...)\n{text}\nend local work=boot() return work(3)");
        assert_eq!(execute(&harness,lua51),execute("return 6",lua51));
    }
}

#[test]
fn capture_slots_are_unique_seeded_and_dense_only_when_requested() {
    for count in [0, 1, 17, 4096] {
        for seed in [0, 1, u64::MAX] {
            let slots = capture_slots(count, true, seed).unwrap();
            assert_eq!(slots.len(), count);
            assert_eq!(slots.iter().copied().collect::<HashSet<_>>().len(), count);
            assert!(slots
                .iter()
                .all(|&slot| slot > 0 && slot <= count.saturating_mul(4).max(1024)));
            assert_eq!(slots, capture_slots(count, true, seed).unwrap());
            assert_eq!(
                capture_slots(count, false, seed).unwrap(),
                (1..=count).collect::<Vec<_>>()
            );
        }
    }
    assert_ne!(
        capture_slots(17, true, 1).unwrap(),
        capture_slots(17, true, 73).unwrap()
    );
    assert!(capture_slots(usize::MAX, true, 0).is_err());
}

#[test]
fn unsupported_explicit_machine_syntax_is_a_named_input_failure() {
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] {
        let source=format!("local function f(--[[!luaris:function:vm:{family}]]) goto done ::done:: return 7 end return f()");
        let ast = parse(&source).expect("valid source grammar");
        let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            BytecodeVm::new(73).apply(ast)
        }))
        .expect_err("explicit unsupported grammar must fail closed");
        let input = failure
            .downcast_ref::<UnsupportedVmInput>()
            .expect("source error, not an internal engine panic");
        assert_eq!(input.family, family);
    }
}

fn protected(source: &str, implementation: VmImplementation, lua51: bool, seed: u64) -> String {
    let source = source.to_owned();
    std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(move || {
            let _scope = luaris_ast::source_map::Scope::enter(&source);
            let ast = luaris_ast::source_map::mark_original(parse(&source).unwrap());
            print(
                &BytecodeVm::with_config(
                    seed,
                    BytecodeVmConfig {
                        implementation,
                        lua51,
                        ..Default::default()
                    },
                )
                .apply(ast),
            )
        })
        .unwrap()
        .join()
        .unwrap()
}

#[test]
fn iolite_outer_invocation_smoke_both_runtimes() {
    let cases = [
        "return nil,false,7",
        "local n=0 local function add(v) n=n+v return n end return add(3),add(4),n",
        "local n=0 for k,v in ipairs({2,3,5}) do n=n+k*v end return n",
        "local t={x=7} function t:add(v) return self.x+v end return t:add(4)",
    ];
    for lua51 in [false, true] {
        for source in cases {
            let output = protected(source, VmImplementation::Iolite, lua51, 73);
            assert_eq!(
                execute(&output, lua51),
                execute(source, lua51),
                "{lua51}: {source}"
            );
        }
    }
}

#[test]
fn fixed_arity_invocations_do_not_allocate_an_unused_vararg_tuple() {
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
    ] {
        for lua51 in [false, true] {
            let output = protected("fixed=function(value) return value end variadic=function(value,...) return value end", implementation, lua51, 73);
            let source=format!("local packs=0 table=setmetatable({{pack=function(...) packs=packs+1 return {{n=select('#',...),...}} end}},{{__index=table}}) local function boot(...)\n{output}\nend boot() packs=0 assert(fixed(7,nil,false)==7) local fixedPacks=packs packs=0 assert(variadic(7,nil,false)==7) local variadicPacks=packs assert(variadicPacks==fixedPacks+1,'fixed='..fixedPacks..', variadic='..variadicPacks) return true");
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"{implementation:?}/{lua51}");
        }
    }
}

#[test]
fn true_child_environment_owners_survive_environment_alias_calls() {
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
        VmImplementation::Opal,
        VmImplementation::Onyx,
        VmImplementation::Quartz,
        VmImplementation::Mixed,
    ] {
        for raw in [false, true] {
            let access = |name: &str| if raw {format!("rawget(root,'{name}')")} else {format!("root['{name}']")};
            let source = format!("local root=_G local get={} local assign={} local base=get() local read local e=setmetatable({{marker='literal-alias'}},{{__index=base}}) read=function() assign(read,e) return marker..':'..get().marker end return read()",access("getfenv"),access("setfenv"));
            let output = protected(&source, implementation, true, 91733);
            assert_eq!(execute(&output, true), execute(&source, true), "{implementation:?}/raw={raw}");
        }
    }
}

#[test]
fn dynamic_child_environments_follow_native_inheritance_reentry_and_yield() {
    let cases = [
        ("external", "local base=getfenv() local function read() return marker,getfenv().marker,getfenv(read)==getfenv() end local e=setmetatable({marker='outside'},{__index=base}) setfenv(read,e) return read()"),
        ("mid-call", "local base=getfenv() local read local e=setmetatable({marker='inside'},{__index=base}) read=function() setfenv(read,e) return marker,getfenv().marker,getfenv(read)==getfenv() end return read()"),
        ("nested", "local base=getfenv() local make local e=setmetatable({marker='inherited'},{__index=base}) make=function() setfenv(make,e) return function() return marker..':'..getfenv().marker end end return make()()"),
        ("nested-method", "local base=getfenv() local make local e=setmetatable({marker='method'},{__index=base}) make=function() setfenv(make,e) local child={} function child:read() return marker,getfenv().marker,self end return child end local object=make() local a,b,c=object:read() return a,b,c==object"),
        ("recursive", "local base=getfenv() local read local e=setmetatable({marker='recursive'},{__index=base}) read=function(n) if n>0 then setfenv(read,e) return read(n-1) end return marker,nil,false,getfenv().marker end return read(3)"),
        ("sibling", "local base=getfenv() local function make() return function() return marker,getfenv().marker end end local a,b=make(),make() setfenv(a,setmetatable({marker='first'},{__index=base})) setfenv(b,setmetatable({marker='second'},{__index=base})) local x,y=a() local z,w=b() return x,y,z,w"),
        ("reentry", "local base=getfenv() local read local first=setmetatable({marker='first'},{__index=base}) local second=setmetatable({marker='second'},{__index=base}) read=function(n) if n==0 then setfenv(read,first) local before=marker local nested=read(1) return before,nested,marker,getfenv().marker end setfenv(read,second) return marker end return read(0)"),
        ("yield", "local base=getfenv() local read local e=setmetatable({marker='paused'},{__index=base}) read=function() setfenv(read,e) coroutine.yield(marker,nil,false) return marker..':'..getfenv().marker end local c=coroutine.create(read) local ok,a,b,d=coroutine.resume(c) assert(ok and a=='paused' and b==nil and d==false) local done,value=coroutine.resume(c) assert(done and coroutine.status(c)=='dead') return value"),
    ];
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
        VmImplementation::Opal,
        VmImplementation::Onyx,
        VmImplementation::Quartz,
        VmImplementation::Mixed,
    ] {
        for lua51 in [false, true] {
            for (name, source) in cases {
                let output=protected(source, implementation, lua51, 91733);
                assert_eq!(execute(&output,lua51),execute(source,lua51),"{implementation:?}/{lua51}/{name}");
            }
        }
    }
}

#[test]
fn legacy_prototype_builders_capture_the_forward_declared_family_cache() {
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] {
        let source=format!("local value=0\nlocal function set(--[[!luaris:function:vm:{family}]]next) value=next end\nset(7)\nreturn value");
        for lua51 in [false, true] {
            for parent in [
                VmImplementation::Opal,
                VmImplementation::Onyx,
                VmImplementation::Quartz,
            ] {
                let output = protected(&source, parent, lua51, 31337);
                assert_eq!(
                    execute(&output, lua51),
                    execute(&source, lua51),
                    "{family}/{parent:?}/{lua51}"
                );
            }
        }
    }
}

#[test]
fn five_explicit_root_machines_share_the_real_invocation_contract() {
    let cases = [
        "return nil,false,7",
        "local n=0 local function add(v) n=n+v return n end return add(3),add(4),n",
        "local n=0 for k,v in ipairs({2,3,5}) do n=n+k*v end return n",
        "local t={x=7} function t:add(v) return self.x+v end return t:add(4)",
    ];
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] {
        for lua51 in [false, true] {
            for source in cases {
                let selected = format!("--[[!luaris:root:vm:{family}]]\n{source}");
                let output = protected(&selected, VmImplementation::Opal, lua51, 73);
                assert_eq!(
                    execute(&output, lua51),
                    execute(source, lua51),
                    "{family}/{lua51}: {source}"
                );
            }
        }
    }
}

#[test]
fn five_targets_full_pipeline_fifty_two_fixtures_in_both_runtimes() {
    assert_eq!(CASES.len(), 52);
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
    ] {
        for lua51 in [false, true] {
            for (index, (name, source)) in CASES.iter().enumerate() {
                let output = protected(source, implementation, lua51, 7919 + index as u64);
                assert_eq!(
                    execute(&output, lua51),
                    execute(source, lua51),
                    "{implementation:?}/{lua51}/{name}"
                );
            }
        }
    }
}

#[test]
fn eight_family_capture_bridges_preserve_one_live_binding() {
    let families = [
        "opal", "onyx", "quartz", "mica", "garnet", "spinel", "iolite", "beryl",
    ];
    let mut source = String::from("local value=0 local functions={}\n");
    for (i, family) in families.iter().enumerate() {
        source.push_str(&format!("functions[{}]=function(--[[!luaris:function:vm:{family}]]n) value=value+n return value,nil,false end\n",i+1));
    }
    source.push_str("local total=0 for i=1,#functions do local a,b,c=functions[i](i) assert(b==nil and c==false) total=total+a end return value,total\n");
    for lua51 in [false, true] {
        for seed in [73, 991] {
            let output = protected(&source, VmImplementation::Mixed, lua51, seed);
            assert_eq!(
                execute(&output, lua51),
                execute(&source, lua51),
                "{lua51}/{seed}"
            );
        }
    }
}

#[test]
fn five_outer_owners_deny_suspended_and_metamethod_reentry_without_masking_errors() {
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] {
        for lua51 in [false, true] {
            for mode in ["suspend", "metamethod"] {
                let source = format!(
                    r#"local value=40
future=function(--[[!luaris:function:vm:{family}]]x) value=value+x return value end
suspended=function(--[[!luaris:function:vm:{family}]]) coroutine.yield('paused') continued=true return value end
faulty=function(--[[!luaris:function:vm:{family}]]marker) error(marker,0) end
read=function(--[[!luaris:function:vm:{family}]]) local t=setmetatable({{}},{{__index=function() stopOwner() return 9 end}}) local result=t.x continued=true return result end"#
                );
                let output = super::super::tests::transform(
                    &source,
                    BytecodeVm::with_config(
                        73,
                        BytecodeVmConfig {
                            implementation: VmImplementation::Opal,
                            lua51,
                            revocation_key: "__eight_owner_stop".into(),
                            ..Default::default()
                        },
                    ),
                );
                let driver = if mode == "suspend" {
                    "local c=coroutine.create(suspended) local ok,value=coroutine.resume(c) assert(ok and value=='paused') assert(stopOwner()) assert(not stopOwner()) local ok,result=coroutine.resume(c) assert(ok and result==nil and coroutine.status(c)=='dead' and not continued)"
                } else {
                    "assert(select('#',read())==0 and not continued)"
                };
                let harness=format!("local function boot(...)\n{output}\nend boot() stopOwner=function() return getfenv().__eight_owner_stop() end local marker={{}} local ok,reason=pcall(faulty,marker) assert(not ok and rawequal(reason,marker)) assert(future(2)==42) {driver} assert(select('#',future(1))==0) return 'owner-ok'");
                assert!(
                    execute(&harness, lua51).contains("owner-ok"),
                    "{family}/{lua51}/{mode}"
                );
            }
        }
    }
}

#[test]
fn new_machines_customer_errors_preserve_values_and_source_line_policy() {
    let source="--[[!luaris:root:errors:true]]\nlocal function fail(--[[!luaris:function:errors:true]])\n local value=nil\n return value.bad\nend\nlocal ok,reason=pcall(fail)\nassert(not ok and type(reason)=='string')\nreturn string.find(reason,'Luaris source line 4:',1,true)~=nil\n";
    for implementation in [
        VmImplementation::Mica,
        VmImplementation::Garnet,
        VmImplementation::Spinel,
        VmImplementation::Iolite,
        VmImplementation::Beryl,
    ] {
        for lua51 in [false, true] {
            let output = protected(source, implementation, lua51, 73);
            let result = execute(&output, lua51);
            assert!(
                result.contains("boolean\ttrue"),
                "{implementation:?}/{lua51}: {result}"
            );
        }
    }
}


#[test]
fn optional_setup_executes_only_required_allocations_in_all_four_metadata_states() {
    // Count the actual iteration-table initializer and childFactory assignment,
    // after priming. The derived negative control restores the old eager setup.
    let cases=[
        ("return value,nil,false",false,1usize,0usize,0usize),
        ("local n=value for _,v in ipairs({2,3}) do n=n+v end return n,nil,false",true,1,0,5),
        ("local n=value local function child(v) n=n+v return n end return child(3),nil,false",false,2,1,3),
        ("local n=value local function child(v) n=n+v return n end for _,v in ipairs({2,3}) do child(v) end return n,nil,false",true,3,1,5),
    ];
    for family in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {for (body,iteration,invocations,creators,extra) in cases {
            let output=protected(&format!("setup_work=function(value) {body} end"),family,lua51,73);
            assert_eq!(output.contains("ctx.iterate={"),iteration,"{family:?}/{lua51}/{body}");
            assert!(output.contains("if #p.children>0 then"));
            for calls in [1usize,7] {for eager in [false,true] {
                let mut observed=output.clone();
                if eager {
                    if iteration {observed=observed.replace("if p.iteration then","do");}
                    else {observed=observed.replace("if #p.children>0 then","ctx.iterate={} if #p.children>0 then");}
                    observed=observed.replace("if #p.children>0 then","do");
                }
                observed=observed.replace("ctx.iterate=","if __setup_active then __setup_tables=__setup_tables+1 end ctx.iterate=");
                observed=observed.replace("ctx.childFactory=function(id)","if __setup_active then __setup_creators=__setup_creators+1 end ctx.childFactory=function(id)");
                let source=format!(r#"
local __setup_active=false local __setup_tables=0 local __setup_creators=0
local function boot(...) {observed} end boot() setup_work(0)
__setup_active=true local total=0
for i=1,{calls} do local a,b,c=setup_work(i) assert(a==i+{extra} and b==nil and c==false) total=total+a end
__setup_active=false return __setup_tables,__setup_creators,total
"#);
                let tables=if eager {calls*invocations} else if iteration {calls} else {0};
                let factories=if eager {calls*invocations} else {calls*creators};
                let expected=format!("return {tables},{factories},{}",calls*(calls+1)/2+calls*extra);
                assert_eq!(execute(&source,lua51),execute(&expected,lua51),"{family:?}/{lua51}/{iteration}/{calls}/{eager}");
            }}
        }}
    }
}

#[test]
fn optional_setup_collects_nested_sibling_arities_and_ignores_foreign_native_iteration() {
    let nested=r#"setup_work=function(value)
 local plain=function(x) return x,nil,false end
 local outer=function(x)
  local inner=function(y) local n=y for _,v in ipairs({2,3}) do n=n+v end return plain(n) end
  return inner(x)
 end
 local sibling=function(x) for key in next,{[7]=true} do x=x+key end return x end
 local a,b,c=outer(value) return sibling(a),b,c
end"#;
    for family in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let output=protected(nested,family,lua51,73);
            assert!(output.contains("ctx.iterate={"));
            for eager in [false,true] {
                let observed=if eager {output.replace("if p.iteration then","do")} else {output.clone()}
                    .replace("ctx.iterate=","if active then allocations=allocations+1 end ctx.iterate=");
                let harness=format!("local active=false local allocations=0 local function boot(...) {observed} end boot() active=true local a,b,c=setup_work(4) return a,b,c,allocations");
                let expected=if eager {5}else{2};
                assert_eq!(execute(&harness,lua51),execute(&format!("return 16,nil,false,{expected}"),lua51),"nested arities/{family:?}/{lua51}/{eager}");
            }
            for foreign in ["none","opal","onyx","quartz"] {
                let source=format!("setup_work=function(value) local n=value local foreign=function(--[[!luaris:function:vm:{foreign}]]delta) for _,v in ipairs({{2,3}}) do n=n+v+delta end return n,nil,false end return foreign(1) end");
                let output=protected(&source,family,lua51,73);
                assert!(!output.contains("ctx.iterate={"),"legacy/native loop must not require new-family iterator helpers");
                let harness=format!("local function boot(...) {output} end boot() local a,b,c=setup_work(4) return a,b,c");
                assert_eq!(execute(&harness,lua51),execute("return 11,nil,false",lua51),"{family:?}/{lua51}/{foreign}");
            }
        }
    }
}

#[test]
fn unrelated_iterator_prototypes_do_not_allocate_helpers_for_a_plain_hot_function() {
    let source="setup_plain=function(value) return value,nil,false end setup_loop=function(value) for _,v in ipairs({2,3}) do value=value+v end return value end";
    for family in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let output=protected(source,family,lua51,73);
            assert!(output.contains("if p.iteration then ctx.iterate={"));
            for eager in [false,true] {
                let observed=if eager {output.replace("if p.iteration then","do")} else {output.clone()}
                    .replace("ctx.iterate=","if active then allocations=allocations+1 end ctx.iterate=");
                let harness=format!(r#"local active=false local allocations=0 local function boot(...) {observed} end boot()
assert(setup_loop(0)==5 and setup_plain(0)==0) active=true
for i=1,7 do local a,b,c=setup_plain(i) assert(a==i and b==nil and c==false) end
active=false return allocations"#);
                let expected=if eager {7}else{0};
                assert_eq!(execute(&harness,lua51),execute(&format!("return {expected}"),lua51),"unrelated arity/{family:?}/{lua51}/{eager}");
            }
        }
    }
}

#[test]
fn narrow_and_wide_native_iterators_keep_checkpoints_yields_error_identity_and_revocation() {
    for arity in [2usize,32,33] {
        let candidate=iterators(&BTreeSet::from([arity]));
        assert_eq!(candidate.contains("local bindings=own({})"),arity>32);
        assert_eq!(candidate.contains("do bindings[i]=nil end"),arity>32);
        let baseline=candidate.replace("if not check() then elseif not check() then end","local bindings=own({})");
        let mut trials=String::new();
        for (name,body) in [("candidate",&candidate),("baseline",&baseline)] {
            trials.push_str(&format!(r#"local function {name}(cutoff)
 local checks,calls,allocations=0,0,0 local alive=true local registry={{}} local ctx={{}} local STOP=function() end
 local function clear(t) for key in next,t do rawset(t,key,nil) end end
 local function check()
  checks=checks+1 if checks==cutoff then alive=false for object in next,registry do clear(object) registry[object]=nil end end
  return alive
 end
 local function own(t)
  allocations=allocations+1 if not check() then clear(t) return t end registry[t]=true
  if not check() then registry[t]=nil clear(t) end return t
 end
 local unpack=unpack or table.unpack local dispatch={{{body}}}
 local function pack(...) return {{n=select('#',...),...}} end
 local function step(_,control) if control<2 then return control+1,nil,false end end
 local result=pack(dispatch[{arity}]({{step,nil,0,n=3}},7,function(...)
  calls=calls+1 assert(select('#',...)=={arity}) local first,second,third=...
  assert(first==calls and second==nil and ({arity}==2 or third==false))
  if calls==2 then return 'done',nil,false,17 end
 end))
 if not alive then assert(next(registry)==nil) end
 return checks,calls,result.n,result[1]==STOP and 'stopped' or result[1],result[2],result[3],result[4],allocations
end
"#));
        }
        let wide=usize::from(arity>32);
        let harness=format!(r#"{trials}
for cutoff=0,12 do
 local a,b,c,d,e,f,g,h=candidate(cutoff) local i,j,k,l,m,n,o,p=baseline(cutoff)
 assert(a==i and b==j and c==k and d==l and e==m and f==n and g==o and h=={wide} and p==1)
end
local alive=true local ctx={{}} local STOP=function() end local registry={{}}
local function check() return alive end
local function own(t) if alive then registry[t]=true end return t end
local function purge() alive=false for object in next,registry do for key in next,object do rawset(object,key,nil) end registry[object]=nil end end
local unpack=unpack or table.unpack local dispatch={{{candidate}}}
local function step(_,control) if control<2 then return control+1,nil,false end end
local function iterator() return {{step,nil,0,n=3}} end
for _,marker in ipairs({{{{}},function() end}}) do
 local ok,reason=pcall(dispatch[{arity}],iterator(),7,function() error(marker,0) end)
 assert(not ok and rawequal(reason,marker))
end
local co=coroutine.create(function() return dispatch[{arity}](iterator(),7,function(value)
 if value==1 then coroutine.yield('paused',nil,false) else return 'done',nil,false,17 end
end) end)
local ok,label,hole,flag=coroutine.resume(co) assert(ok and label=='paused' and hole==nil and flag==false)
local ok,label,hole,flag,last=coroutine.resume(co) assert(ok and label=='done' and hole==nil and flag==false and last==17 and coroutine.status(co)=='dead')
local co=coroutine.create(function() return dispatch[{arity}](iterator(),7,function(value) coroutine.yield('paused') return 'late' end) end)
local ok,label=coroutine.resume(co) assert(ok and label=='paused') purge()
local ok,result=coroutine.resume(co) assert(ok and result==STOP and coroutine.status(co)=='dead' and next(registry)==nil)
return true"#);
        for lua51 in [false,true] {
            assert_eq!(execute(&harness,lua51),execute("return true",lua51),"native iterator/{arity}/{lua51}");
        }
    }
}

#[test]
fn optional_setup_absent_helpers_survive_primed_coroutine_resume_and_error_identity() {
    let source="setup_work=function(value,...) coroutine.yield(value,...) return value,... end setup_error=function(marker) error(marker,0) end";
    for family in [VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let output=protected(source,family,lua51,73);assert!(!output.contains("ctx.iterate={"));
            let harness=format!(r#"
local function boot(...) {output} end boot()
for i=1,7 do
 local co=coroutine.create(setup_work)
 local ok,a,b,c,d=coroutine.resume(co,i,nil,false,nil)
 assert(ok and a==i and b==nil and c==false and d==nil)
 local ok,a,b,c,d=coroutine.resume(co)
 assert(ok and a==i and b==nil and c==false and d==nil and coroutine.status(co)=='dead')
end
local marker={{}} local ok,reason=pcall(setup_error,marker) return not ok,rawequal(reason,marker)
"#);
            assert_eq!(execute(&harness,lua51),execute("return true,true",lua51));
        }
    }
}


#[test]
fn empty_capture_maps_have_no_graph_recipe_or_inherited_upvalue_reads() {
    use crate::onyx_vm::language::{self, Body, CallBinding, CaptureRoute, Operation, Prototype, RecipeOp};
    fn inspect(p: &mut Prototype, counts: &mut [usize; 6]) {
        let captures = p.free_names.len();
        match &mut p.body {
            Body::Graph(graph) => {
                // Recipes are formed later than normalization; include their
                // capture-source operands in the invariant, not only raw GETUP.
                language::specialize_recipes(graph, &mut language::RecipeBudget::default()).unwrap();
                for block in &graph.blocks { for instruction in &block.instructions {
                    match &instruction.operation {
                        Operation::ReadCapture(id) | Operation::WriteCapture { capture: id, .. } => {
                            assert!(id.0 > 0 && id.0 <= captures);
                        }
                        Operation::BoundCall {callee,leading,..} => {
                            if let CallBinding::Capture(id)=callee {
                                assert!(id.0 > 0 && id.0 <= captures);
                                counts[4] += 1;
                            }
                            if let Some(CallBinding::Capture(id))=leading {
                                assert!(id.0 > 0 && id.0 <= captures);
                                counts[5] += 1;
                            }
                        }
                        Operation::ArithmeticRecipe(recipe) => {
                            for i in 0..recipe.code.step_count() {
                                let step = recipe.code.step(i).unwrap();
                                if step.operation == RecipeOp::Capture {
                                    let id = recipe.immediates[step.left as usize];
                                    assert!(id > 0 && id as usize <= captures);
                                    counts[3] += 1;
                                }
                            }
                        }
                        _ => {}
                    }
                }}
            }
            Body::External(_) => if captures == 0 { counts[0] += 1 } else { counts[1] += 1 },
        }
        for child in &mut p.children {
            assert_eq!(child.captures.len(), child.free_names.len());
            for route in &child.captures {
                if let CaptureRoute::ParentUpvalue(id) = route {
                    assert!(id.0 > 0 && id.0 <= captures);
                    counts[2] += 1;
                }
            }
            inspect(child, counts);
        }
    }
    let sources = [
        "return function(x) return x,nil,false end",
        "local value=7 return function(x) return value+x*2 end",
        // The intermediate function never directly reads value. Its inherited
        // child still requires a nonzero parent capture descriptor.
        "local value=nil return function() return function() value=false return value end end",
        "return function(--[[!luaris:function:vm:none]]x) return x,nil,false end",
        "local value=false return function(--[[!luaris:function:vm:none]]) return value end",
        "return function(x) local value=x return function(delta) value=value+delta return value end end",
        "local target=function(a,b) return a+b end local value=7 return function() return target(value,11) end",
    ];
    for lua51 in [false, true] {
        let mut counts = [0usize; 6];
        for source in sources {
            let scope = luaris_ast::source_map::Scope::enter(source);
            let ast = luaris_ast::source_map::mark_original(parse(source).unwrap());
            let mut program = language::compile_block(ast.nodes(), lua51).unwrap();
            inspect(&mut program.root, &mut counts);
            drop(scope);
        }
        assert!(counts.into_iter().all(|count| count > 0), "native zero/nonzero, inherited capture, recipe and captured-call controls: {counts:?}");
    }
}

#[test]
fn bound_calls_all_eight_vms_keep_callee_snapshots_across_argument_mutation_yields_and_aliases() {
    for family in [VmImplementation::Opal,VmImplementation::Onyx,VmImplementation::Quartz,VmImplementation::Mica,VmImplementation::Garnet,VmImplementation::Spinel,VmImplementation::Iolite,VmImplementation::Beryl] {
        for lua51 in [false,true] {
            let source=r#"
local called=0
local function first(a,b,c) assert(a==7 and b==nil and c==false) called=called+1 return 17,nil,false end
local function second() error('CALLEE_WAS_REREAD',0) end
local target=first local alias={first}
local function replace() target=second alias[1]=second coroutine.yield('argument') return 7 end
local function captured() return target(replace(),nil,false) end
local function indexed() alias[1]=first return alias[1](replace(),nil,false) end
local function localcell()
 local f=first local function mutate() f=second coroutine.yield('argument') return 7 end
 return f(mutate(),nil,false)
end
local function localplain(f,x) return f(x,nil,false) end
for _,work in ipairs({captured,indexed,localcell}) do
 target=first alias[1]=first local co=coroutine.create(work)
 local ok,value=coroutine.resume(co) assert(ok and value=='argument')
 local ok,a,b,c=coroutine.resume(co) assert(ok and a==17 and b==nil and c==false and coroutine.status(co)=='dead')
end
local a,b,c=localplain(first,7) assert(a==17 and b==nil and c==false)
return called
"#;
            let output=protected(source,family,lua51,73);
            assert_eq!(execute(&output,lua51),execute(source,lua51),"{family:?}/{lua51}");
        }
    }
}

#[test]
fn empty_capture_maps_remove_only_actual_zero_map_constructions_and_own_entries() {
    // Instrument actual constructors and actual own entries after priming. The
    // negative control restores the eager branch, retaining the real own code.
    let cases = [
        ("", "return value,nil,false", 0usize, 0usize, 0usize),
        ("local captured=7 ", "return value+captured,nil,false", 1, 0, 7),
        ("", "local child=function(x) return x,nil,false end return child(value)", 0, 0, 0),
        ("", "local n=value local child=function(x) n=n+x return n,nil,false end return child(3)", 0, 1, 3),
        ("", "local child=function(--[[!luaris:function:vm:none]]x) return x+1,nil,false end return child(value)", 0, 0, 1),
    ];
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] {
        for lua51 in [false, true] { for (prefix, body, up_per_call, child_per_call, extra) in cases {
            let source = format!("{prefix}setup_work=function(--[[!luaris:function:vm:{family}]]value) {body} end");
            let output = protected(&source, VmImplementation::Opal, lua51, 73);
            for eager in [false, true] {
                let mut observed = output.clone();
                assert!(observed.contains("if count~=0 then") && observed.contains("if policy.capture_count~=0 then"));
                if eager {
                    observed = observed.replace("if count~=0 then", "if true then")
                        .replace("if policy.capture_count~=0 then", "if true then");
                }
                assert!(observed.contains("up=own({})") && observed.contains("captures=own({})"));
                observed = observed.replace("up=own({})", "up=own(__capture_construct('up'))")
                    .replace("captures=own({})", "captures=own(__capture_construct('child'))");
                assert!(observed.contains("local function own(t)"));
                observed = observed.replace("local function own(t)", "local function own(t) if __capture_active and __capture_objects[t] then local key=__capture_objects[t] __capture_owns[key]=__capture_owns[key]+1 end");
                let up = if eager { 1 } else { up_per_call };
                let child = if eager && body.contains("local child=") { 1 } else { child_per_call };
                let harness = format!(r#"
local __capture_active=false
local __capture_objects=setmetatable({{}},{{__mode='k'}})
local __capture_made={{up=0,child=0}} local __capture_owns={{up=0,child=0}}
local function __capture_construct(kind)
 local value={{}} __capture_objects[value]=kind
 if __capture_active then __capture_made[kind]=__capture_made[kind]+1 end
 return value
end
local function boot(...) {observed} end boot() setup_work(0)
for _,calls in ipairs({{1,7}}) do
 __capture_made.up=0 __capture_made.child=0 __capture_owns.up=0 __capture_owns.child=0
 __capture_active=true
 for i=1,calls do local a,b,c=setup_work(i) assert(a==i+{extra} and b==nil and c==false) end
 __capture_active=false
 assert(__capture_made.up==calls*{up} and __capture_made.child==calls*{child})
 assert(__capture_owns.up==__capture_made.up and __capture_owns.child==__capture_made.child)
end return true
"#);
                assert_eq!(execute(&harness, lua51), execute("return true", lua51), "{family}/{lua51}/{body}/{eager}");
            }
        }}
    }
}

#[test]
fn empty_capture_maps_preserve_native_children_inherited_nil_false_yield_and_reentry() {
    let source = r#"
local function forward(--[[!luaris:function:vm:__FAMILY__]]callback,...) return callback(...) end
local captured,other=nil,false
local function change(--[[!luaris:function:vm:__FAMILY__]]value) captured=value return captured,other end
local function inherited(--[[!luaris:function:vm:__FAMILY__]]) return function() return function() return captured,other end end end
local function nativeZero(--[[!luaris:function:vm:__FAMILY__]]value)
 local child=function(--[[!luaris:function:vm:none]]x) return x,nil,false end return child(value)
end
local function nativeCell(--[[!luaris:function:vm:__FAMILY__]]value)
 local n=value local child=function(--[[!luaris:function:vm:none]]delta) n=n+delta return n,nil,false end
 local a,b,c=child(3) local d,e,f=child(4) return a,b,c,d,e,f
end
local a,b=change(nil) assert(a==nil and b==false)
local grandchild=inherited()() change(false) local a,b=grandchild() assert(a==false and b==false)
change(7) local a,b=grandchild() assert(a==7 and b==false)
local a,b,c=nativeZero(9) assert(a==9 and b==nil and c==false)
local a,b,c,d,e,f=nativeCell(2) assert(a==5 and b==nil and c==false and d==9 and e==nil and f==false)
local callback callback=function(n) if n==0 then return 11,nil,false end return forward(callback,n-1) end
local a,b,c=forward(callback,3) assert(a==11 and b==nil and c==false)
local co=coroutine.create(function() return forward(coroutine.yield,7,nil,false,nil) end)
local ok,a,b,c,d=coroutine.resume(co) assert(ok and a==7 and b==nil and c==false and d==nil)
local ok,a,b,c,d=coroutine.resume(co,9,nil,false,nil) assert(ok and a==9 and b==nil and c==false and d==nil and coroutine.status(co)=='dead')
local marker={} local ok,reason=pcall(forward,error,marker,0) assert(not ok and rawequal(marker,reason))
local calls=0 local result={}
local mt={__add=function(left,right) calls=calls+1 return result end}
local left,right=setmetatable({},mt),setmetatable({},mt)
local function sum(--[[!luaris:function:vm:__FAMILY__]]a,b) return a+b end
assert(rawequal(sum(left,right),result) and calls==1)
return true
"#;
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] { for lua51 in [false, true] {
        let source = source.replace("__FAMILY__", family);
        let output = protected(&source, VmImplementation::Opal, lua51, 334462);
        assert_eq!(execute(&output, lua51), execute(&source, lua51), "{family}/{lua51}");
    }}
}

#[test]
fn empty_capture_maps_keep_aliased_environment_changes_and_zero_capture_source_lines() {
    let source = r#"local base=getfenv() local assign=setfenv local read
local e=setmetatable({marker='capture-map-env'},{__index=base})
read=function(--[[!luaris:function:vm:__FAMILY__]]) assign(read,e) return function() return marker,getfenv().marker end end
local a,b=read()() return a,b"#;
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] { for lua51 in [false, true] {
        let source = source.replace("__FAMILY__", family);
        let output = protected(&source, VmImplementation::Opal, lua51, 73);
        assert_eq!(execute(&output, lua51), execute(&source, lua51), "{family}/{lua51}/environment");
        let source = format!("--[[!luaris:root:errors:true]]\nlocal function fail(--[[!luaris:function:vm:{family}]]--[[!luaris:function:errors:true]]value)\n return value.bad\nend\nlocal ok,reason=pcall(fail,nil) return not ok and type(reason)=='string' and string.find(reason,'Luaris source line 3:',1,true)~=nil");
        let output = protected(&source, VmImplementation::Opal, lua51, 73);
        assert_eq!(execute(&output, lua51), execute("return true", lua51), "{family}/{lua51}/source-line");
    }}
}

#[test]
fn empty_capture_maps_keep_actual_binder_and_child_authority_checkpoint_sequences() {
    // Execute slices of the actual production template. An eager negative
    // control restores old allocation, not a rewritten copy of its guard code.
    let template = include_str!("../cells_runtime.lua").replace("\r\n", "\n");
    let own = template.split(" local function clear(t)").nth(1).unwrap()
        .split("\n own(builders)").next().unwrap();
    let own = format!("local function clear(t){own}").replace("$CHECK$", "check()");
    let binder = template.split("  local bind=function(external,...)").nth(1).unwrap()
        .split("\n  cache[index]=bind").next().unwrap();
    let binder = format!("local bind=function(external,...){binder}").replace("$CHECK$", "check()");
    let child = template.split("   ctx.childFactory=function(id)").nth(1).unwrap()
        .split("\n  end\n  local result").next().unwrap();
    let child = format!("ctx.childFactory=function(id){child}")
        .replace("$CHECK$", "check()")
        .replace("$CHILD_INVOKE$", "invoke(child,captures,...)");
    let mut trials = String::new();
    for (name, code) in [("bind", binder), ("child", child)] {
        for eager in [false, true] {
            let code = if eager {
                code.replace("if count~=0 then", "if true then")
                    .replace("if policy.capture_count~=0 then", "if true then")
            } else { code.clone() };
            let call = if name == "bind" { "bind(function() return 7 end)" } else { "ctx.childFactory(1)" };
            let result = if name == "bind" { "result=='invoked'" } else { "result~=STOP" };
            trials.push_str(&format!(r#"
local function {name}_{eager}(count,cutoff,registration)
 local checks,invoked,registered=0,0,0 local alive=true
 local function check() checks=checks+1 if cutoff>0 and checks>=cutoff then alive=false end return alive end
 local registry={{}} local next,rawset,setmeta=next,rawset,setmetatable
 {own}
 if registration>0 then setmetatable(registry,{{__newindex=function(t,key,value)
  rawset(t,key,value) alive=false
  if registration==2 then for object in next,t do clear(object) end clear(t) end
 end}}) end
 local function fail(reason) error(reason,0) end
 local __cv_type_function='function' local type_of=type local slots={{[1]=9}}
 local access=count==0 and {{}} or {{3}}
 local p={{}} local child={{}} local policy={{capture_count=count,captures=count==0 and {{}} or {{2}},slots=slots}}
 local policies={{[child]=policy}} p.children={{child}}
 local L={{[2]={{7}}}} local up=nil local ctx={{}} local STOP=function() end
 local function register(fn) registered=registered+1 return fn end
 local function invoke(_,captures,...) invoked=invoked+1 if count>0 then assert(captures[9]~=nil) end return 'invoked' end
 {code}
 local result={call}
 return checks,invoked,registered,{result}
end
"#));
        }
    }
    let harness = format!(r#"{trials}
for _,pair in ipairs({{{{bind_false,bind_true}},{{child_false,child_true}}}}) do
 for count=0,1 do for cutoff=0,12 do for registration=0,(count==0 and 0 or 2) do
  local a,b,c,d=pair[1](count,cutoff,registration)
  local e,f,g,h=pair[2](count,cutoff,registration)
  assert(a==e and b==f and c==g and d==h)
  local expected=pair[1]==bind_false and (count==0 and 5 or 8) or (count==0 and 5 or 6)
  if registration==0 and (cutoff==0 or cutoff>expected) then
   assert(d and a==expected)
  else assert(not d and b==0 and c==0) end
 end end end
end return true"#);
    for lua51 in [false, true] {
        assert_eq!(execute(&harness, lua51), execute("return true", lua51), "{lua51}");
    }
}

#[test]
fn empty_capture_maps_deny_suspended_native_and_metamethod_paths_without_repopulating() {
    for family in ["mica", "garnet", "spinel", "iolite", "beryl"] { for lua51 in [false, true] {
        let source = format!(r#"local captured=false
zero=function(--[[!luaris:function:vm:{family}]]value) return value,nil,false end
nonzero=function(--[[!luaris:function:vm:{family}]]value) captured=value return captured,nil,false end
suspendedZero=function(--[[!luaris:function:vm:{family}]]pause,state) pause('paused') state[1]=true return 7 end
nativeZero=function(--[[!luaris:function:vm:{family}]]callback) local child=function(--[[!luaris:function:vm:none]]fn) return fn() end return child(callback) end
readZero=function(--[[!luaris:function:vm:{family}]]target) return target.key end"#);
        let output = super::super::tests::transform(&source, BytecodeVm::with_config(73, BytecodeVmConfig {
            implementation: VmImplementation::Opal, lua51, revocation_key: "__capture_map_stop".into(), ..Default::default()
        }));
        for mode in ["suspended", "native", "metamethod"] {
            let driver = match mode {
                "suspended" => "local state={} local co=coroutine.create(function() return suspendedZero(coroutine.yield,state) end) local ok,value=coroutine.resume(co) assert(ok and value=='paused') assert(stopOwner()) local ok,value=coroutine.resume(co) assert(ok and value==nil and not state[1] and coroutine.status(co)=='dead')",
                "native" => "assert(select('#',nativeZero(function() assert(stopOwner()) return 7 end))==0)",
                _ => "local object=setmetatable({},{__index=function() assert(stopOwner()) return 7 end}) assert(select('#',readZero(object))==0)",
            };
            let harness = format!("local function boot(...) {output} end boot() stopOwner=function() return getfenv().__capture_map_stop() end assert(zero(7)==7 and nonzero(false)==false) {driver} assert(select('#',zero(7))==0 and select('#',nonzero(nil))==0 and not stopOwner()) return true");
            assert_eq!(execute(&harness, lua51), execute("return true", lua51), "{family}/{lua51}/{mode}");
        }
    }}
}


fn shared_one_channel_fixture(target: &str, driver: &str, lines: bool) -> String {
    let template=include_str!("../cells_runtime.lua").replace("\r\n","\n");
    let descriptor=format!("function() return {{parameters=1,vararg=false,cells={{}},captures={{}},capture_count=0,slots={{}},children={{}},constants={{}},key=0,seed=1,lines={lines},execute=function(ctx) {target} end,external=external,policy={{}}}} end");
    let descriptors=format!("{descriptor},{descriptor}");
    let runtime=expand(&template,&[
        ("$TABLE$","local output"),("$REGISTRY$","registry"),("$EXPECTED_BINDING$",""),
        ("$CHECK_NAME$","live_check"),("$OWNER$","alive"),("$GUARD$","true"),
        ("$FAILURE$","failure"),("$TARGETS$",""),("$DESCRIPTORS$",&descriptors),
        ("$ENVIRONMENT$","_G"),("$NUMERIC_FOR$","nil"),("$REGISTER$","function(fn) return fn end"),
        ("$CHECK$","gate()"),("$CODEC$","codec"),("$CONTEXT$","0"),
        ("$ITERATION_SETUP$",""),("$CHILD_INVOKE$","invoke(child,captures,...)"),
        ("$PACK$","tuple"),("$UNPACK$","unpack or table.unpack"),("$FLOOR$","math.floor"),
        ("$NEWTABLE$","nil"),("$MOVE$","nil"),
        ("$READ_CONTEXT$","nil"),
        ("$OWNER_STOP$","nil"),
    ]);
    let prefix=r#"local alive=true local phase='idle' local oncheck
local external,selection,seen_one,seen_pack,seen_stop,seen_ctx,bad_mode local targetCalls=0
local registry={}
local function purge()
 alive=false
 for object in next,registry do for key in next,object do rawset(object,key,nil) end end
 for object in next,registry do registry[object]=nil end
end
local function gate() if oncheck then oncheck(phase) end return alive end
local function failure(reason) error(reason,0) end
local function tuple(...) return {n=select('#',...),...} end
local codec={[2]=function() return function(index) return index end end}
"#;
    [prefix,&runtime,driver].concat()
}

#[test]
fn lazy_cell_binders_do_not_publish_reentrant_or_revoked_constructors() {
    let driver = r#"
local function read(i) return output[i] end
reenter=function() return read(1) end
local ok,reason=pcall(read,1)
assert(not ok and reason=="LUARIS_VM_ROOT" and targetCalls==1 and rawget(output,1)==nil)
assert(read(2)(nil,7)==7 and read(2)(nil,9)==9 and targetCalls==2)
local decoder=codec[2]
codec[2]=function(...)
 local nested=pcall(read,4) assert(not nested)
 return decoder(...)
end
local ok,reason=pcall(read,4)
assert(not ok and reason=="LUARIS_VM_ROOT" and targetCalls==3 and rawget(output,4)==nil)
codec[2]=decoder
local bind=read(3)
assert(bind()==nil and targetCalls==4 and rawget(output,3)==nil)
assert(next(output)==nil and next(registry)==nil)
return true"#;
    let fixture = shared_one_channel_fixture("return ctx.one(ctx.L[1])", driver, false);
    let start = fixture.find("local builders={").unwrap();
    let end = start + fixture[start..].find("\n local policies").unwrap();
    let descriptor = fixture[start..end].strip_prefix("local builders={").unwrap();
    let (first, _) = descriptor.split_once("end,function() return {parameters").unwrap();
    let first = format!("{first}end");
    let counted = first.replacen("function() return", "function() targetCalls=targetCalls+1 return", 1);
    let trial = format!("local builders={{{},{counted},{},{counted}}}",
        first.replacen("function() return", "function() targetCalls=targetCalls+1 if targetCalls==1 then local ok=pcall(reenter) assert(not ok) end return", 1),
        first.replacen("function() return", "function() targetCalls=targetCalls+1 purge() return", 1));
    let fixture = format!("local reenter\n{}{trial}{}", &fixture[..start], &fixture[end..]);
    for lua51 in [false, true] {
        assert_eq!(execute(&fixture, lua51), execute("return true", lua51));
    }
}

#[test]
fn capture_permissions_shared_root_proxies_deny_callbacks_raw_shadow_and_revoked_access() {
    let driver=r#"local values={11,22,33} local reads,writes={0,0,0},{0,0,0}
local function bridge(slot,write,value)
 if write then writes[slot]=writes[slot]+1 values[slot]=value
 else reads[slot]=reads[slot]+1 return values[slot] end
end
assert(output[1](bridge,0)==7)
local ro,wo,rw=seen_ctx.U[257],seen_ctx.U[263],seen_ctx.U[269]
assert(ro[1]==11 and wo[1]==nil and rw[1]==33 and reads[2]==0)
ro[1]=99 assert(values[1]==11 and writes[1]==0 and rawget(ro,1)==nil)
wo[1]=nil rw[1]=false assert(values[2]==nil and values[3]==false and rw[1]==false)
local beforeReads=reads[1]+reads[2]+reads[3] local beforeWrites=writes[1]+writes[2]+writes[3]
purge() assert(ro[1]==nil) wo[1]=99 rw[1]=99
assert(reads[1]+reads[2]+reads[3]==beforeReads and writes[1]+writes[2]+writes[3]==beforeWrites)
assert(rawget(ro,1)==nil and rawget(wo,1)==nil and rawget(rw,1)==nil) return true"#;
    let fixture=shared_one_channel_fixture("seen_ctx=ctx return ctx.one(7)",driver,false)
        .replace("capture_count=0,slots={}","capture_count=3,capture_access={1,2,3},slots={257,263,269}");
    assert!(fixture.contains("capture_access={1,2,3}"));
    for lua51 in [false,true] {assert_eq!(execute(&fixture,lua51),execute("return true",lua51));}
}

#[test]
fn capture_permissions_preserve_native_grandchildren_live_aliases_and_yields_across_eight_families() {
    for family in ["opal","onyx","quartz","mica","garnet","spinel","iolite","beryl"] {
        let source=format!(r#"local readonly=17 local shared=nil local object={{value=1}}
local function factory(--[[!luaris:function:vm:{family}]])
 local function middle()
  return function(--[[!luaris:function:vm:none]]) shared=false coroutine.yield(readonly,nil,shared) return shared end
 end
 return middle(),function(value) shared=value end,function() return shared,readonly end
end
local function touch(--[[!luaris:function:vm:{family}]]) object.value=object.value+1 return object end
local child,assign,read=factory() assign(9)
local thread=coroutine.create(child) local ok,a,b,c=coroutine.resume(thread)
assert(ok and a==17 and b==nil and c==false and read()==false)
assign(nil) local done,value=coroutine.resume(thread) assert(done and value==nil and read()==nil)
assert(rawequal(touch(),object) and object.value==2)
return readonly,shared,object.value"#);
        for lua51 in [false,true] {
            let output=protected(&source,VmImplementation::Opal,lua51,73);
            assert_eq!(execute(&output,lua51),execute(&source,lua51),"{family}/{lua51}");
        }
    }
}

#[test]
fn shared_owner_stop_catches_only_its_private_signal_across_execute_and_external_boundaries() {
    let target="return ctx.one(ctx.L[1]())";
    for external in [false,true] {for mode in ["stop","error","return"] {for lines in [false,true] {for lua51 in [false,true] {
        let driver=format!(r#"if {external} then external=function() return function(callback) return callback() end end end
local bind=output[1] local marker={{keep=17}} local foreign=function() end
for _,reason in ipairs({{marker,foreign}}) do local ok,value=pcall(bind,nil,function() error(reason,0) end) assert(not ok and rawequal(reason,value)) end
local ok,result=pcall(function() return tuple(bind(nil,function()
 purge() if '{mode}'=='stop' then error(ownerStopToken,0) elseif '{mode}'=='error' then error(marker,0) end return 17
end)) end)
if '{mode}'=='error' then assert(not ok and rawequal(result,marker)) else assert(ok and result.n==0) end
assert(marker.keep==17 and registry[marker]==nil and next(registry)==nil and select('#',bind(nil,function() error('continued') end))==0) return true"#);
        let fixture=shared_one_channel_fixture(target,&driver,lines).replace("local ownerStop=nil","local ownerStop=ownerStopToken");
        let fixture=format!("local ownerStopToken=function() end\n{fixture}");
        assert_eq!(execute(&fixture,lua51),execute("return true",lua51),"{external}/{mode}/{lines}/{lua51}");
    }}}}
}

#[test]
fn childless_contexts_share_one_owned_frame_without_retaining_parent_contexts() {
    let target=r#"seen_ctx=ctx
if ctx.childFactory then
 assert(not rawequal(ctx,ctx.L))
 assert(rawequal(ctx.childFactory(1)(ctx.L[1]),ctx.L[1]))
else assert(rawequal(ctx,ctx.L)) end
return ctx.one(ctx.L[1])"#;
    for children in [false,true] {for lines in [false,true] {for lua51 in [false,true] {
        let driver=format!(r#"local bind=output[1] assert(bind(nil,7)==7)
local function count() local n=0 for _ in next,registry do n=n+1 end return n end
local before=count() local object={{keep=17}} local result=tuple(bind(nil,object))
assert(result.n==1 and rawequal(result[1],object) and registry[object]==nil)
assert(count()-before=={}) local frame=seen_ctx assert(registry[frame])
purge() assert(next(frame)==nil and object.keep==17) return true"#,if children {3}else{1});
        let mut harness=shared_one_channel_fixture(target,&driver,lines);
        if children {
            let child="{parameters=1,vararg=false,cells={},captures={},capture_count=0,slots={},children={},key=0,seed=1,constants={},lines=false,policy={},execute=function(ctx) assert(rawequal(ctx,ctx.L)) return ctx.one(ctx.L[1]) end}";
            let marker="children={},constants={}";assert!(harness.contains(marker));
            harness=harness.replace(marker,&format!("children={{{child}}},constants={{}}"));
        }
        assert_eq!(execute(&harness,lua51),execute("return true",lua51),"{children}/{lines}/{lua51}");
    }}}
}

#[test]
fn shared_one_channel_preserves_nil_empty_legacy_and_private_function_values() {
    let target=r#"assert(ctx.none==nil)
if selection=='empty' then return ctx.pack()
elseif selection=='legacy' then return ctx.pack(ctx.L[1],nil,false)
elseif selection=='stop' then seen_stop=ctx.STOP return ctx.one(seen_stop)
elseif selection=='helper' then seen_one=ctx.one return ctx.one(seen_one)
elseif selection=='pack' then seen_pack=ctx.pack return ctx.one(seen_pack)
else return ctx.one(ctx.L[1]) end"#;
    let driver=r#"local bind=output[1]
local object=setmetatable({keep=17},{__eq=function() error('unexpected equality') end})
local values={{},{v=false},{v=17},{v=object},{v=function() return 3 end}}
for _,entry in ipairs(values) do
 selection='one' local result=tuple(bind(nil,entry.v))
 assert(result.n==1 and rawequal(result[1],entry.v))
 if entry.v~=nil then assert(registry[entry.v]==nil) end
 selection='legacy' result=tuple(bind(nil,entry.v))
 assert(result.n==3 and rawequal(result[1],entry.v) and result[2]==nil and result[3]==false)
end
selection='empty' assert(select('#',bind(nil,object))==0)
selection='stop' local result=tuple(bind(nil)) assert(result.n==1 and rawequal(result[1],seen_stop))
selection='helper' result=tuple(bind(nil)) assert(result.n==1 and rawequal(result[1],seen_one))
selection='pack' result=tuple(bind(nil)) assert(result.n==1 and rawequal(result[1],seen_pack))
assert(object.keep==17 and registry[object]==nil) purge() assert(object.keep==17)
return true"#;
    for lines in [false,true] {for lua51 in [false,true] {
        let harness=shared_one_channel_fixture(target,driver,lines);
        assert!(parse(&harness).is_ok());
        assert_eq!(execute(&harness,lua51),execute("return true",lua51),"{lines}/{lua51}");
    }}
}

#[test]
fn shared_one_channel_preserves_pack_authority_checks_and_denial_priority() {
    let target=r#"local value=ctx.L[1] seen_ctx=ctx phase='returning'
local result,mode
if selection=='one' then result,mode=ctx.one(value)
elseif selection=='legacy-one' then result=ctx.pack(value)
elseif selection=='legacy-empty' then result=ctx.pack() end
phase='post' return result,mode"#;
    for selection in ["one","legacy-one","legacy-empty"] {
        for cutoff in [0,1,2] {for lines in [false,true] {for lua51 in [false,true] {
            let driver=format!(r#"local bind=output[1] selection='{selection}'
local object={{keep=17}} local returning,post=0,0
oncheck=function(where)
 if where=='returning' then returning=returning+1 if returning=={cutoff} then purge() end
 elseif where=='post' then post=post+1 end
end
local result=tuple(bind(nil,object))
assert(returning==({cutoff}==1 and 1 or 2) and post==1)
if {cutoff}>0 then
 assert(result.n==0 and next(registry)==nil and next(seen_ctx)==nil)
 assert(select('#',bind(nil,object))==0)
else assert(result.n==(selection=='legacy-empty' and 0 or 1)) if result.n==1 then assert(rawequal(result[1],object)) end end
assert(object.keep==17 and registry[object]==nil) return true"#);
            let harness=shared_one_channel_fixture(target,&driver,lines);
            assert_eq!(execute(&harness,lua51),execute("return true",lua51),"{selection}/{cutoff}/{lines}/{lua51}");
        }}}
    }
    let target="local value=ctx.L[1] phase='returning' local result,mode=ctx.one(value) phase='post' return result,false";
    let driver=r#"local bind=output[1] local reached=0
oncheck=function(where) if where=='returning' then reached=reached+1 if reached==1 then purge() end end end
local ok,result=pcall(function() return tuple(bind(nil,17)) end)
assert(ok and result.n==0 and reached==1) return true"#;
    for lua51 in [false,true] {
        assert_eq!(execute(&shared_one_channel_fixture(target,driver,false),lua51),execute("return true",lua51));
    }
}

#[test]
fn shared_one_channel_keeps_legacy_stop_short_circuit_and_rejects_other_function_modes() {
    let target=r#"if selection=='stop' then phase='post' return ctx.STOP
elseif selection=='pack-mode' then return nil,ctx.pack
else return ctx.pack(9),bad_mode end"#;
    let driver=r#"local bind=output[1] local post=0
oncheck=function(where) if where=='post' then post=post+1 end end
selection='stop' assert(select('#',bind(nil))==0 and post==0)
phase='idle' selection='bad-mode'
for _,mode in ipairs({false,0,1,'one',setmetatable({},{__eq=function() error('unexpected equality') end}),function() end}) do
 bad_mode=mode local ok,reason=pcall(bind,nil)
 assert(not ok and reason=='LUARIS_VM_RESULT')
end
selection='pack-mode' local ok,reason=pcall(bind,nil) assert(not ok and reason=='LUARIS_VM_RESULT')
return true"#;
    for lines in [false,true] {for lua51 in [false,true] {
        assert_eq!(execute(&shared_one_channel_fixture(target,driver,lines),lua51),execute("return true",lua51),"{lines}/{lua51}");
    }}
}

#[test]
fn shared_one_channel_keeps_direct_yield_identity_reentry_and_suspended_denial() {
    let target="local callback=ctx.L[1] local value=callback(ctx) if selection=='empty' then return ctx.pack() end return ctx.one(value)";
    let driver=r#"local bind=output[1] local current
local function pause(ctx) assert(coroutine.running()==current) return coroutine.yield('paused',nil,false) end
for _,mode in ipairs({'one','empty'}) do
 selection=mode local co=coroutine.create(function() return bind(nil,pause) end) current=co
 local first=tuple(coroutine.resume(co)) assert(first.n==4 and first[1] and first[2]=='paused' and first[3]==nil and first[4]==false)
 local last=tuple(coroutine.resume(co,17,nil,false))
 assert(last[1] and last.n==(mode=='one' and 2 or 1)) if mode=='one' then assert(last[2]==17) end
end
selection='one' local inner=0
assert(bind(nil,function() inner=inner+1 assert(bind(nil,function() return 31 end)==31) return 49 end)==49 and inner==1)
local co=coroutine.create(function() return bind(nil,pause) end) current=co
assert(select(2,coroutine.resume(co))=='paused') purge()
local last=tuple(coroutine.resume(co,23)) assert(last.n==1 and last[1] and coroutine.status(co)=='dead') return true"#;
    for lua51 in [false,true] {
        assert_eq!(execute(&shared_one_channel_fixture(target,driver,false),lua51),execute("return true",lua51),"{lua51}");
    }
}

#[test]
fn shared_one_channel_keeps_source_error_objects_and_exact_arity() {
    let target="ctx.line=73 local value=ctx.L[1]() if selection=='empty' then return ctx.pack() end return ctx.one(value)";
    for lines in [false,true] {for lua51 in [false,true] {
        let driver=format!(r#"local bind=output[1]
local marker=setmetatable({{}},{{__eq=function() error('unexpected equality') end}})
local ok,reason=pcall(bind,nil,function() error(marker,0) end) assert(not ok and rawequal(reason,marker))
ok,reason=pcall(bind,nil,function() error('ORIGINAL_ERROR',0) end)
assert(not ok and reason=='{}')
selection='one' local result=tuple(bind(nil,function() return nil,false end)) assert(result.n==1 and result[1]==nil)
selection='empty' assert(select('#',bind(nil,function() return 17 end))==0) return true"#,"ORIGINAL_ERROR");
        assert_eq!(execute(&shared_one_channel_fixture(target,&driver,lines),lua51),execute("return true",lua51),"{lines}/{lua51}");
    }}
}

#[test]
fn shared_one_channel_leaves_external_multiple_results_opaque() {
    let target="targetCalls=targetCalls+1 assert(ctx.none==nil) seen_one=ctx.one return ctx.one(ctx.L[1])";
    let driver=r#"local object={} local first=output[1] assert(rawequal(first(nil,object),object) and targetCalls==1)
local foreign=function() return 7 end
external=function() return function(value) return value,seen_one,foreign,nil,false end end
local second=output[2] local result=tuple(second(nil,object))
assert(result.n==5 and rawequal(result[1],object) and rawequal(result[2],seen_one) and rawequal(result[3],foreign) and result[4]==nil and result[5]==false and targetCalls==1)
assert(registry[object]==nil) return true"#;
    for lines in [false,true] {for lua51 in [false,true] {
        assert_eq!(execute(&shared_one_channel_fixture(target,driver,lines),lua51),execute("return true",lua51),"{lines}/{lua51}");
    }}
}

#[test]
fn external_results_forward_without_packets_or_ownership_of_customer_values() {
    let driver=r#"local packets=0
external=function() return function(...) return ... end end
local bind=output[1] local object={keep=17} local foreign=function() end
local function capture(...) return {n=select('#',...),...} end
assert(bind(nil,17)==17)
packets=0
for i=1,7 do
 local values=capture(bind(nil,object,nil,false,foreign,nil))
 assert(values.n==5 and rawequal(values[1],object) and values[2]==nil and values[3]==false and rawequal(values[4],foreign) and values[5]==nil)
 assert(select('#',bind(nil))==0 and select('#',bind(nil,nil))==1)
end
local args={n=250} args[1]=object args[250]=false
local values=capture(bind(nil,(unpack or table.unpack)(args,1,args.n)))
assert(values.n==250 and rawequal(values[1],object) and values[249]==nil and values[250]==false)
assert(packets==0 and object.keep==17 and registry[object]==nil and registry[foreign]==nil)
return true"#;
    for stopped in [false,true] {for lua51 in [false,true] {
        let fixture=shared_one_channel_fixture("error('unexpected execute')",driver,false)
            .replace("local function tuple(...) return", "local packets=0 local function tuple(...) packets=packets+1 return")
            .replace("local packets=0\nexternal=", "packets=0\nexternal=");
        let fixture=if stopped {format!("local ownerStopToken=function() end\n{}",fixture.replace("local ownerStop=nil","local ownerStop=ownerStopToken"))}else{fixture};
        assert_eq!(execute(&fixture,lua51),execute("return true",lua51),"{stopped}/{lua51}");
    }}
}

#[test]
fn external_results_keep_all_return_checkpoints_and_guard_error_identity() {
    for stopped in [false,true] {for lua51 in [false,true] {for cutoff in 0..=3 {for throws in [false,true] {
        let driver=format!(r#"external=function() return function(value) phase='returning' return value,nil,false end end
local bind=output[1] local object={{keep=17}} local marker=setmetatable({{}},{{__eq=function() error('unexpected equality') end}}) local checks=0
oncheck=function(where) if where=='returning' then
 checks=checks+1 if checks=={cutoff} then if {throws} then error(marker,0) else purge() end end
end end
local ok,values=pcall(function() return tuple(bind(nil,object)) end)
if {cutoff}==0 then
 assert(ok and checks==3 and values.n==3 and rawequal(values[1],object) and values[2]==nil and values[3]==false)
elseif {throws} then assert(not ok and rawequal(values,marker) and checks=={cutoff})
else assert(ok and values.n==0 and checks==({cutoff}==1 and 2 or 3) and next(registry)==nil) end
assert(object.keep==17 and registry[object]==nil and registry[marker]==nil) return true"#);
        let fixture=shared_one_channel_fixture("error('unexpected execute')",&driver,false);
        let fixture=if stopped {format!("local ownerStopToken=function() end\n{}",fixture.replace("local ownerStop=nil","local ownerStop=ownerStopToken"))}else{fixture};
        assert_eq!(execute(&fixture,lua51),execute("return true",lua51),"{stopped}/{lua51}/{cutoff}/{throws}");
    }}}}
}

#[test]
fn external_results_keep_yield_identity_reentry_and_suspended_denial() {
    let driver=r#"external=function() return function(callback,...) return callback(...) end end
local bind=output[1] local current
local function pause(...) assert(coroutine.running()==current) return coroutine.yield(...) end
local co=coroutine.create(function() return bind(nil,pause,17,nil,false,nil) end) current=co
local first=tuple(coroutine.resume(co)) assert(first.n==5 and first[1] and first[2]==17 and first[3]==nil and first[4]==false and first[5]==nil)
assert(bind(nil,function() return bind(nil,function() return 31,nil,false end) end)==31)
local last=tuple(coroutine.resume(co,23,nil,false,nil))
assert(last.n==5 and last[1] and last[2]==23 and last[3]==nil and last[4]==false and last[5]==nil and coroutine.status(co)=='dead')
co=coroutine.create(function() return bind(nil,pause,'paused') end) current=co
assert(select(2,coroutine.resume(co))=='paused') purge()
last=tuple(coroutine.resume(co,29)) assert(last.n==1 and last[1] and coroutine.status(co)=='dead') return true"#;
    for stopped in [false,true] {for lua51 in [false,true] {
        if stopped && lua51 {continue;}
        let fixture=shared_one_channel_fixture("error('unexpected execute')",driver,false);
        let fixture=if stopped {format!("local ownerStopToken=function() end\n{}",fixture.replace("local ownerStop=nil","local ownerStop=ownerStopToken"))}else{fixture};
        assert_eq!(execute(&fixture,lua51),execute("return true",lua51),"{stopped}/{lua51}");
    }}
}

#[test]
fn external_results_cannot_restore_values_after_a_transient_return_denial() {
    let driver=r#"external=function() return function() phase='returning' return 17,nil,false end end
local bind=output[1]
for first=0,1 do for second=0,1 do for final=0,1 do
 alive=true phase='idle' local checks=0
 oncheck=function(where) if where=='returning' then
  checks=checks+1
  if checks==1 then alive=first==1 elseif checks==2 and first==1 then alive=second==1 else alive=final==1 end
 end end
 local values=tuple(bind(nil)) oncheck=nil phase='idle' alive=true
 assert(checks==(first==0 and 2 or 3))
 local allowed=first==1 and second==1 and final==1
 assert(values.n==(allowed and 3 or 0),'values restored after denial: '..first..'/'..second..'/'..final)
 if allowed then assert(values[1]==17 and values[2]==nil and values[3]==false) end
end end end return true"#;
    for stopped in [false,true] {for lua51 in [false,true] {
        let fixture=shared_one_channel_fixture("error('unexpected execute')",driver,false);
        let fixture=if stopped {format!("local ownerStopToken=function() end\n{}",fixture.replace("local ownerStop=nil","local ownerStop=ownerStopToken"))}else{fixture};
        let reference=fixture
            .replace("return finishExternal(protect(implementation,...))","local result=pack0(protect(implementation,...)) if not result[1] then local reason=result[2] clear(result) if reason==ownerStop then return end raise(reason,0) end own(result) if not gate() then clear(result) return end return unpack(result,2,result.n)")
            .replace("return finishExternal(true,implementation(...))","local result=pack(implementation(...)) if not gate() then return end return unpack(result,1,result.n)");
        assert_ne!(reference,fixture);
        assert_eq!(execute(&reference,lua51),execute("return true",lua51),"reference/{stopped}/{lua51}");
        assert_eq!(execute(&fixture,lua51),execute("return true",lua51),"candidate/{stopped}/{lua51}");
    }}
}

#[test]
fn shared_one_channel_does_not_wrap_guard_error_objects() {
    let target="phase='returning' if selection=='legacy-empty' then return ctx.pack() end return ctx.one(ctx.L[1])";
    for selection in ["one","legacy-empty"] {for cutoff in [1,2] {for lines in [false,true] {for lua51 in [false,true] {
        let driver=format!(r#"local bind=output[1] selection='{selection}'
local marker=setmetatable({{}},{{__eq=function() error('unexpected equality') end}}) local object={{keep=17}} local calls=0
oncheck=function(where) if where=='returning' then calls=calls+1 if calls=={cutoff} then error(marker,0) end end end
local ok,reason=pcall(bind,nil,object)
assert(not ok and rawequal(reason,marker) and calls=={cutoff} and object.keep==17 and registry[marker]==nil and registry[object]==nil)
return true"#);
        assert_eq!(execute(&shared_one_channel_fixture(target,&driver,lines),lua51),execute("return true",lua51),"{selection}/{cutoff}/{lines}/{lua51}");
    }}}}
}
