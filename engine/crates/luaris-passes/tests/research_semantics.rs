//! Synthetic counterexamples derived from research themes, not protected inputs.
//! Execute originals and transformed code in real standalone Luau.
use luaris_ast::{parse, print, Transform};
use luaris_passes::{bytecode_vm::{BytecodeVm, BytecodeVmConfig, VmImplementation},
    minify::Minify, wrap::WrapInCallableTable};
use std::{process::Command, sync::atomic::{AtomicU64, Ordering}};

fn run(source: &str) -> String {
    static ID: AtomicU64=AtomicU64::new(0);
    let path=std::env::temp_dir().join(format!("luaris-research-{}-{}.luau",std::process::id(),ID.fetch_add(1,Ordering::Relaxed)));
    std::fs::write(&path,source).unwrap();
    let output=Command::new(std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_|"luau.exe".into())).arg(&path).output().expect("Luau required");
    let _=std::fs::remove_file(path);
    assert!(output.status.success(),"{}\n{}",String::from_utf8_lossy(&output.stdout),String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn compare(source: &str) {
    let expected=run(source);
    for implementation in [VmImplementation::Opal,VmImplementation::Onyx] {
        for seed in [19,31337] {
            let transformed=BytecodeVm::with_config(seed,BytecodeVmConfig {
                implementation,instruction_integrity:true,..Default::default()
            }).apply(parse(source).unwrap());
            let output=print(&Minify.apply(WrapInCallableTable {seed,lock_metatable:true}.apply(transformed)));
            assert_eq!(run(&output),expected,"{implementation:?}, seed {seed}");
        }
    }
}

#[test]
fn optimized_vm_stores_calls_and_loop_constants_preserve_observable_behavior() {
    compare(include_str!("../../../../scripts/fixtures/vm-optimization-fidelity.luau"));
}

#[test]
fn indexed_locals_preserve_aliases_chains_and_assignment_order() {
    compare(r#"
local events={}
local child={answer=41}
local object=setmetatable({child=child},{
 __index=function(_,key) events[#events+1]='read:'..key return child end,
 __newindex=function(t,key,value) events[#events+1]='write:'..key rawset(t,key,value) end,
})
local fn=function(self,x) return self.child.answer+x end
local function work(t,key,value)
 local first=t[key].answer
 t[key].answer=value
 t.extra=t[key].answer+first
 t.fn=fn
 return t:fn(2),t[key].answer,t.extra
end
local a,b,c=work(object,'child',9)
assert(a==11 and b==9 and c==50)
local key=1 local values={10,20,30}
key,values[key]=2,99
assert(values[1]==99 and values[2]==20 and key==2)
local function chain(t,k) local f=t[k] return f(7).child.answer end
assert(chain({function(n) return {child={answer=n}} end},1)==7)
print(a,b,c,table.concat(events,','))
"#);
}

#[test]
fn assignment_keys_and_compound_locals_keep_metamethod_order() {
    compare(r#"
local events={}
local target=setmetatable({},{
 __index=function(_,key) events[#events+1]='read:'..key return 7 end,
 __newindex=function(_,key,value) events[#events+1]='write:'..key..':'..value end,
})
local function work(t,n)
 t.value=t.value+n
 local sum=3
 sum+=n
 sum*=sum
 t.other=t.value+sum
 return sum
end
assert(work(target,2)==25)
assert(table.concat(events,',')=='read:value,write:value:9,read:value,write:other:32')
print('assignment-order-ok')
"#);
}

#[test]
fn indexed_capture_snapshots_survive_yields_and_mutation() {
    compare(r#"
local selected={value=7} local key='value'
local old=selected
local function change()
 selected={value=90} key='other'
 coroutine.yield('changed')
 return 12
end
local function work()
 selected[key]=change()
 return old.value,selected.value,key
end
local co=coroutine.create(work)
local ok,value=coroutine.resume(co) assert(ok and value=='changed')
local done,a,b,c=coroutine.resume(co)
assert(done and a==12 and b==90 and c=='other')
print(a,b,c)
"#);
}

#[test]
fn truthiness_branches_preserve_short_circuit_values_and_loop_edges() {
    compare(r#"
local calls=0
local function touch(value) calls=calls+1 return value end
local function work(value)
 local original=value
 local result=value or touch('fallback')
 local n=0
 while not (n>=3) do n=n+1 if not not value then continue end end
 repeat n=n-1 until not (n>0)
 local chosen=if not value then 'empty' elseif not not value then result else 'wrong'
 return original,result,chosen,n
end
local values=table.pack(false,nil,0,'',{},true)
for i=1,values.n do
 local value=values[i]
 local a,b,c,n=work(value)
 assert(a==value and b==(value or 'fallback') and n==0)
 assert(c==(value and b or 'empty'))
end
assert(calls==2)
print('truthiness-ok',calls)
"#);
}

#[test]
fn shared_upvalues_scope_lifetimes_and_closure_identity() {
    compare(r#"
local function make(initial)
 local value=initial
 local function read() return value end
 local function write(v) value=v return read end
 local saved
 do local value=70 saved=function() value=value+1 return value end end
 local loops={}
 for i=1,3 do local v=i loops[i]=function() v=v+10 return v end end
 return read,write,saved,loops
end
local read,write,saved,loops=make(false)
local other,change=make(nil)
assert(read~=other and read()==false and other()==nil)
assert(write(7)==read and read()==7 and other()==nil)
change(false) write(nil)
assert(other()==false and read()==nil)
assert(saved()==71 and saved()==72)
assert(loops[1]()==11 and loops[2]()==12 and loops[1]()==21)
local x=8
do local x=x+1 assert(x==9) end
assert(x==8)
print('cells-ok')
"#);
}

#[test]
fn packed_results_survive_do_scopes_parallel_assignments_and_callbacks() {
    compare(r#"
local function values(...) return nil,false,...,nil end
local function exact(...) return ... end
local results
do local a,b,c,d=values(7,8) results=table.pack(a,b,c,d) end
assert(results.n==4 and results[1]==nil and results[2]==false and results[3]==7 and results[4]==nil)
local function work(...)
 local saved=table.pack(...)
 local a,b,c=1,2,3
 a,b,c=b,c,a
 assert(a==2 and b==3 and c==1)
 local before=a
 local function mutate() a=false end
 mutate() assert(before==2 and a==false)
 return exact(table.unpack(saved,1,saved.n))
end
local r=table.pack(work(nil,false,3,nil))
assert(r.n==4 and r[1]==nil and r[2]==false and r[3]==3 and r[4]==nil)
assert(select('#',work())==0 and select('#',(work()))==1)
print('tuples-ok')
"#);
}

#[test]
fn branches_reentry_and_suspended_invocations_keep_decoder_and_frame_state() {
    compare(r#"
local function worker(id,branch)
 local total=0
 local function nested(n) if n==0 then return 'recursive literal with more than twenty four bytes' end return nested(n-1) end
 for i=1,48 do
  local text
  if branch then text='first branch literal longer than twenty four bytes' else text='second branch literal longer than twenty four bytes' end
  assert(string.sub(text,1,branch and 5 or 6)==(branch and 'first' or 'second'))
  assert(nested(2)=='recursive literal with more than twenty four bytes')
  total=total+i
  if i%8==0 then
   local value=coroutine.yield(id,total,nil,false)
   assert(value==id)
  end
 end
 return total,nil,false
end
local a=coroutine.create(worker) local b=coroutine.create(worker)
local function resume(co,...)
 local r=table.pack(coroutine.resume(co,...)) assert(r[1],r[2]) return r
end
local x=resume(a,11,true) local y=resume(b,22,false)
for i=1,6 do
 assert(x.n==5 and y.n==5 and x[2]==11 and y[2]==22 and x[3]==y[3] and x[4]==nil and x[5]==false)
 x=resume(a,11) y=resume(b,22)
end
assert(x.n==4 and x[2]==1176 and x[3]==nil and x[4]==false)
assert(coroutine.status(a)=='dead' and coroutine.status(b)=='dead')
print('state-ok')
"#);
}

#[test]
fn metamethod_side_effect_order_and_nonstring_errors_are_observable() {
    compare(r#"
local log=''
local object=setmetatable({}, {
 __index=function(t,k) log=log..'I' return function(self,x) assert(self==t) log=log..'C' return x,nil,false end end,
 __newindex=function(t,k,v) log=log..'W' rawset(t,k,v) end,
 __tostring=function() log=log..'T' return 'object' end,
 __call=function(t,...) log=log..'F' return ... end
})
local function arg() log=log..'A' return 7 end
local a,b,c=object:method(arg()) assert(a==7 and b==nil and c==false and log=='AIC',log)
object.value=8 assert(log=='AICW')
local ok,err=pcall(function() error(object,0) end)
assert(not ok and err==object and log=='AICW')
local r=table.pack(object(nil,false,nil))
assert(r.n==3 and r[1]==nil and r[2]==false and r[3]==nil and log=='AICWF')
assert(tostring(object)=='object' and log=='AICWFT')
print('effects-ok')
"#);
}

#[test]
fn raw_capture_containers_remain_distinct_from_numeric_payloads() {
    compare(include_str!("../../../../scripts/fixtures/capture-container-identity.luau"));
}

#[test]
fn wide_open_results_keep_nil_holes_false_and_capture_lifetimes() {
    let values=(1..=168).map(|i|i.to_string()).collect::<Vec<_>>().join(",");
    compare(&format!(r#"
local function many() return {values},nil,false,nil end
local function relay(...) return ... end
local function check(...)
 local results=table.pack(...)
 assert(results.n==171 and results[168]==168 and results[169]==nil and results[170]==false and results[171]==nil)
 return function() return results end
end
local old=check(relay(many()))
for i=1,4 do
 local current=check(many())
 assert(current~=old and current()~=old() and old()[168]==168)
end
local packed={{0,many()}}
assert(packed[1]==0 and packed[169]==168 and packed[170]==nil and packed[171]==false)
assert(select('#',relay())==0 and select('#',(relay()))==1)
print('wide-results-ok',old().n)
"#));
}

#[test]
fn packed_and_unpacked_loader_chains_forward_chunk_arguments() {
    use luaris_passes::multi_loader::{wrap_in_loader_chain,wrap_packed_in_loader_chain,MultiLoaderOptions};
    let body=format!("local n=0;{} return ...", "n=n+1;".repeat(12000));
    for layers in [1,3] {
        let options=MultiLoaderOptions {seed:73,layers,external_compatibility:true,..Default::default()};
        let unpacked=wrap_in_loader_chain(&body,options).unwrap();
        let packed=wrap_packed_in_loader_chain(&body,options).unwrap();
        assert!(packed.packed,"fixture must exercise the packed path");
        for source in [&body,&unpacked,&packed.code] {
            let harness=format!(r#"
local function entry(...) {source} end
local r=table.pack(entry(nil,false,7,nil))
assert(r.n==4 and r[1]==nil and r[2]==false and r[3]==7 and r[4]==nil)
assert(select('#',entry())==0 and select('#',entry(false))==1 and entry(false)==false)
print('loader-ok')
"#);
            assert_eq!(run(&harness).trim(),"loader-ok");
        }
    }
}
