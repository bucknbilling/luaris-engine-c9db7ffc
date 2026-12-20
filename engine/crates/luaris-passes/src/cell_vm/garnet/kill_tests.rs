use super::*;
use super::super::global::RegisterBlock;
use crate::onyx_vm::language::{self,BlockId};

fn yes(source:&str) {
    for lua51 in [false,true] {
        assert_eq!(language::tests::execute(source,lua51),language::tests::execute("return true",lua51));
    }
}

fn one_block(steps:Vec<Step>)->Plan {
    Plan {entry:BlockId(0),blocks:vec![RegisterBlock {steps,control:Control::ReturnNone,
        source_line:1,region:None,window:0}],regions:vec![],loops:vec![],window_sizes:vec![15],
        capacity:16,window_capacity:1,temporary:Register(16)}
}

#[test]
fn adjacent_kills_share_only_bounded_physical_records_and_keep_block_counts() {
    let mut steps=(1..=9).map(|id|Step::Kill(Register(id))).collect::<Vec<_>>();
    steps.push(Step::Move {destination:Register(10),source:Register(11)});
    steps.extend([Step::Kill(Register(12)),Step::Kill(Register(13))]);
    steps.push(Step::Primitive {kind:KernelKind::Constant,inputs:vec![],immediates:vec![1],destination:Some(Register(15)),source_line:1});
    steps.push(Step::Kill(Register(14)));
    assert_eq!(steps.len(),14);
    let plan=one_block(steps);
    let (_,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    yes(&format!("local packet={} assert(packet[2][1][3]==7 and packet[1][3]==9) return true",packets[0]));
    let plan=Plan {entry:BlockId(0),blocks:vec![
        RegisterBlock {steps:vec![Step::Kill(Register(1)),Step::Kill(Register(2))],
            control:Control::Jump(Transfer {target:Target::Block(BlockId(1)),program:MoveProgram {moves:vec![],kills:vec![]}}),source_line:1,region:None,window:0},
        RegisterBlock {steps:vec![Step::Kill(Register(3)),Step::Kill(Register(4))],
            control:Control::ReturnNone,source_line:2,region:None,window:1}],
        regions:vec![],loops:vec![],window_sizes:vec![2,2],capacity:5,window_capacity:1,temporary:Register(5)};
    let (_,packets)=render_family(&[(&plan,73)],73,&Default::default()).unwrap();
    yes(&format!("local packet={} assert(packet[2][1][3]==1 and packet[2][2][3]==1 and packet[1][3]==7) return true",packets[0]));
}

fn handler_harness(test:&str)->String {
    // Exercise the actual runtime slot validator and actual generated handler.
    let runtime=include_str!("runtime.lua");
    let start=runtime.find("local function wipe(row)").unwrap();
    let end=runtime.find("local function release_packet()").unwrap();
    let helpers=&runtime[start..end];
    format!(r#"local R,S,alive,dead,checks,typeCalls,hook,checkHook
local capacity=8 local STOP={{}} local __cv_STOP=STOP
local function purge() for key in pairs(R)do R[key]=nil end for key in pairs(S)do S[key]=nil end end
local function __cv_G()
 checks=checks+1 if checkHook then checkHook(checks)end
 if not alive or dead then dead=true purge() return false end return true
end
local function __cv_T(value)
 assert(alive and not dead,'TYPE_AFTER_DENIAL') typeCalls=typeCalls+1
 if hook then hook(value)end return type(value)
end
local function __cv_F(reason)
 assert(alive and not dead,'FAIL_AFTER_DENIAL')
 assert(S[1]==101 and S[2]==102 and S[3]==103 and S[4]==104,'PARTIAL_CLEAR')
 dead=true purge() error(reason,0)
end
local function reset()
 R={{123,1,2,3,4,n=5}} S={{101,102,103,104,[7]=false,[8]='LIVE'}}
 alive=true dead=false checks=0 typeCalls=0 hook=nil checkHook=nil
end
{helpers}
local function clear() if not __cv_G()then return STOP end {handler} return true end
{test}
return true"#,handler=kill_handler())
}

#[test]
fn kill_batches_snapshot_pending_addresses_and_width_before_type_callbacks() {
    yes(&handler_harness(r#"
for width=2,5 do
 reset() R.n=width assert(clear()==true and typeCalls==width-1)
 for id=1,4 do if id<width then assert(S[id]==nil)else assert(S[id]==100+id)end end
 assert(S[7]==false and S[8]=='LIVE' and R.n==0)
end
reset() hook=function() R[3]=8 R[4]=8 R[5]=8 R.n=1 end
assert(clear()==true and typeCalls==4)
for id=1,5 do assert(R[id]==nil)end
assert(R.n==0 and S[1]==nil and S[2]==nil and S[3]==nil and S[4]==nil)
assert(S[7]==false and S[8]=='LIVE')
"#));
}

#[test]
fn malformed_kill_batch_widths_and_addresses_fail_without_partial_commit() {
    let mut test=String::new();
    for width in ["nil","0","1","6","2.5","'3'","false","{}","0/0"] {
        test.push_str(&format!("reset() R.n={width} local ok,reason=pcall(clear) assert(not ok and reason=='GARNET_KILL' and typeCalls==0 and next(R)==nil and next(S)==nil)\n"));
    }
    for index in 2..=5 {for address in ["nil","0","-1","9","1.5","'2'","false","{}","0/0"] {
        test.push_str(&format!("reset() R[{index}]={address} local ok,reason=pcall(clear) assert(not ok and reason=='GARNET_SPILL' and next(R)==nil and next(S)==nil)\n"));
    }}
    yes(&handler_harness(&test));
}

#[test]
fn kill_batch_revocation_purges_every_validation_and_never_resurrects() {
    yes(&handler_harness(r#"
for cut=1,4 do
 reset() hook=function()if typeCalls==cut then alive=false end end
 assert(clear()==STOP and typeCalls==cut and dead and next(R)==nil and next(S)==nil)
 alive=true assert(clear()==STOP and next(R)==nil and next(S)==nil)
end
reset() assert(clear()==true) local total=checks assert(total>=8)
for cut=1,total do
 reset() checkHook=function(at)if at==cut then alive=false end end
 assert(clear()==STOP and dead and next(R)==nil and next(S)==nil)
 alive=true assert(clear()==STOP and next(R)==nil and next(S)==nil)
end
"#));
}

#[test]
fn batched_kills_preserve_live_tuples_call_windows_and_suspended_frames() {
    let sources=[
        "local keep={tag=37} local function f(a,b,c,d,e,f) return a,b,c,d,e,f end local a,b,c,d,e,f=f(1,nil,false,4,5,6) return keep.tag,a,b,c,d,e,f",
        "local function f(a,b,c,d) local x,y,z,w=coroutine.yield(a,b,c,d) return x,y,z,w,a,b,c,d end local co=coroutine.create(function()return f(7,nil,false,11)end) local a,b,c,d,e=coroutine.resume(co) local f,g,h,i,j,k,l,m,n=coroutine.resume(co,13,nil,false,17) return a,b,c,d,e,f,g,h,i,j,k,l,m,n,coroutine.status(co)",
        "local function make(base) local keep=base return function(a,b,c,d) local function host(...)return ... end local w,x,y,z=host(a,b,c,d) keep=keep+w return keep,x,y,z end end local a,b=make(10),make(30) local x,y,z,w=a(2,nil,false,7) return x,y,z,w,b(3,false,nil,9),a(4,nil,false,11)",
    ];
    for lua51 in [false,true] {for seed in [73,991] {for source in sources {
        let output=crate::cell_vm::iolite::tests::protected_with(source,lua51,seed,&|graph,seed| {
            render(&super::super::lower(graph,seed).unwrap(),seed).unwrap()
        });
        assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(source,lua51),"{seed}/{lua51}");
    }}}
}
