//! Owned instrumented-runtime controls. The attacker is deliberately granted
//! authentic edge/frame access; these tests measure replay/retag resistance,
//! not an inability to inspect the runtime or reconstruct native operations.
use super::*;
use crate::bytecode_vm::tests::{run_luau, transform};

fn between<'a>(source: &'a str, left: &str, right: &str) -> &'a str {
    source
        .split_once(left)
        .unwrap()
        .1
        .split_once(right)
        .unwrap()
        .0
}

fn instrument(source: &str) -> String {
    let mut annotated = String::new();
    let mut next_decoy = false;
    for line in source.lines() {
        annotated.push_str(line);
        annotated.push('\n');
        if next_decoy {
            // `blocks[list[row]]=decoy`: the ticket is everything inside the outer brackets.
            let target = line.split_once('=').unwrap().0.trim();
            let ticket = &target[target.find('[').unwrap() + 1..target.rfind(']').unwrap()];
            annotated.push_str(&format!("__quartz_decoys[{target}]={ticket}\n"));
            next_decoy = false;
        }
        if line.trim() == "--QUARTZ_DECOY_STORE" {
            next_decoy = true;
        }
        if line.trim() == "--QUARTZ_DECOY_BODY" {
            annotated.push_str("__quartz_decoy_entries=__quartz_decoy_entries+1\n");
        }
    }
    let marker = "  --QUARTZ_ISSUED\n";
    let mut output = String::new();
    let mut rest = annotated.as_str();
    while let Some((head, tail)) = rest.split_once(marker) {
        output.push_str(head);
        output.push_str(marker);
        let (line, after) = tail.split_once('\n').unwrap();
        output.push_str(line);
        output.push('\n');
        let (lhs, rhs) = line.trim().split_once('=').unwrap();
        let values = lhs.split(',').collect::<Vec<_>>();
        assert_eq!(values.len(), 3);
        let (edge, proof, identity) = (values[0], values[1], values[2]);
        let frame = between(rhs, "(", ")");
        let grant = after
            .lines()
            .find(|line| line.contains("QUARTZ_GRANT"))
            .unwrap();
        let formula = between(grant, &format!("{proof}~="), " then ");
        let ticket = between(formula, &format!("{edge}["), "]");
        let expression = replace_atom(formula, edge, "__replacement");
        let block_line = head
            .lines()
            .rev()
            .find(|line| line.contains("QUARTZ_CAPABILITY"))
            .unwrap();
        let blocks = between(block_line, "if ", "[");
        let target_name = between(block_line, "~=", " then");
        let target_line = head
            .lines()
            .rev()
            .find(|line| {
                line.trim_start()
                    .starts_with(&format!("local {target_name}="))
                    && line.contains(&format!("={edge}["))
            })
            .unwrap();
        let target_slot = between(target_line, &format!("={edge}["), "]");
        let frame_line = after
            .lines()
            .find(|line| line.contains("QUARTZ_FRAME"))
            .unwrap();
        let epoch_slot = between(frame_line, &format!("{frame}["), "]");
        let context_line = head
            .lines()
            .rev()
            .find(|line| line.contains("QUARTZ_CONTINUATION"))
            .unwrap();
        let context_tail = context_line.split_once(" or ").unwrap().1;
        let context_slot = between(context_tail, &format!("{edge}["), "]");
        output.push_str(&format!("  {lhs}=__quartz_hook({edge},{proof},{identity},function(__replacement) return {expression} end,{blocks},{ticket},{frame},{epoch_slot},{context_slot},{target_slot})\n"));
        rest = after;
    }
    output.push_str(rest);
    output
}

fn protected(source: &str, intense: bool) -> String {
    instrument(&transform(
        source,
        BytecodeVm::with_config(
            991,
            BytecodeVmConfig {
                implementation: VmImplementation::Quartz,
                error_handling: false,
                intense_structure: intense,
                revocation_key: "__quartz_revoke".into(),
                ..Default::default()
            },
        ),
    ))
}
const FUNCTION:&str="escaped=function(n) local sum=0 for i=1,n do if i%2==0 then sum=sum+i else sum=sum+1 end end return sum end";
const SETUP: &str = "local phase=0 local saved,oldproof,oldframe local seen={} local mutations=0 local __quartz_decoys={} local __quartz_decoy_entries=0\n";

fn execute(output: &str, hook: &str, driver: &str) -> String {
    run_luau(&format!("{SETUP}function __quartz_hook(edge,proof,identity,renew,blocks,ticket,frame,epoch_slot,context_slot,target_slot) {hook} return edge,proof,identity end\nlocal function boot(...)\n{output}\nend boot()\n{driver}"))
}

#[test]
fn authentic_fresh_issuance_and_nil_transfer_controls() {
    let output = protected(FUNCTION, false);
    assert_eq!(execute(&output,"if phase>0 and type(edge)=='table' then mutations=mutations+1 assert(identity==frame) assert(renew(edge)==proof) for key in pairs(frame) do assert(type(key)~='number' or key<65,'transfer scratch retained') end end","phase=1 assert(escaped(9)==25) phase=2 assert(escaped(9)==25) assert(mutations>10) print('fresh')"),"fresh\n");
}

#[test]
fn old_issuance_proof_is_denied_with_a_fresh_activation_identity() {
    let output = protected(FUNCTION, false);
    let hook="if phase==1 and type(edge)=='table' and saved==nil then saved,oldproof,oldframe=edge,proof,identity end if phase==2 and edge==saved then return edge,oldproof,identity end";
    assert_eq!(execute(&output,hook,"phase=1 assert(escaped(9)==25) phase=2 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_GRANT',tostring(e)) print('proof denied')"),"proof denied\n");
}

#[test]
fn old_activation_identity_is_denied_with_a_fresh_numeric_proof() {
    let output = protected(FUNCTION, false);
    let hook="if phase==1 and type(edge)=='table' and saved==nil then saved,oldproof,oldframe=edge,proof,identity end if phase==2 and edge==saved then return edge,proof,oldframe end";
    assert_eq!(execute(&output,hook,"phase=1 assert(escaped(9)==25) phase=2 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_GRANT',tostring(e)) print('identity denied')"),"identity denied\n");
}

/// Force the private initial epoch immediately before a wrap. The runtime still
/// executes its actual emitted update and grant validation. Coefficients may
/// be cached lexical aliases; the control keeps their actual emitted values.
fn forced_epoch_wrap(source: &str) -> String {
    let mut output = source.lines().map(str::to_owned).collect::<Vec<_>>();
    let mut patched = 0;
    for (index, line) in source.lines().enumerate() {
        let line = line.trim();
        let Some((epoch, expression)) = line.split_once("=(") else {
            continue;
        };
        if epoch.is_empty()
            || !epoch
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            continue;
        }
        let Some((delta, modulus)) = expression
            .strip_prefix(&format!("{epoch}+"))
            .and_then(|value| value.split_once(")%"))
        else {
            continue;
        };
        // The prototype invocation counter has delta one; select only grant
        // epochs by their native local initializer, rather than editing counters.
        let prefix = format!(" local {epoch}=");
        // Identifiers are reused in independent driver scopes. Patch this
        // transition's nearest preceding declaration, never another driver.
        let Some(initializer) = (0..index).rev().find(|&candidate| {
            output[candidate].strip_prefix(&prefix).is_some_and(|rhs| {
                !rhs.is_empty()
                    && !rhs.as_bytes()[0].is_ascii_digit()
                    && rhs.bytes().all(identifier)
            })
        }) else {
            continue;
        };
        output[initializer] = format!("{prefix}({modulus}-{delta}-1)");
        patched += 1;
    }
    assert!(patched > 0, "missing emitted epoch initializer");
    output.join("\n") + if source.ends_with('\n') { "\n" } else { "" }
}

#[test]
fn epoch_wrap_control_does_not_patch_a_reused_name_in_another_driver() {
    let source = "local function first(frame)\n local epoch=frame\nend\nlocal function second()\n local epoch=initial\n while true do\n  epoch=(epoch+delta)%modulus\n end\nend\n";
    let patched = forced_epoch_wrap(source);
    assert!(patched.contains(" local epoch=frame\n"));
    assert!(patched.contains(" local epoch=(modulus-delta-1)\n"));
}

#[test]
fn wrapped_epochs_change_on_every_transition_and_repeated_edges_reject_old_proofs() {
    let output = forced_epoch_wrap(&protected(FUNCTION, false));
    let hook = "if phase>0 and type(edge)=='table' then local state=seen[frame] if not state then state={last=frame[epoch_slot],edges={}} seen[frame]=state assert(state.last==16777212) else assert(frame[epoch_slot]~=state.last,'epoch fixed point') if frame[epoch_slot]<state.last then mutations=mutations+1 end state.last=frame[epoch_slot] end if phase==2 and state.edges[edge] then return edge,state.edges[edge],identity end state.edges[edge]=proof end";
    assert_eq!(execute(&output,hook,"phase=1 assert(escaped(20)==120) assert(mutations>0,'wrap not executed') phase=2 local ok,e=pcall(escaped,20) assert(not ok and e=='QUARTZ_GRANT',tostring(e)) print('wrapped replay denied')"),"wrapped replay denied\n");
}

#[test]
fn prototype_context_transplant_is_denied_after_fresh_issuance() {
    let output=protected("first=function(n) local s=0 for i=1,n do s=s+i end return s end second=function(n) local s=1 for i=1,n do s=s+i*2 end return s end",false);
    let hook="if phase==1 and type(edge)=='table' and saved==nil then saved=edge[context_slot] end if phase==2 and type(edge)=='table' then edge[context_slot]=saved return edge,renew(edge),identity end";
    assert_eq!(execute(&output,hook,"phase=1 assert(first(5)==15) phase=2 local ok,e=pcall(second,5) assert(not ok and e=='QUARTZ_CONTINUATION',tostring(e)) print('context denied')"),"context denied\n");
}

#[test]
fn mutable_frame_epoch_is_checked_before_the_next_continuation() {
    let output = protected(FUNCTION, false);
    let hook = "if phase>0 and type(edge)=='table' then frame[epoch_slot]=frame[epoch_slot]+1 end";
    assert_eq!(execute(&output,hook,"phase=1 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_FRAME',tostring(e)) print('frame denied')"),"frame denied\n");
}

#[test]
fn proven_fixed_return_counts_reject_tampered_counts_without_dropping_nil_values() {
    let output=protected("escaped=function(n) local s=0 for i=1,n do s=s+i end return s,nil,false end",false);
    let mut result_fields=Vec::new();
    for line in output.lines().filter(|line|line.contains("--QUARTZ_FIXED_RETURN:3")) {
        let binding=line.split_once(" then local ").unwrap().1;
        let expression=binding.split_once('=').unwrap().1.split_once("--").unwrap().0.trim();
        result_fields.push((line.to_owned(),expression.to_owned()));
    }
    assert!(!result_fields.is_empty());
    for value in ["nil","false","2","4","{}"] {
        let mut patched=output.clone();
        for (line,field) in &result_fields {
            patched=patched.replace(line,&format!("if phase>0 then {field}={value} end\n{line}"));
        }
        assert_eq!(execute(&patched,"","local a,b,c=escaped(4) assert(a==10 and b==nil and c==false) phase=1 local ok,e=pcall(escaped,4) assert(not ok and e=='QUARTZ_RETURN',tostring(e)) print('return denied')"),"return denied\n");
    }
}

#[test]
fn shared_constructor_keeps_contexts_and_invocation_counters_private() {
    let source="first=function(n) local s=0 for i=1,n do s=s+i end return s end second=function(n) local s=1 for i=1,n do s=s+i end return s end";
    let output=protected(source,false);
    assert!(output.matches("--QUARTZ_DRIVER_CONSTRUCTOR").count()<=3);
    let hook="if phase>0 and type(edge)=='table' and seen[frame]==nil then seen[frame]=true local old=saved if phase==1 then saved=frame[epoch_slot] oldproof=edge[context_slot] elseif phase==2 then assert(edge[context_slot]~=oldproof,'prototype context merged') else assert((frame[epoch_slot]-old)%16777213==1,'other prototype advanced this private counter') saved=frame[epoch_slot] assert(edge[context_slot]==oldproof) end end";
    assert_eq!(execute(&output,hook,"phase=1 assert(first(4)==10) phase=2 for i=1,13 do assert(second(4)==11) end phase=3 assert(first(4)==10) assert(first(4)==10) print('private constructor state')"),"private constructor state\n");
}

#[test]
fn activation_bank_mapping_is_immutable_even_with_an_authentic_fresh_grant() {
    let mut output = protected(FUNCTION, false);
    // Alter only the bank epoch when a real block returns, preserving the
    // continuation epoch/proof and current activation identity.
    let lines = output
        .lines()
        .filter(|line| line.contains("QUARTZ_FRAME"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    for line in lines {
        let condition = between(&line, "if ", " then ");
        let field = condition
            .split(" or ")
            .nth(1)
            .unwrap()
            .split_once("~=")
            .unwrap()
            .0;
        output = output.replace(
            &line,
            &format!("if phase>0 then {field}={field}+1 end\n{line}"),
        );
    }
    assert_eq!(execute(&output,"","phase=1 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_FRAME',tostring(e)) print('bank denied')"),"bank denied\n");
}

#[test]
fn intense_structure_has_an_independent_retained_capability_witness() {
    let hook="if phase>0 and type(edge)=='table' and not seen[edge] then seen[edge]=true local old=edge[ticket] local next=(old+1)%16777213 while blocks[next]~=nil do next=(next+1)%16777213 end edge[ticket]=next blocks[next]=blocks[old] mutations=mutations+1 return edge,renew(edge),identity end";
    let normal = protected(FUNCTION, false);
    assert_eq!(
        execute(
            &normal,
            hook,
            "phase=1 assert(escaped(9)==25) assert(mutations>1) print('primary retag control')"
        ),
        "primary retag control\n"
    );
    let intense = protected(FUNCTION, true);
    assert_eq!(execute(&intense,hook,"phase=1 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_WITNESS',tostring(e)) assert(mutations==1) print('retag denied')"),"retag denied\n");
}

#[test]
fn suspended_activations_and_escaped_callbacks_share_revocation() {
    let source="escaped=function(n) local sum=n coroutine.yield(sum) sum=sum+7 touched=true return sum end";
    let output = protected(source, true);
    let driver="local co=coroutine.create(escaped) local ok,value=coroutine.resume(co,5) assert(ok and value==5) assert(getfenv().__quartz_revoke()) coroutine.resume(co) assert(not touched) local ok,value=pcall(escaped,1) assert(not ok or value==nil) print('revoked')";
    assert_eq!(execute(&output, "", driver), "revoked\n");
}

fn purge_after_host(source: &str, host: &str) {
    let output = protected(source, true);
    let prefix=format!("local owned={{}} local native=setmetatable setmetatable=function(value,meta) if meta and meta.__mode=='k' then meta.__newindex=function(t,k,v) if type(k)=='table' and v then owned[#owned+1]=k end rawset(t,k,v) end end return native(value,meta) end {host}\n");
    let hook = "return edge,proof,identity";
    let driver="pcall(escaped) assert(not touched) assert(#owned>10) for _,record in ipairs(owned) do assert(next(record)==nil,'private state repopulated') end print('purged')";
    assert_eq!(run_luau(&format!("{prefix}{SETUP}function __quartz_hook(edge,proof,identity) {hook} end local function boot(...)\n{output}\nend boot()\n{driver}")),"purged\n");
}

#[test]
fn user_metamethod_revocation_never_repopulates_owned_bank_or_frame() {
    purge_after_host(
        "escaped=function() local x=host_value+host_value touched=true return x end",
        "host_value=native({},{__add=function() assert(getfenv().__quartz_revoke()) return 9 end})",
    );
}

#[test]
fn fixed_native_call_revocation_never_repopulates_owned_state() {
    purge_after_host(
        "escaped=function() local x=host_call() touched=true return x end",
        "host_call=function() assert(getfenv().__quartz_revoke()) return 9 end",
    );
}

#[test]
fn repeated_native_call_helpers_never_repopulate_after_revocation() {
    for results in 0..=2 {
        let calls=(7..13).map(|argument|match results {0=>format!("host_call(1,{argument}) "),1=>format!("local a=host_call(1,{argument}) "),_=>format!("local a,b=host_call(1,{argument}) ")}).collect::<String>();
        let source=format!("escaped=function() {calls} touched=true return 23 end");
        assert!(protected(&source,true).contains(&format!("QUARTZ_CONSTANT_CALL_HELPER:2:{results}\n")));
        purge_after_host(&source,"host_call=function() assert(getfenv().__quartz_revoke()) return nil,false end");
    }
}

#[test]
fn native_tail_call_revocation_never_repopulates_owned_state() {
    purge_after_host(
        "escaped=function() return host_call() end",
        "host_call=function() assert(getfenv().__quartz_revoke()) return 9,nil,7 end",
    );
}

#[test]
fn native_case_call_revocation_never_repopulates_owned_state() {
    purge_after_host("escaped=function() local sum=0 for i,v in ipairs({2,4}) do host_call() sum=sum+v end touched=true return sum end","host_call=function() assert(getfenv().__quartz_revoke()) return 9 end");
}

#[test]
fn generated_identifier_substitution_preserves_fields_and_longer_names() {
    assert_eq!(
        replace_atom("r=Vr r7=r state.r=true local r7=r", "r", "frame[2]"),
        "frame[2]=Vr r7=frame[2] state.r=true local r7=frame[2]"
    );
    assert_eq!(
        bank_addresses("r[1]=r[r[2]] other[3]=r7[2]", "r", 3, "base"),
        "r[((1)*3+base)]=r[((r[((2)*3+base)])*3+base)] other[3]=r7[2]"
    );
}

#[test]
fn sparse_banks_do_not_reserve_unused_peak_arrays() {
    let output = protected(FUNCTION, false);
    let source=format!("local reserved=0 local original=table table=setmetatable({{create=function(n,...) reserved=reserved+n return original.create(n,...) end}},{{__index=original}})\n{SETUP}function __quartz_hook(edge,proof,identity) return edge,proof,identity end local function boot(...)\n{output}\nend boot() assert(escaped(9)==25) assert(reserved==0,reserved) print('no unused arrays')");
    assert_eq!(run_luau(&source), "no unused arrays\n");
}

#[test]
fn complete_optimization_fidelity_corpus_preserves_native_results() {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../scripts/fixtures/vm-optimization-fidelity.luau"
    ));
    let expected = run_luau(source);
    for seed in [991, 334462] {
        let output = transform(
            source,
            BytecodeVm::with_config(
                seed,
                BytecodeVmConfig {
                    implementation: VmImplementation::Quartz,
                    intense_structure: true,
                    ..Default::default()
                },
            ),
        );
        assert_eq!(run_luau(&output), expected, "seed={seed}");
    }
}

#[test]
fn capture_container_identity_corpus_preserves_native_results() {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../scripts/fixtures/capture-container-identity.luau"
    ));
    let expected = run_luau(source);
    for seed in [991, 334462] {
        let output = transform(
            source,
            BytecodeVm::with_config(
                seed,
                BytecodeVmConfig {
                    implementation: VmImplementation::Quartz,
                    intense_structure: true,
                    ..Default::default()
                },
            ),
        );
        assert_eq!(run_luau(&output), expected, "seed={seed}");
    }
}

#[test]
fn configured_decoy_count_is_exact_seeded_and_unreachable_on_real_edges() {
    for count in [0, 3, 12, 64] {
        let output = transform(
            FUNCTION,
            BytecodeVm::with_config(
                991,
                BytecodeVmConfig {
                    implementation: VmImplementation::Quartz,
                    error_handling: false,
                    decoy_block_count: count,
                    poison_decoys: true,
                    ..Default::default()
                },
            ),
        );
        let prototypes = output.matches("--QUARTZ_CONTINUATION_BANK").count();
        assert_eq!(
            output.matches("--QUARTZ_DECOY_SLOT").count(),
            prototypes * usize::from(count)
        );
        assert_eq!(
            execute(
                &instrument(&output),
                "",
                &format!("assert(escaped(9)==25) assert(__quartz_decoy_entries==0) local stored=0 for _ in pairs(__quartz_decoys) do stored=stored+1 end assert(stored=={},stored) print('only real edges')", prototypes * usize::from(count))
            ),
            "only real edges\n"
        );
    }
}

#[test]
fn poison_decoy_traps_after_an_authentic_driver_detour_with_fresh_grant() {
    for poison in [false, true] {
        // Match the decoy's zero-result shape so the causal pair isolates
        // poison_decoys, rather than the independent fixed-return shape check.
        let source = FUNCTION.replace("return sum end", "customer_completed=true return end");
        let output = instrument(&transform(
            &source,
            BytecodeVm::with_config(
                991,
                BytecodeVmConfig {
                    implementation: VmImplementation::Quartz,
                    error_handling: false,
                    decoy_block_count: 3,
                    poison_decoys: poison,
                    ..Default::default()
                },
            ),
        ));
        let hook="if phase>0 and type(edge)=='table' and mutations==0 then for key,fn in pairs(blocks) do if __quartz_decoys[fn] then edge[ticket]=key edge[target_slot]=fn mutations=mutations+1 return edge,renew(edge),identity end end error('no decoy') end";
        let driver=format!("assert(select('#',escaped(9))==0 and customer_completed) assert(__quartz_decoy_entries==0) customer_completed=nil phase=1 local ok,value=pcall(escaped,9) assert(mutations==1 and __quartz_decoy_entries==1) assert(not customer_completed) {} print('decoy control')",if poison{"assert(not ok and value=='QUARTZ_DECOY',tostring(value))"}else{"assert(ok and value==nil,tostring(value))"});
        assert_eq!(execute(&output, hook, &driver), "decoy control\n");
    }
}

#[test]
fn nonpoison_decoy_cannot_change_a_proven_scalar_return_shape() {
    let output=instrument(&transform(FUNCTION,BytecodeVm::with_config(991,BytecodeVmConfig {implementation:VmImplementation::Quartz,error_handling:false,decoy_block_count:3,poison_decoys:false,..Default::default()})));
    let hook="if phase>0 and type(edge)=='table' and mutations==0 then for key,fn in pairs(blocks) do if __quartz_decoys[fn] then edge[ticket]=key edge[target_slot]=fn mutations=mutations+1 return edge,renew(edge),identity end end error('no decoy') end";
    assert_eq!(execute(&output,hook,"assert(escaped(9)==25) phase=1 local ok,e=pcall(escaped,9) assert(not ok and e=='QUARTZ_RETURN',tostring(e)) assert(mutations==1 and __quartz_decoy_entries==1) print('wrong shape denied')"),"wrong shape denied\n");
}

#[test]
fn cached_coefficients_preserve_customer_global_hygiene() {
    let ast = parse("__codec_coefficient_0=91 local factory=function() return function() return __codec_coefficient_0+16777213 end end work=factory()").unwrap();
    let output = print(&vm_codec::bind_coefficients(ast));
    assert!(output.contains("local __codec_coefficient_1=16777213"));
    assert!(!output.contains("local __codec_coefficient_0="));
    assert_eq!(
        run_luau(&format!(
            "{output}\nassert(work()==16777304) print('hygiene')"
        )),
        "hygiene\n"
    );
    let mut variants = HashSet::new();
    for seed in [1, 73, 991] {
        let collision = NameGen::new(seed, HashSet::new()).fresh();
        let ast=parse(&format!("{collision}=91 local factory=function() return function() return {collision}+16777213 end end work=factory()")).unwrap();
        let output = print(&vm_codec::bind_known_coefficients(ast, &[16777213], seed));
        assert!(
            !output.contains(&format!("local {collision}=")),
            "cached helper captured a free customer identifier"
        );
        assert_eq!(
            run_luau(&format!(
                "{output}\nassert(work()==16777304) print('compact hygiene')"
            )),
            "compact hygiene\n"
        );
        variants.insert(output);
    }
    assert_eq!(variants.len(), 3);
}

#[test]
fn cached_vocabulary_is_bounded_and_skips_nested_customer_scopes() {
    let values = (1000..1400)
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let source = format!("local factory=function() return function() local data={{{values}}} return function() return 16777213,data[400] end,16777213 end end work=factory()");
    let output = print(&vm_codec::bind_known_coefficients(
        parse(&source).unwrap(),
        &[16777213],
        991,
    ));
    assert_eq!(output.matches("local ").count(), 3);
    assert!(
        output.contains("return 16777213,data[400]"),
        "nested scope was rewritten"
    );
    assert_eq!(run_luau(&format!("{output}\nlocal child,value=work() local first,last=child() assert(value==16777213 and first==value and last==1399) print('bounded')")), "bounded\n");
}

fn count_pool_reads(ast: full_moon::ast::Ast) -> full_moon::ast::Ast {
    use full_moon::visitors::VisitorMut;
    // Count real protected getter/wrapper calls after the production pooling
    // pass. The counter is test instrumentation, never part of a timed artifact.
    struct CountReads;
    impl VisitorMut for CountReads {
        fn visit_function_body(
            &mut self,
            body: full_moon::ast::FunctionBody,
        ) -> full_moon::ast::FunctionBody {
            let parameters = body
                .parameters()
                .iter()
                .map(|value| value.to_string().trim().to_owned())
                .collect::<Vec<_>>();
            if parameters.as_slice() != ["_i"]
                && !(parameters.len() == 6
                    && parameters.iter().all(|value| value.starts_with("_a")))
            {
                return body;
            }
            let prefix = parse("__pool_hits=__pool_hits+1\n").unwrap();
            let stmts = prefix
                .nodes()
                .stmts_with_semicolon()
                .cloned()
                .chain(body.block().stmts_with_semicolon().cloned())
                .collect();
            let block = body.block().clone().with_stmts(stmts);
            body.with_block(block)
        }
    }
    CountReads.visit_ast(ast)
}

#[test]
fn constant_array_composition_reads_cached_coefficients_only_at_factory_creation() {
    use crate::constant_array::{ConstantArray, ConstantArrayConfig};
    use luaris_ast::Transform;
    let source="local factory=function() return function(n) local s=0 for i=1,n do s=(s+17)*33%16777213 s=(s+17)*33%16777213 s=(s+17)*33%16777213 end return s end end work=factory()";
    for (threshold, wrappers) in [(1.0, 0), (0.85, 1)] {
        let mut observed = Vec::new();
        for cached in [false, true] {
            let ast = parse(source).unwrap();
            let ast = if cached {
                vm_codec::bind_known_coefficients(ast, &[0, 1, 17, 33, 16777213], 991)
            } else {
                ast
            };
            let ast = ConstantArray::with_config(
                991,
                ConstantArrayConfig {
                    threshold,
                    local_wrapper_threshold: 0.35,
                    local_wrapper_count: wrappers,
                    local_wrapper_arg_count: 6,
                    max_wrapper_offset: 4096,
                    ..Default::default()
                },
            )
            .unwrap()
            .apply(ast);
            let output = print(&count_pool_reads(ast));
            let result=run_luau(&format!("__pool_hits=0\n{output}\nlocal first=work(13) __pool_hits=0 local second=work(13) assert(first==second) local expected=0 for i=1,39 do expected=(expected+17)*33%16777213 end assert(second==expected) print(__pool_hits)"));
            observed.push(result.trim().parse::<u64>().expect("numeric getter census"));
        }
        assert!(
            observed[0] > 13,
            "control did not exercise sealed reads: {observed:?}"
        );
        assert_eq!(
            observed[1], 0,
            "cached warm body still performs sealed coefficient reads"
        );
    }
}

#[test]
fn public_string_pool_resolves_real_quartz_type_tags_only_at_prototype_creation() {
    use crate::constant_array::{ConstantArray, ConstantArrayConfig};
    use full_moon::visitors::VisitorMut;
    use luaris_ast::Transform;

    // Causal control: inline only the two generated tag aliases back into the
    // real driver, retaining its type checks, grants and activation protocol.
    struct InlineTags(Vec<HashMap<String, String>>);
    impl VisitorMut for InlineTags {
        fn visit_function_body(
            &mut self,
            body: full_moon::ast::FunctionBody,
        ) -> full_moon::ast::FunctionBody {
            self.0.push(self.0.last().cloned().unwrap_or_default());
            body
        }
        fn visit_function_body_end(
            &mut self,
            body: full_moon::ast::FunctionBody,
        ) -> full_moon::ast::FunctionBody {
            self.0.pop();
            body
        }
        fn visit_local_assignment(
            &mut self,
            assignment: full_moon::ast::LocalAssignment,
        ) -> full_moon::ast::LocalAssignment {
            let values = assignment
                .expressions()
                .iter()
                .map(crate::string_encrypt::expression_string_bytes)
                .collect::<Option<Vec<_>>>();
            if values.as_deref() == Some(&[b"number".to_vec(), b"table".to_vec()])
                && assignment.names().len() == 2
            {
                for (name, value) in assignment.names().iter().zip(["\"number\"", "\"table\""]) {
                    self.0
                        .last_mut()
                        .unwrap()
                        .insert(name.token().to_string(), value.into());
                }
            }
            assignment
        }
        fn visit_expression(&mut self, expression: Expression) -> Expression {
            if let Expression::Var(Var::Name(name)) = &expression {
                if let Some(value) = self
                    .0
                    .last()
                    .and_then(|scope| scope.get(&name.token().to_string()))
                {
                    return crate::util::parse_expr(value).unwrap();
                }
            }
            expression
        }
    }
    let source = transform(
        "work=function(n) if n then return n else return false end end",
        BytecodeVm::with_config(
            991,
            BytecodeVmConfig {
                implementation: VmImplementation::Quartz,
                error_handling: false,
                ..Default::default()
            },
        ),
    );
    let mut observed = Vec::new();
    for cached in [false, true] {
        let ast = parse(&source).unwrap();
        let ast = if cached {
            ast
        } else {
            InlineTags(vec![HashMap::new()]).visit_ast(ast)
        };
        let ast = parse(&print(&ast)).unwrap();
        let ast = ConstantArray::with_config(
            991,
            ConstantArrayConfig {
                threshold: 0.85,
                strings_only: true,
                local_wrapper_threshold: 0.35,
                local_wrapper_count: 1,
                local_wrapper_arg_count: 6,
                max_wrapper_offset: 4096,
                ..Default::default()
            },
        )
        .unwrap()
        .apply(ast);
        let output = print(&count_pool_reads(ast));
        let result=run_luau(&format!("__pool_hits=0\nlocal function boot(...)\n{output}\nend boot()\nassert(work(7)==7 and work(false)==false) __pool_hits=0 for i=1,100 do assert(work(7)==7) end print(__pool_hits)"));
        observed.push(result.trim().parse::<u64>().unwrap());
    }
    assert!(
        observed[0] >= 100,
        "unbound driver did not exercise real sealed strings: {observed:?}"
    );
    assert_eq!(
        observed[1], 0,
        "cached driver still reads protected type-tag strings"
    );
}
