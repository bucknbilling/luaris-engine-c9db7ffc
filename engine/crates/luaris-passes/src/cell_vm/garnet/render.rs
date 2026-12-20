use super::*;
use crate::cell_vm::{
    native::{self, NativeNames},
    record, RenderPolicy,
};
use std::{collections::HashSet, fmt::Write};

// Function arguments remain in ctx.L. This proves that no SSA input, phi,
// register transfer or outgoing call-window operation survives in this body.
fn terminal_kernel(plan: &Plan) -> Option<(&KernelKind, &[i64], usize, usize)> {
    if plan.entry.0 != 0 || plan.blocks.len() != 1 || !plan.regions.is_empty()
        || !plan.loops.is_empty() || plan.window_sizes.as_slice() != &[1]
        || plan.capacity != 2 || plan.temporary != Register(2) || plan.window_capacity != 1 {
        return None;
    }
    let block=&plan.blocks[0];
    if block.window != 0 || block.region.is_some() { return None; }
    let [Step::Primitive { kind, inputs, immediates, destination: Some(destination), source_line }]
        = block.steps.as_slice() else { return None; };
    let Control::ReturnOne(returned)=&block.control else { return None; };
    if destination.0 != 1 || destination != returned || !inputs.is_empty() { return None; }
    let (inputs,count,produces)=kind.shape();
    if inputs != 0 || !produces || count != immediates.len() || count > 12 { return None; }
    if !matches!(kind, KernelKind::Constant | KernelKind::Nil | KernelKind::ReadSlot(_)
        | KernelKind::ReadCapture | KernelKind::ReadGlobal | KernelKind::NewTable
        | KernelKind::BinaryFused { .. } | KernelKind::ArithmeticRecipe(_)) { return None; }
    Some((kind,immediates,*source_line,block.source_line))
}

// Keep the old generic lane emitter byte-for-byte; this emitter is terminal-only.
fn terminal_lanes(branches:&[(i64,String)],lanes:u8)->String {
    let mut out=String::new();
    for lane in 0..lanes {
        writeln!(out,"{} code%{lanes}=={lane} then",if lane==0{"if"}else{"elseif"}).unwrap();
        let mut first=true;
        for (code,body) in branches.iter().filter(|(code,_)|code%lanes as i64==lane as i64) {
            writeln!(out,"{} code=={code} then\n{body}",if first{"if"}else{"elseif"}).unwrap();first=false;
        }
        let cleanup="wipe(R) registerValue=nil registerLive=false ";
        if first {writeln!(out,"{cleanup}__cv_F('GARNET_LANE',0)").unwrap();}
        else {writeln!(out,"else {cleanup}__cv_F('GARNET_RECORD',0) end").unwrap();}
    }
    out.push_str("else wipe(R) registerValue=nil registerLive=false __cv_F('GARNET_LANE',0) end\n");
    out
}
// One authenticated maintenance record clears at most four consecutive spills.
// Snapshot every address before type/owner callbacks can mutate the decoded row.
fn kill_handler() -> String {
    let wipe="R[1],R[2],R[3],R[4],R[5]=nil,nil,nil,nil,nil R.n=0 ";
    let mut body=format!("local n,d1,d2,d3,d4=R.n,R[2],R[3],R[4],R[5]\nif n~=2 and n~=3 and n~=4 and n~=5 then {wipe}__cv_F('GARNET_KILL',0) end\n");
    for index in 1..=4 {
        if index>1 {writeln!(body,"if n>={}",index+1).unwrap();body.push_str("then\n");}
        writeln!(body,"d{index}=slot(d{index}) if not __cv_G() then return __cv_STOP end").unwrap();
        if index>1 {body.push_str("end\n");}
    }
    body.push_str(wipe);
    body.push_str("S[d1]=nil\n");
    for index in 2..=4 {writeln!(body,"if n>={} then S[d{index}]=nil end",index+1).unwrap();}
    body
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Alu,
    Primitive,
    Invoke,
}
fn program(
    rows: &mut Vec<Vec<i64>>,
    p: &MoveProgram,
    kind: i64,
    target: usize,
    window: usize,
    challenge: i64,
    ticket: i64,
    capacity: usize,
) -> Result<usize, String> {
    if p.moves.iter().any(|m| {
        m.source.0 == 0
            || m.destination.0 == 0
            || m.source.0 > capacity
            || m.destination.0 > capacity
    }) || p.kills.iter().any(|r| r.0 == 0 || r.0 > capacity)
    {
        return Err("Garnet transfer register is out of bounds".into());
    }
    let mut row = vec![
        ticket,
        kind,
        target as i64,
        window as i64,
        challenge,
        p.moves.len() as i64,
        p.kills.len() as i64,
    ];
    for m in &p.moves {
        row.extend([m.source.0 as i64, m.destination.0 as i64]);
    }
    row.extend(p.kills.iter().map(|r| r.0 as i64));
    rows.push(row);
    Ok(rows.len())
}
fn transfer(
    rows: &mut Vec<Vec<i64>>,
    t: &Transfer,
    plan: &Plan,
    challenges: &[i64],
    loop_gates: &[i64],
    ticket: i64,
) -> Result<usize, String> {
    let (kind, id, window, nonce) = match t.target {
        Target::Block(id) => (0, id.0 + 1, plan.blocks[id.0].window + 1, challenges[id.0]),
        Target::Continue(id) => (1, id.0 + 1, 0, loop_gates[id.0]),
        Target::Break(id) => {
            let b = plan.loops[id.0].after;
            (2, id.0 + 1, plan.blocks[b.0].window + 1, challenges[b.0])
        }
    };
    program(
        rows,
        &t.program,
        kind,
        id,
        window,
        nonce,
        ticket,
        plan.capacity,
    )
}
pub(in crate::cell_vm) fn render(plan: &Plan, seed: u64) -> Result<String, String> {
    render_configured(plan, seed, &RenderPolicy::default())
}
pub(in crate::cell_vm) fn render_configured(
    plan: &Plan,
    seed: u64,
    policy: &RenderPolicy,
) -> Result<String, String> {
    let (driver, packets) = render_family(&[(plan, seed)], seed, policy)?;
    Ok(format!("({driver})({})", packets[0]))
}
/// One union primitive dispatcher; each prototype supplies its own authenticated
/// register-window instructions and edge-specific parallel move programs.
pub(in crate::cell_vm) fn render_family(
    plans: &[(&Plan, u64)],
    seed: u64,
    policy: &RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    policy.validate()?;
    let has_terminal=plans.iter().any(|(plan,_)|terminal_kernel(plan).is_some());
    let has_regular=plans.iter().any(|(plan,_)|terminal_kernel(plan).is_none());
    let mut rng = Rng::new(seed ^ 0x4741_524e_474c_4f42);
    let mut used = HashSet::new();
    let mut choose = || loop {
        let n = (rng.next() % 900_000_000 + 1000) as i64;
        if used.insert(n) {
            break n;
        }
    };
    let micro: [i64; 4] = std::array::from_fn(|_| choose());
    let controls: [i64; 6] = std::array::from_fn(|_| choose());
    let tags: [i64; 4] = std::array::from_fn(|_| choose());
    let ticket = choose();
    let terminal_role=if has_terminal {choose()} else {0};
    let decoys = (0..policy.decoy_block_count)
        .map(|_| loop {
            let n = (rng.next() % 900_000_000 + 1000) as i64;
            if used.insert(n) {
                break n;
            }
        })
        .collect::<Vec<_>>();
    let mut handlers = Vec::<(KernelKind, Mode, i64)>::new();
    let mut packets = Vec::with_capacity(plans.len());
    for &(plan, packet_seed) in plans {
        if plan.blocks.is_empty()
            || plan.entry.0 >= plan.blocks.len()
            || plan.blocks[plan.entry.0].region.is_some()
        {
            return Err("Garnet has no root entry".into());
        }
        let terminal=terminal_kernel(plan);
        let mut challenge_rng = Rng::new(packet_seed ^ 0x4741_524e_4544_4745);
        let mut challenge_set = HashSet::new();
        let mut nonce = || loop {
            let n = (challenge_rng.next() % 900_000_000 + 1000) as i64;
            if challenge_set.insert(n) {
                break n;
            }
        };
        let challenges = (0..plan.blocks.len()).map(|_| nonce()).collect::<Vec<_>>();
        let loop_gates = (0..plan.loops.len()).map(|_| nonce()).collect::<Vec<_>>();
        let mut records = Vec::new();
        let mut blocks = Vec::new();
        let mut operands = 1usize;
        for block in &plan.blocks {
            let index = blocks.len();
            records.push(vec![
                block.source_line as i64,
                block.region.map_or(0, |r| r.0 as i64 + 1),
                block.window as i64 + 1,
                challenges[index],
            ]);
            let header_id = records.len();
            let first = records.len() + 1;
            let mut step_index=0;
            while step_index<block.steps.len() {
                let step=&block.steps[step_index];
                if matches!(step,Step::Kill(_)) {
                    let mut row=vec![micro[1]];
                    while step_index<block.steps.len() && row.len()<=4 {
                        let Step::Kill(register)=&block.steps[step_index] else {break;};
                        row.push(register.0 as i64);step_index+=1;
                    }
                    records.push(row);
                    continue;
                }
                let row = match step {
                    Step::Move {
                        destination,
                        source,
                    } => vec![micro[0], destination.0 as i64, source.0 as i64],
                    Step::Kill(r) => vec![micro[1], r.0 as i64],
                    Step::OpenWindow(inputs) => {
                        let mut row = vec![micro[2], inputs.len() as i64];
                        row.extend(inputs.iter().map(|r| r.0 as i64));
                        row
                    }
                    Step::CloseWindow {
                        destination,
                        arguments,
                    } => vec![
                        micro[3],
                        destination.map_or(0, |r| r.0 as i64),
                        *arguments as i64,
                    ],
                    _ => {
                        let (kind, mode, line, destination, inputs, immediates) = match step {
                            Step::Alu {
                                kind,
                                destination,
                                right,
                                immediates,
                                source_line,
                            } => (
                                *kind,
                                Mode::Alu,
                                *source_line,
                                Some(*destination),
                                std::iter::once(*destination)
                                    .chain(*right)
                                    .collect::<Vec<_>>(),
                                immediates.clone(),
                            ),
                            Step::Primitive {
                                kind,
                                inputs,
                                immediates,
                                destination,
                                source_line,
                            } => (
                                *kind,
                                Mode::Primitive,
                                *source_line,
                                *destination,
                                inputs.clone(),
                                immediates.clone(),
                            ),
                            Step::InvokeWindow {
                                kind,
                                immediates,
                                source_line,
                            } => (
                                *kind,
                                Mode::Invoke,
                                *source_line,
                                None,
                                Vec::new(),
                                immediates.clone(),
                            ),
                            _ => unreachable!(),
                        };
                        let (n, m, p) = kind.shape();
                        if (mode != Mode::Invoke && n != inputs.len())
                            || m != immediates.len()
                            || (mode != Mode::Invoke && p != destination.is_some())
                        {
                            return Err("Garnet instruction shape differs".into());
                        }
                        operands = operands.max(n);
                        let code = if let Some((_, _, code)) =
                            handlers.iter().find(|(k, x, _)| *k == kind && *x == mode)
                        {
                            *code
                        } else {
                            let code = loop {
                                let x = (rng.next() % 900_000_000 + 1000) as i64;
                                if used.insert(x) {
                                    break x;
                                }
                            };
                            handlers.push((kind, mode, code));
                            code
                        };
                        let mut row = vec![code, line as i64];
                        if mode != Mode::Invoke {
                            row.push(destination.map_or(0, |r| r.0 as i64));
                        }
                        row.extend(inputs.iter().map(|r| r.0 as i64));
                        row.extend(immediates);
                        row
                    }
                };
                records.push(row);
                step_index+=1;
            }
            let step_count=records.len()+1-first;

            let row = match &block.control {
                Control::Jump(t) => vec![
                    controls[0],
                    transfer(&mut records, t, plan, &challenges, &loop_gates, ticket)? as i64,
                ],
                Control::Branch {
                    condition,
                    truthy,
                    falsy,
                } => vec![
                    controls[1],
                    condition.0 as i64,
                    transfer(&mut records, truthy, plan, &challenges, &loop_gates, ticket)? as i64,
                    transfer(&mut records, falsy, plan, &challenges, &loop_gates, ticket)? as i64,
                ],
                Control::ReturnNone => vec![controls[2]],
                Control::ReturnOne(r) => vec![controls[3], r.0 as i64],
                Control::ReturnTuple(r) => vec![controls[4], r.0 as i64],
                Control::Iterate {
                    region,
                    iterator,
                    binding,
                    body,
                    after,
                    setup,
                    ingress,
                    exit,
                } => {
                    let setup = program(
                        &mut records,
                        setup,
                        3,
                        region.0 + 1,
                        0,
                        loop_gates[region.0],
                        ticket,
                        plan.capacity,
                    )?;
                    let ingress = program(
                        &mut records,
                        ingress,
                        4,
                        body.0 + 1,
                        plan.blocks[body.0].window + 1,
                        challenges[body.0],
                        ticket,
                        plan.capacity,
                    )?;
                    let exit = program(
                        &mut records,
                        exit,
                        5,
                        after.0 + 1,
                        plan.blocks[after.0].window + 1,
                        challenges[after.0],
                        ticket,
                        plan.capacity,
                    )?;
                    vec![
                        controls[5],
                        region.0 as i64 + 1,
                        iterator.0 as i64,
                        binding.0 as i64,
                        body.0 as i64 + 1,
                        after.0 as i64 + 1,
                        setup as i64,
                        ingress as i64,
                        exit as i64,
                        loop_gates[region.0],
                    ]
                }
            };
            records.push(row);
            blocks.push(format!(
                "{{{header_id},{first},{},{},{},{}}}",
                step_count,
                records.len(),
                block.window + 1,
                block.region.map_or(0, |r| r.0 + 1)
            ));
        }
        if let Some((kind,immediates,operation_line,header_line))=terminal {
            let code=handlers.iter().find(|(candidate,mode,_)|candidate==kind && *mode==Mode::Primitive)
                .ok_or("Garnet terminal primitive was not registered")?.2;
            // Own register-window terminal instruction: store/read/kill addresses
            // and the ordinary kernel IDs are authenticated together.
            // Six bounded gate fields share one word; their checks remain independent.
            let gates=1+64+4096+262144;
            let mut row=vec![terminal_role,gates,header_line as i64,operation_line as i64,
                challenges[plan.entry.0],code,immediates.len() as i64];
            row.extend_from_slice(immediates);
            records.clear();records.push(row);blocks.clear();
        }
        for code in &decoys {
            records.push(if terminal.is_some() {
                vec![terminal_role,1+64+4096+262144,0,0,challenges[plan.entry.0],*code,1,packet_seed as i64%65521]
            }else{vec![*code,0,0]});
        }
        let sealed = record::packet_configured(
            &records,
            packet_seed ^ 0x4741_524e_4d4f_5645,
            policy.intense_structure,
        )?;
        let arities = plan
            .regions
            .iter()
            .map(|r| r.arity.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut packet=format!(
            "{{{sealed},{{{}}},{{{arities}}},{},{},{},{},{},{}}}",
            blocks.join(","),
            plan.capacity,
            operands,
            plan.window_sizes.len(),
            plan.entry.0 + 1,
            challenges[plan.entry.0],
            plan.window_capacity
        );
        if terminal.is_some() {packet.pop();packet.push_str(",1}");}
        packets.push(packet);
    }
    let names = NativeNames {
        input_bank: Some("I".into()),
        after_inputs: Some("release_packet()".into()),
        ..Default::default()
    };
    let mut branches=vec![(micro[0],"local d,s=slot(R[2]),slot(R[3]) if not __cv_G() then return __cv_STOP end wipe(R) S[d]=S[s]\n".to_owned()),(micro[1],kill_handler()),(micro[2],"local n=count(R,2,windowLimit) if not __cv_G() then return __cv_STOP end if windowCount~=0 or R.n~=n+2 then __cv_F('GARNET_WINDOW',0) end for i=1,n do local source=slot(R[2+i]) if not __cv_G() then return __cv_STOP end W[i]=S[source] end windowCount=n wipe(R)\n".to_owned()),(micro[3],"local d,n=R[2],R[3] if n~=invokedCount or windowCount~=0 then __cv_F('GARNET_WINDOW',0) end local destination if d~=0 then destination=slot(d) end if not __cv_G() then return __cv_STOP end wipe(R) if destination then S[destination]=windowResult end windowResult=nil invokedCount=0\n".to_owned())];
    for (kind, mode, code) in handlers.iter().copied() {
        let (n, m, p) = kind.shape();
        let expected = if mode == Mode::Invoke {
            2 + m
        } else {
            3 + n + m
        };
        let mut dispatch = String::new();
        writeln!(
            dispatch,
            "if R.n~={expected} then __cv_F('GARNET_RECORD',0) end ctx.line=R[2]"
        )
        .unwrap();
        let (input, immediate, output) = if mode == Mode::Invoke {
            writeln!(dispatch,"if windowCount~={n} or invokedCount~=0 then __cv_F('GARNET_WINDOW',0) end invoking=true invokedCount={n}").unwrap();
            (
                (1..=n).map(|i| format!("W[{i}]")).collect::<Vec<_>>(),
                (0..m).map(|i| format!("R[{}]", 3 + i)).collect::<Vec<_>>(),
                "windowResult",
            )
        } else {
            dispatch.push_str(if p {
                "local destination=slot(R[3]) local result invoking=false\n"
            } else {
                "local destination=R[3] local result invoking=false\n"
            });
            (
                (0..n)
                    .map(|i| format!("S[slot(R[{}])]", 4 + i))
                    .collect::<Vec<_>>(),
                (0..m)
                    .map(|i| format!("R[{}]", 4 + n + i))
                    .collect::<Vec<_>>(),
                "result",
            )
        };
        dispatch.push_str(&native::emit(
            &kind,
            &input,
            &immediate,
            p.then_some(output),
            &names,
        )?);
        if mode != Mode::Invoke && p {
            dispatch.push_str("S[destination]=result\n");
        }
        branches.push((code, dispatch));
    }
    for code in decoys.iter().copied() {
        branches.push((code,if policy.poison_decoys{"release_packet() __cv_F('GARNET_POISON',0)\n".into()}else{"local witness=(R[3] or 0)+code release_packet() W.witness=witness%65521 __cv_F('GARNET_DECOY',0)\n".into()}));
    }
    let mut dispatch = String::new();
    for lane in 0..policy.dispatch_lanes {
        writeln!(
            dispatch,
            "{} code%{}=={lane} then",
            if lane == 0 { "if" } else { "elseif" },
            policy.dispatch_lanes
        )
        .unwrap();
        let mut first = true;
        for (code, handler) in branches
            .iter()
            .filter(|(code, _)| code % policy.dispatch_lanes as i64 == lane as i64)
        {
            writeln!(
                dispatch,
                "{} code=={code} then\n{handler}",
                if first { "if" } else { "elseif" }
            )
            .unwrap();
            first = false;
        }
        if first {
            dispatch.push_str("__cv_F('GARNET_LANE',0)\n")
        } else {
            dispatch.push_str("else __cv_F('GARNET_RECORD',0) end\n")
        }
    }
    dispatch.push_str("else __cv_F('GARNET_LANE',0) end\n");

    let mut terminal_branches=Vec::new();
    if has_terminal {
        let terminal_names=NativeNames {after_inputs:Some("wipe(R)".into()),..Default::default()};
        for (kind,mode,code) in &handlers {
            if *mode!=Mode::Primitive || !plans.iter().any(|(plan,_)|
                terminal_kernel(plan).is_some_and(|(candidate,_,_,_)|candidate==kind)) {continue;}
            let (inputs,count,produces)=kind.shape();
            if inputs!=0 || !produces || count>12 {return Err("Garnet terminal shape changed".into());}
            let mut body=format!("if R.n~={} or R[7]~={} then wipe(R) __cv_F('GARNET_TERMINAL',0) end\n",7+count,count);
            for index in 0..count {writeln!(body,"local __garnet_t{}=R[{}]",index+1,index+8).unwrap();}
            body.push_str("wipe(R) ctx.line=operationLine\n");
            let ids=(1..=count).map(|index|format!("__garnet_t{index}")).collect::<Vec<_>>();
            body.push_str(&native::emit(kind,&[],&ids,Some("registerValue"),&terminal_names)?);
            body.push_str("registerLive=true\n");
            terminal_branches.push((*code,body));
        }
        for &code in &decoys {
            let mut body="if R.n~=8 or R[7]~=1 then wipe(R) __cv_F('GARNET_TERMINAL',0) end\n".to_owned();
            body.push_str(if policy.poison_decoys {"wipe(R) __cv_F('GARNET_POISON',0)\n"}
                else {"local proof=R[8] wipe(R) registerValue=(proof+code)%65521 registerLive=false __cv_F('GARNET_DECOY',0)\n"});
            terminal_branches.push((code,body));
        }
    }
    let factory = record::factory(record::Layout::Rows);
    let terminal_binding=if has_terminal {format!("local terminal_role={terminal_role} ")}else{String::new()};
    let terminal_capture=if has_terminal {"local terminal=packet[10] "}else{""};
    let mut out=format!("(function() local make_reader={factory} {terminal_binding}return function(packet) local fetch=make_reader(packet[1]) local B,G,capacity,operands,registerWindows,entry,initialChallenge,windowLimit=packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9] {terminal_capture}packet=nil local spare return function(ctx)\n");
    if has_terminal {out=out.replacen("return function(packet)","local function wipe_terminal(row) local size=row.n or 0 local prefix=#row if prefix>size then size=prefix end for i=1,size do row[i]=nil end row.n=nil end\nreturn function(packet)",1);}
    out.push_str(&native::bindings(&names));
    if has_terminal {
        let terminal_body=include_str!("terminal.lua")
            .replace("__CHAIN__",&policy.state_chaining.to_string())
            .replace("__TERMINAL_HANDLERS__",&terminal_lanes(&terminal_branches,policy.dispatch_lanes));
        if has_regular {out.push_str("if terminal then\n");out.push_str(&terminal_body);out.push_str("\nend\n");}
        else {out.push_str(&terminal_body);out.push_str("\nend end end)()\n");return Ok((out,packets));}
    }
    let mut body = include_str!("runtime.lua").to_owned();
    for (key, value) in [
        ("__CHAIN__", policy.state_chaining.to_string()),
        ("__RET__", tags[0].to_string()),
        ("__ESC__", tags[1].to_string()),
        ("__CONT__", tags[2].to_string()),
        ("__BRK__", tags[3].to_string()),
        ("__JUMP__", controls[0].to_string()),
        ("__BRANCH__", controls[1].to_string()),
        ("__NONE__", controls[2].to_string()),
        ("__ONE__", controls[3].to_string()),
        ("__TUPLE__", controls[4].to_string()),
        ("__ITERATE__", controls[5].to_string()),
        ("__TICKET__", ticket.to_string()),
        ("__HANDLERS__", dispatch),
    ] {
        body = body.replace(key, &value)
    }
    out.push_str(&body);
    Ok((out, packets))
}

#[cfg(test)]
#[path="terminal_tests.rs"]
mod terminal_tests;

#[cfg(test)]
#[path="kill_tests.rs"]
mod kill_tests;
