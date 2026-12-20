use super::*;
use crate::cell_vm::{
    native::{self, NativeNames},
    record,
};
use std::{collections::HashSet, fmt::Write};

// Compile-time recognition only. Function parameters in ctx.L are allowed;
// these block parameters are phi/join carriers, which are not allowed.
fn terminal_kernel(plan: &Plan) -> Option<(&KernelKind, &[i64], usize, usize)> {
    if plan.blocks.len() != 1 || plan.entry.0 != 0 || !plan.regions.is_empty() || plan.capacity != 1 {
        return None;
    }
    let block = &plan.blocks[0];
    if !block.parameters.is_empty() || block.region.is_some() { return None; }
    let [Step::Evaluate { kind, takes_accumulator: false, other_operands, immediates,
        produces: true, source_line }, Step::Save(saved)] = block.steps.as_slice() else { return None; };
    let Control::ReturnOne(returned) = &block.control else { return None; };
    if saved.0 != 1 || saved != returned || !other_operands.is_empty() { return None; }
    let (inputs, immediate_count, produces) = kind.shape();
    if inputs != 0 || !produces || immediate_count != immediates.len() || immediate_count > 12 { return None; }
    if !matches!(kind, KernelKind::Constant | KernelKind::Nil | KernelKind::ReadSlot(_)
        | KernelKind::ReadCapture | KernelKind::ReadGlobal | KernelKind::NewTable
        | KernelKind::BinaryFused { .. } | KernelKind::ArithmeticRecipe(_)) { return None; }
    Some((kind, immediates, *source_line, block.source_line))
}

pub(super) fn terminal_record(role:i64, header_line:usize, operation_line:usize, challenge:i64, code:i64, immediates:&[i64])->Result<Vec<i64>,String> {
    let header=i64::try_from(header_line).map_err(|_|"Mica terminal source line overflow")?;
    let operation=i64::try_from(operation_line).map_err(|_|"Mica terminal source line overflow")?;
    // Two zero shape bits preserve the terminal's region/phi constraints.
    let mut row=if header<16384 && operation<16384 {
        vec![role,(header*16384+operation)*4,challenge,code]
    }else{vec![role,-1,challenge,code,header,operation]};
    row.extend_from_slice(immediates);
    Ok(row)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PackedWindow {
    pub(super) evaluate: usize,
    pub(super) end: usize,
    pub(super) descriptor: i64,
}

// Physical-only selection. Retires precede Save because the allocator may
// immediately reuse a retired input home for the operation's output.
pub(super) fn packed_window(steps: &[Step], start: usize, capacity: usize) -> Option<PackedWindow> {
    if capacity == 0 || capacity > 63 { return None; }
    let (evaluate, load) = match steps.get(start)? {
        Step::Load(spill) => (start + 1, spill.0),
        Step::Evaluate { .. } => {
            // If a preceding Load could not be included, retain the original
            // complete fallback rather than partially packing its suffix.
            if start > 0 && matches!(&steps[start - 1], Step::Load(_)) { return None; }
            (start, 0)
        },
        _ => return None,
    };
    let Step::Evaluate { kind, takes_accumulator, other_operands, immediates,
        produces, .. } = steps.get(evaluate)? else { return None; };
    let (inputs, count, result) = kind.shape();
    if inputs > 2 || inputs != other_operands.len() + usize::from(*takes_accumulator)
        || count != immediates.len() || result != *produces { return None; }
    let mut end = evaluate + 1;
    let mut retired = [0usize; 2];
    let mut retires = 0usize;
    while let Some(Step::Retire(spill)) = steps.get(end) {
        if retires == 2 { return None; }
        retired[retires] = spill.0;
        retires += 1;
        end += 1;
    }
    let (save, clear) = match steps.get(end) {
        Some(Step::Save(spill)) => { end += 1; (spill.0, false) },
        Some(Step::Clear) => { end += 1; (0, true) },
        _ => (0, false),
    };
    if save != 0 && !*produces { return None; }
    // Zero is an absent field; a selected actual move must use a real home.
    if matches!(steps.get(start), Some(Step::Load(Spill(0))))
        || matches!(steps.get(end.saturating_sub(1)), Some(Step::Save(Spill(0))))
        || retired[..retires].contains(&0)
        || [load, retired[0], retired[1], save].iter().any(|&slot| slot > capacity)
        || other_operands.iter().any(|slot| slot.0 == 0 || slot.0 > capacity)
        || (load == 0 && retires == 0 && save == 0 && !clear) { return None; }
    let descriptor = load as i64 + (retired[0] as i64) * 64
        + (retired[1] as i64) * 4096 + (save as i64) * 262144
        + i64::from(clear) * 16777216;
    Some(PackedWindow { evaluate, end, descriptor })
}


// Static emitted-scaffolding amortization only, never a runtime hotness test.
// Compare before subtracting so even hypothetical usize::MAX lengths cannot
// overflow; stop as soon as the original physical-step threshold is reached.
pub(super) fn packing_budget(minimum: usize, lengths: impl IntoIterator<Item = usize>) -> bool {
    if minimum == 0 { return true; }
    let mut remaining = minimum;
    for length in lengths {
        if length >= remaining { return true; }
        remaining -= length;
    }
    false
}


fn physical_lanes(branches: &[(i64, String)], lane_count: u8, cleanup: &str) -> String {
    let mut handlers_lua = String::new();
    for lane in 0..lane_count {
        writeln!(
            handlers_lua,
            "{} code%{}=={lane} then",
            if lane == 0 { "if" } else { "elseif" },
            lane_count
        )
        .unwrap();
        let mut first = true;
        for (code, handler) in branches
            .iter()
            .filter(|(code, _)| code % lane_count as i64 == lane as i64)
        {
            writeln!(
                handlers_lua,
                "{} code=={code} then\n{handler}",
                if first { "if" } else { "elseif" }
            )
            .unwrap();
            first = false;
        }
        if first {
            writeln!(handlers_lua,"{cleanup}__cv_F('MICA_LANE',0)").unwrap();
        } else {
            writeln!(handlers_lua,"else {cleanup}__cv_F('MICA_RECORD',0) end").unwrap();
        }
    }
    writeln!(handlers_lua,"else {cleanup}__cv_F('MICA_LANE',0) end").unwrap();
    handlers_lua
}

fn edge(row: &mut Vec<i64>, edge: &Edge, challenges: &[i64], regions: &[IterRegion]) {
    let (kind, id) = match edge.target {
        Target::Block(id) => (0, id.0),
        Target::Continue(id) => (1, id.0),
        Target::Break(id) => (2, id.0),
    };
    row.extend([kind, id as i64 + 1, edge.arguments.len() as i64]);
    row.extend(edge.arguments.iter().map(|x| x.0 as i64));
    row.push(edge.unwind.len() as i64);
    row.extend(edge.unwind.iter().map(|x| x.0 as i64 + 1));
    let target = match edge.target {
        Target::Block(id) => id,
        Target::Continue(id) => regions[id.0].entry,
        Target::Break(id) => regions[id.0].after,
    };
    row.push(challenges[target.0]);
}
fn control(
    row: &mut Vec<i64>,
    control: &Control,
    codes: &[i64; 6],
    challenges: &[i64],
    regions: &[IterRegion],
) {
    match control {
        Control::Jump(a) => {
            row.push(codes[0]);
            edge(row, a, challenges, regions)
        }
        Control::Branch {
            condition,
            truthy,
            falsy,
        } => {
            row.extend([codes[1], condition.0 as i64]);
            edge(row, truthy, challenges, regions);
            edge(row, falsy, challenges, regions)
        }
        Control::ReturnNone => row.push(codes[2]),
        Control::ReturnOne(v) => row.extend([codes[3], v.0 as i64]),
        Control::ReturnTuple(v) => row.extend([codes[4], v.0 as i64]),
        Control::Iterate {
            region,
            iterator,
            bindings,
            body,
            after,
        } => {
            row.extend([
                codes[5],
                region.0 as i64 + 1,
                iterator.0 as i64,
                bindings.0 as i64,
            ]);
            edge(row, body, challenges, regions);
            edge(row, after, challenges, regions)
        }
    }
}

/// Mica consumes explicit accumulator micro-operations, not a semantic tape.
/// The sole result destination of an Evaluate instruction is the accumulator.
pub(in crate::cell_vm) fn render(plan: &Plan, seed: u64) -> Result<String, String> {
    render_configured(plan, seed, &crate::cell_vm::RenderPolicy::default())
}
pub(in crate::cell_vm) fn render_configured(
    plan: &Plan,
    seed: u64,
    policy: &crate::cell_vm::RenderPolicy,
) -> Result<String, String> {
    let (driver, packets) = render_family(&[(plan, seed)], seed, policy)?;
    Ok(format!("({driver})({})", packets[0]))
}
pub(in crate::cell_vm) fn render_family(
    plans: &[(&Plan, u64)],
    seed: u64,
    policy: &crate::cell_vm::RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    render_family_mode(plans, seed, policy, Some(64))
}
#[cfg(test)]
pub(super) fn render_family_unpacked(
    plans: &[(&Plan, u64)], seed: u64, policy: &crate::cell_vm::RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    render_family_mode(plans, seed, policy, None)
}
#[cfg(test)]
pub(super) fn render_family_forced(
    plans: &[(&Plan, u64)], seed: u64, policy: &crate::cell_vm::RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    render_family_mode(plans, seed, policy, Some(0))
}
#[cfg(test)]
pub(super) fn terminal_kernel_for_test(plan: &Plan) -> bool { terminal_kernel(plan).is_some() }
fn render_family_mode(
    plans: &[(&Plan, u64)], seed: u64, policy: &crate::cell_vm::RenderPolicy,
    packing_minimum: Option<usize>,
) -> Result<(String, Vec<String>), String> {
    policy.validate()?;
    let has_terminal = plans.iter().any(|(plan, _)| terminal_kernel(plan).is_some());
    let has_regular = plans.iter().any(|(plan, _)| terminal_kernel(plan).is_none());
    let mut rng = Rng::new(seed ^ 0x4d49_4341_4143_4355);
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
    let terminal_role = if has_terminal { choose() } else { 0 };
    let mut handlers = Vec::<(KernelKind, i64)>::new();
    let mut packed_handlers = HashSet::new();
    let mut packets = Vec::with_capacity(plans.len());
    let decoys = (0..policy.decoy_block_count)
        .map(|_| loop {
            let n = (rng.next() % 900_000_000 + 1000) as i64;
            if used.insert(n) {
                break n;
            }
        })
        .collect::<Vec<_>>();
    for &(plan, packet_seed) in plans {
        if plan.blocks.is_empty() || plan.entry.0 >= plan.blocks.len() {
            return Err("Mica entry absent".into());
        }
        let terminal = terminal_kernel(plan);
        let fold_moves = terminal.is_none() && packing_minimum.is_some_and(|minimum|
            packing_budget(minimum, plan.blocks.iter().map(|block| block.steps.len())));
        let mut challenge_rng = Rng::new(packet_seed ^ 0x4d49_4341_464c_4f57);
        let mut challenge_set = HashSet::new();
        let challenges = (0..plan.blocks.len())
            .map(|_| loop {
                let value = (challenge_rng.next() % 900_000_000 + 1000) as i64;
                if challenge_set.insert(value) {
                    break value;
                }
            })
            .collect::<Vec<_>>();
        let mut records = Vec::new();
        let mut blocks = Vec::new();
        let mut operands = plan.capacity.max(1);
        for (block_id, block) in plan.blocks.iter().enumerate() {
            let mut header = vec![
                block.region.map_or(0, |r| r.0 as i64 + 1),
                block.source_line as i64,
                block.parameters.len() as i64,
            ];
            header.extend(block.parameters.iter().map(|x| x.0 as i64));
            header.push(challenges[block_id]);
            records.push(header);
            let header_id = records.len();
            let first = records.len() + 1;
            let mut step_index = 0;
            while step_index < block.steps.len() {
                let packed = if fold_moves {
                    packed_window(&block.steps, step_index, plan.capacity)
                } else { None };
                let step = &block.steps[packed.map_or(step_index, |window| window.evaluate)];
                let mut row = match step {
                    Step::Load(s) => vec![micro[0], s.0 as i64],
                    Step::Save(s) => vec![micro[1], s.0 as i64],
                    Step::Retire(s) => vec![micro[2], s.0 as i64],
                    Step::Clear => vec![micro[3]],
                    Step::Evaluate {
                        kind,
                        takes_accumulator,
                        other_operands,
                        immediates,
                        produces,
                        source_line,
                    } => {
                        let (n, m, p) = kind.shape();
                        if n != other_operands.len() + usize::from(*takes_accumulator)
                            || m != immediates.len()
                            || p != *produces
                        {
                            return Err("Mica accumulator kernel shape differs".into());
                        }
                        operands = operands.max(n);
                        let code = if let Some((_, code)) = handlers.iter().find(|(k, _)| k == kind)
                        {
                            *code
                        } else {
                            let code = loop {
                                let n = (rng.next() % 900_000_000 + 1000) as i64;
                                if used.insert(n) {
                                    break n;
                                }
                            };
                            handlers.push((*kind, code));
                            code
                        };
                        let mut row = vec![code, *source_line as i64];
                        row.extend(other_operands.iter().map(|s| s.0 as i64));
                        row.extend(immediates);
                        row
                    }
                };
                if let Some(window) = packed {
                    packed_handlers.insert(row[0]);
                    row.push(window.descriptor);
                    step_index = window.end;
                } else { step_index += 1; }
                records.push(row);
            }
            let physical_steps = records.len() + 1 - first;
            let mut row = Vec::new();
            control(
                &mut row,
                &block.control,
                &controls,
                &challenges,
                &plan.regions,
            );
            records.push(row);
            blocks.push(format!(
                "{{{header_id},{first},{},{}}}",
                physical_steps,
                records.len()
            ));
        }
        if let Some((kind, immediates, operation_line, header_line)) = terminal {
            // The sole Save(1)/ReturnOne(1) becomes an authenticated accumulator
            // terminal instruction, never a customer source/native fallback.
            let code = handlers.iter().find(|(candidate, _)| candidate == kind)
                .ok_or("Mica terminal kernel was not registered")?.1;
            let row=terminal_record(terminal_role,header_line,operation_line,challenges[plan.entry.0],code,immediates)?;
            records.clear(); records.push(row); blocks.clear();
        }
        for &code in &decoys {
            let proof = challenge_rng.next() as i64 % 100000;
            records.push(if terminal.is_some() {
                terminal_record(terminal_role,0,0,challenges[plan.entry.0],code,&[proof])?
            } else { vec![code, 0, proof] });
        }
        let sealed = record::packet_configured(
            &records,
            packet_seed ^ 0x4d49_4341_5245_4144,
            policy.intense_structure,
        )?;
        let arities = plan
            .regions
            .iter()
            .map(|r| r.arity.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut packet = format!(
            "{{{sealed},{{{}}},{{{arities}}},{},{},{},{},{},{}}}",
            blocks.join(","),
            plan.capacity,
            operands,
            plan.regions.len() + 1,
            plan.regions.len(),
            plan.entry.0 + 1,
            challenges[plan.entry.0]
        );
        if terminal.is_some() { packet.pop(); packet.push_str(",1}"); }
        packets.push(packet);
    }
    let names = NativeNames {
        input_bank: Some("I".into()),
        after_inputs: Some("wipe(R)".into()),
        ..Default::default()
    };
    let mut branches = vec![
        (
            micro[0],
            "local address=slot(R[2]) wipe(R) acc=S[address]\n".to_owned(),
        ),
        (
            micro[1],
            "local address=slot(R[2]) wipe(R) S[address]=acc\n".to_owned(),
        ),
        (
            micro[2],
            "local address=slot(R[2]) wipe(R) S[address]=nil\n".to_owned(),
        ),
        (micro[3], "wipe(R) acc=nil\n".to_owned()),
    ];
    for (kind, code) in &handlers {
        let (n, m, p) = kind.shape();
        let mut handler = String::new();
        let has_moves = packed_handlers.contains(code);
        if has_moves {
            // Stage only current-row move metadata. Native::emit still captures
            // its own operands/immediates and wipes R before any guest/K call.
            let width = 2 + n.saturating_sub(1) + m;
            write!(handler, r#"local __mica_load,__mica_r1,__mica_r2,__mica_save=0,0,0,0
local __mica_clear=false
if R.n=={extended} then
 local __mica_bits=R[{extended}] local __mica_type=__cv_T(__mica_bits)
 if not __cv_G() then return __cv_STOP end
 if __mica_type~='number' or __mica_bits%1~=0 or __mica_bits<1 or __mica_bits>=33554432 then wipe(R) __cv_F('MICA_RECORD',0) end
 __mica_load=__mica_bits%64 __mica_bits=(__mica_bits-__mica_load)/64
 __mica_r1=__mica_bits%64 __mica_bits=(__mica_bits-__mica_r1)/64
 __mica_r2=__mica_bits%64 __mica_bits=(__mica_bits-__mica_r2)/64
 __mica_save=__mica_bits%64 __mica_bits=(__mica_bits-__mica_save)/64
 __mica_clear=__mica_bits==1
 if (__mica_clear and __mica_save~=0) or ({nonproducing} and __mica_save~=0) or (__mica_r2~=0 and __mica_r1==0) then wipe(R) __cv_F('MICA_RECORD',0) end
 if __mica_load>capacity or __mica_r1>capacity or __mica_r2>capacity or __mica_save>capacity then wipe(R) __cv_F('MICA_SPILL',0) end
elseif R.n~={width} then wipe(R) __cv_F('MICA_RECORD',0) end
if __mica_load~=0 then if not __cv_G() then return __cv_STOP end acc=S[__mica_load] end
ctx.line=R[2]
"#, extended=width+1, nonproducing=(!p)).unwrap();
        } else {
            writeln!(
                handler,
                "if R.n~={} then __cv_F('MICA_RECORD',0) end ctx.line=R[2]",
                2 + n.saturating_sub(1) + m
            ).unwrap();
        }
        let mut input = Vec::new();
        if n > 0 {
            input.push("acc".into());
        }
        input.extend((0..n.saturating_sub(1)).map(|i| format!("S[slot(R[{}])]", 3 + i)));
        let immediate = (0..m)
            .map(|i| format!("R[{}]", 3 + n.saturating_sub(1) + i))
            .collect::<Vec<_>>();
        handler.push_str(&native::emit(
            kind,
            &input,
            &immediate,
            p.then_some("acc"),
            &names,
        )?);
        if has_moves {
            handler.push_str("if __mica_r1~=0 then if not __cv_G() then return __cv_STOP end S[__mica_r1]=nil end\nif __mica_r2~=0 then if not __cv_G() then return __cv_STOP end S[__mica_r2]=nil end\nif __mica_save~=0 then if not __cv_G() then return __cv_STOP end S[__mica_save]=acc elseif __mica_clear then if not __cv_G() then return __cv_STOP end acc=nil end\n");
        }
        branches.push((*code, handler));
    }
    for code in &decoys {
        branches.push((
            *code,
            if policy.poison_decoys {
                "wipe(R) __cv_F('MICA_POISON',0)\n".into()
            } else {
                "local witness=(R[3] or 0)+code wipe(R) acc=witness%65521 __cv_F('MICA_DECOY',0)\n"
                    .into()
            },
        ));
    }
    let handlers_lua = physical_lanes(&branches, policy.dispatch_lanes, "");
    let mut terminal_branches = Vec::new();
    if has_terminal {
        for (kind, code) in &handlers {
            if !plans.iter().any(|(plan, _)| terminal_kernel(plan).is_some_and(|(candidate, _, _, _)| candidate == kind)) { continue; }
            let (inputs, immediates, produces) = kind.shape();
            if inputs != 0 || !produces || immediates > 12 { return Err("Mica invalid terminal shape".into()); }
            let mut handler = format!("if R.n~=headerSize+{immediates} then wipe(R) __cv_F('MICA_TERMINAL',0) end\n");
            for i in 0..immediates { writeln!(handler,"local __mica_t{}=R[headerSize+{}]",i+1,i+1).unwrap(); }
            handler.push_str("wipe(R) ctx.line=operationLine\n");
            let values=(1..=immediates).map(|i|format!("__mica_t{i}")).collect::<Vec<_>>();
            handler.push_str(&native::emit(kind,&[],&values,Some("acc"),&names)?);
            terminal_branches.push((*code,handler));
        }
        for &code in &decoys {
            let handler=if policy.poison_decoys { "wipe(R) __cv_F('MICA_POISON',0)\n".into() }
                else { "local witness=(R[headerSize+1] or 0)+code wipe(R) acc=witness%65521 __cv_F('MICA_DECOY',0)\n".into() };
            terminal_branches.push((code,handler));
        }
    }
    let factory = record::factory(record::Layout::Columns);
    let terminal_binding=if has_terminal { format!("local terminal_role={terminal_role} ") } else { String::new() };
    let terminal_capture=if has_terminal { "local terminal=packet[10] " } else { "" };
    let mut out=format!("(function() local make_reader={factory} {terminal_binding}return function(packet) local fetch=make_reader(packet[1]) local B,G,capacity,operands,depthLimit,regionLimit,entry,initialChallenge=packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9] {terminal_capture}packet=nil local spare return function(ctx)\n");
    if has_terminal {out=out.replacen("return function(packet)","local function wipe_terminal(row) local size=row.n or 0 local prefix=#row if prefix>size then size=prefix end for i=1,size do row[i]=nil end row.n=nil end\nreturn function(packet)",1);}
    out.push_str(&native::bindings(&names));
    if has_terminal {
        let terminal_body=include_str!("terminal.lua")
            .replace("__CHAIN__",&policy.state_chaining.to_string())
            .replace("__TERMINAL_HANDLERS__",&physical_lanes(&terminal_branches,policy.dispatch_lanes,"wipe(R) "));
        if has_regular { out.push_str("if terminal then\n"); out.push_str(&terminal_body); out.push_str("\nend\n"); }
        else { out.push_str(&terminal_body); out.push_str("\nend end end)()\n"); return Ok((out,packets)); }
    }
    let mut body = include_str!("runtime.lua").to_owned();
    for (key, value) in [
        ("__CAPACITY__", "capacity".into()),
        ("__OPERANDS__", "operands".into()),
        ("__DEPTH__", "depthLimit".into()),
        ("__REGIONS__", "regionLimit".into()),
        ("__ENTRY__", "entry".into()),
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
        ("__HANDLERS__", handlers_lua),
    ] {
        body = body.replace(key, &value)
    }
    out.push_str(&body);
    Ok((out, packets))
}
