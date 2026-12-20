//! Persistent register windows and compiled edge moves. SSA join arguments
//! disappear here: execution performs cycle-safe in-place assignments instead
//! of clearing banks and transporting counted argument arrays between blocks.
use super::*;
use std::collections::{HashSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::cell_vm) struct Move {
    pub source: Register,
    pub destination: Register,
}
#[derive(Debug)]
pub(in crate::cell_vm) struct MoveProgram {
    pub moves: Vec<Move>,
    pub kills: Vec<Register>,
}
#[derive(Debug)]
pub(in crate::cell_vm) struct Transfer {
    pub target: Target,
    pub program: MoveProgram,
}
#[derive(Debug)]
pub(in crate::cell_vm) enum Control {
    Jump(Transfer),
    Branch {
        condition: Register,
        truthy: Transfer,
        falsy: Transfer,
    },
    ReturnNone,
    ReturnOne(Register),
    ReturnTuple(Register),
    Iterate {
        region: RegionId,
        iterator: Register,
        binding: Register,
        body: BlockId,
        after: BlockId,
        setup: MoveProgram,
        ingress: MoveProgram,
        exit: MoveProgram,
    },
}
#[derive(Debug)]
pub(in crate::cell_vm) struct RegisterBlock {
    pub steps: Vec<Step>,
    pub control: Control,
    pub source_line: usize,
    pub region: Option<RegionId>,
    pub window: usize,
}
#[derive(Debug)]
pub(in crate::cell_vm) struct LoopWindow {
    pub carries: Vec<Register>,
    pub body: BlockId,
    pub after: BlockId,
}
#[derive(Debug)]
pub(in crate::cell_vm) struct Plan {
    pub entry: BlockId,
    pub blocks: Vec<RegisterBlock>,
    pub regions: Vec<IterRegion>,
    pub loops: Vec<LoopWindow>,
    pub window_sizes: Vec<usize>,
    pub capacity: usize,
    pub window_capacity: usize,
    pub temporary: Register,
}

/// Resolve true parallel assignments, including fan-out and arbitrary cycles,
/// with one dedicated register. No value or tuple carrier is allocated.
pub(super) fn parallel(
    pairs: Vec<(Register, Register)>,
    dead: impl IntoIterator<Item = Register>,
    temporary: Register,
) -> Result<MoveProgram, String> {
    let mut destinations = HashSet::new();
    for &(source, destination) in &pairs {
        if source.0 == 0
            || destination.0 == 0
            || source == temporary
            || destination == temporary
            || !destinations.insert(destination.0)
        {
            return Err("invalid Garnet parallel move destination".into());
        }
    }
    let mut pending = pairs
        .into_iter()
        .filter(|(s, d)| s != d)
        .map(Some)
        .collect::<Vec<_>>();
    let mut writers = HashMap::new();
    let mut readers: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut uses = HashMap::<usize, usize>::new();
    for (index, pair) in pending.iter().enumerate() {
        let (source, destination) = pair.unwrap();
        writers.insert(destination.0, index);
        readers.entry(source.0).or_default().push(index);
        *uses.entry(source.0).or_default() += 1;
    }
    let mut ready = pending
        .iter()
        .enumerate()
        .filter_map(|(i, p)| (!uses.contains_key(&p.unwrap().1 .0)).then_some(i))
        .collect::<VecDeque<_>>();
    let mut remaining = pending.len();
    let mut cursor = 0;
    let mut moves = Vec::new();
    let mut used_temporary = false;
    while remaining > 0 {
        if let Some(index) = ready.pop_front() {
            let Some((source, destination)) = pending[index].take() else {
                continue;
            };
            remaining -= 1;
            moves.push(Move {
                source,
                destination,
            });
            let count = uses
                .get_mut(&source.0)
                .ok_or("missing Garnet parallel source count")?;
            *count -= 1;
            if *count == 0 {
                if let Some(&writer) = writers.get(&source.0) {
                    if pending[writer].is_some() {
                        ready.push_back(writer);
                    }
                }
            }
        } else {
            while pending[cursor].is_none() {
                cursor += 1;
            }
            let saved = pending[cursor].unwrap().1;
            moves.push(Move {
                source: saved,
                destination: temporary,
            });
            used_temporary = true;
            if uses.get(&temporary.0).copied().unwrap_or(0) != 0 {
                return Err("Garnet parallel scratch is still live".into());
            }
            let mut count = 0;
            for &reader in readers
                .get(&saved.0)
                .ok_or("missing Garnet cycle readers")?
            {
                if let Some((source, _)) = &mut pending[reader] {
                    if *source == saved {
                        *source = temporary;
                        count += 1;
                    }
                }
            }
            uses.insert(saved.0, 0);
            uses.insert(temporary.0, count);
            ready.push_back(*writers.get(&saved.0).ok_or("Garnet cycle has no writer")?);
        }
    }
    let mut killed = Vec::new();
    let mut seen = HashSet::new();
    for register in dead {
        if !destinations.contains(&register.0) && seen.insert(register.0) {
            killed.push(register);
        }
    }
    if used_temporary {
        if seen.insert(temporary.0) {
            killed.push(temporary);
        }
    }
    Ok(MoveProgram {
        moves,
        kills: killed,
    })
}

fn depths(regions: &[IterRegion]) -> Result<Vec<usize>, String> {
    let mut result = vec![None; regions.len()];
    for start in 0..regions.len() {
        let mut path = Vec::new();
        let mut seen = HashSet::new();
        let mut current = Some(RegionId(start));
        let base = loop {
            match current {
                None => break 0,
                Some(id) => {
                    if id.0 >= regions.len() || !seen.insert(id) {
                        return Err("invalid Garnet region ancestry".into());
                    }
                    if let Some(depth) = result[id.0] {
                        break depth;
                    }
                    path.push(id);
                    current = regions[id.0].parent;
                }
            }
        };
        let mut depth = base;
        for id in path.into_iter().rev() {
            depth += 1;
            result[id.0] = Some(depth);
        }
    }
    Ok(result.into_iter().map(Option::unwrap).collect())
}
fn shift(register: Register, base: usize) -> Register {
    Register(register.0 + base)
}
fn shift_step(step: Step, base: usize) -> Step {
    match step {
        Step::Move {
            destination,
            source,
        } => Step::Move {
            destination: shift(destination, base),
            source: shift(source, base),
        },
        Step::Alu {
            kind,
            destination,
            right,
            immediates,
            source_line,
        } => Step::Alu {
            kind,
            destination: shift(destination, base),
            right: right.map(|r| shift(r, base)),
            immediates,
            source_line,
        },
        Step::Primitive {
            kind,
            inputs,
            immediates,
            destination,
            source_line,
        } => Step::Primitive {
            kind,
            inputs: inputs.into_iter().map(|r| shift(r, base)).collect(),
            immediates,
            destination: destination.map(|r| shift(r, base)),
            source_line,
        },
        Step::OpenWindow(inputs) => {
            Step::OpenWindow(inputs.into_iter().map(|r| shift(r, base)).collect())
        }
        Step::CloseWindow {
            destination,
            arguments,
        } => Step::CloseWindow {
            destination: destination.map(|r| shift(r, base)),
            arguments,
        },
        Step::Kill(r) => Step::Kill(shift(r, base)),
        step @ Step::InvokeWindow { .. } => step,
    }
}

pub(super) fn finish(local: LocalPlan) -> Result<Plan, String> {
    let LocalPlan {
        entry,
        blocks,
        regions,
        window_capacity,
        ..
    } = local;
    if blocks.is_empty() || entry.0 >= blocks.len() || !blocks[entry.0].parameters.is_empty() {
        return Err("invalid Garnet graph entry".into());
    }
    let region_depths = depths(&regions)?;
    let depth = region_depths.iter().copied().max().unwrap_or(0);
    let window_of = |region: Option<RegionId>| -> Result<usize, String> {
        region
            .map(|r| {
                region_depths
                    .get(r.0)
                    .copied()
                    .ok_or_else(|| "absent Garnet block region".into())
            })
            .unwrap_or(Ok(0))
    };
    let mut sizes = vec![1; depth + 1];
    let mut block_windows = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let window = window_of(block.region)?;
        sizes[window] = sizes[window].max(block.local_capacity);
        block_windows.push(window);
    }
    let mut total = 0usize;
    let bases = sizes
        .iter()
        .map(|size| {
            let base = total;
            total += size;
            base
        })
        .collect::<Vec<_>>();
    let parameters = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| {
            b.parameters
                .iter()
                .map(|r| shift(*r, bases[block_windows[i]]))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let mut loops = Vec::with_capacity(regions.len());
    for (id, region) in regions.iter().enumerate() {
        if [region.entry, region.body, region.after]
            .iter()
            .any(|b| b.0 >= blocks.len())
        {
            return Err("Garnet loop references absent block".into());
        }
        let LocalControl::Iterate {
            region: actual,
            body,
            after,
            bindings,
            ..
        } = &blocks[region.entry.0].control
        else {
            return Err("Garnet loop entry lacks iteration control".into());
        };
        if actual.0 != id
            || !matches!(body.target,Target::Block(b)if b==region.body)
            || !matches!(after.target,Target::Block(b)if b==region.after)
            || body.arguments.len() != after.arguments.len() + 1
            || body.arguments.last() != Some(bindings)
            || body.arguments[..after.arguments.len()] != after.arguments
            || after.arguments.len() != parameters[region.after.0].len()
            || body.arguments.len() != parameters[region.body.0].len()
        {
            return Err("Garnet native loop carry/ingress layout differs".into());
        }
        let carries = (0..after.arguments.len())
            .map(|_| {
                total += 1;
                Register(total)
            })
            .collect();
        loops.push(LoopWindow {
            carries,
            body: region.body,
            after: region.after,
        });
    }
    total += 1;
    let temporary = Register(total);
    let mut output = Vec::with_capacity(blocks.len());
    for (index, block) in blocks.into_iter().enumerate() {
        let window = block_windows[index];
        let base = bases[window];
        let live = block
            .live_end
            .into_iter()
            .map(|r| shift(r, base))
            .collect::<Vec<_>>();
        let transfer = |edge: LocalEdge| -> Result<Transfer, String> {
            let destination = match edge.target {
                Target::Block(b) => parameters
                    .get(b.0)
                    .ok_or("absent Garnet edge destination")?
                    .clone(),
                Target::Continue(r) => loops
                    .get(r.0)
                    .ok_or("absent Garnet loop carry")?
                    .carries
                    .clone(),
                Target::Break(r) => parameters[loops
                    .get(r.0)
                    .ok_or("absent Garnet break destination")?
                    .after
                    .0]
                    .clone(),
            };
            if destination.len() != edge.arguments.len() {
                return Err("Garnet parallel edge arity differs".into());
            }
            let mut dead = live.clone();
            for unwind in edge.unwind {
                dead.extend(
                    loops
                        .get(unwind.0)
                        .ok_or("absent Garnet unwind loop")?
                        .carries
                        .iter()
                        .copied(),
                );
            }
            if let Target::Break(r) = edge.target {
                dead.extend(&loops[r.0].carries);
            }
            Ok(Transfer {
                target: edge.target,
                program: parallel(
                    edge.arguments
                        .into_iter()
                        .map(|r| shift(r, base))
                        .zip(destination)
                        .collect(),
                    dead,
                    temporary,
                )?,
            })
        };
        let control = match block.control {
            LocalControl::Jump(e) => Control::Jump(transfer(e)?),
            LocalControl::Branch {
                condition,
                truthy,
                falsy,
            } => Control::Branch {
                condition: shift(condition, base),
                truthy: transfer(truthy)?,
                falsy: transfer(falsy)?,
            },
            LocalControl::ReturnNone => Control::ReturnNone,
            LocalControl::ReturnOne(r) => Control::ReturnOne(shift(r, base)),
            LocalControl::ReturnTuple(r) => Control::ReturnTuple(shift(r, base)),
            LocalControl::Iterate {
                region,
                iterator,
                body,
                after,
                ..
            } => {
                let layout = &loops[region.0];
                let target = &parameters[layout.body.0];
                let n = layout.carries.len();
                let setup = parallel(
                    after
                        .arguments
                        .into_iter()
                        .map(|r| shift(r, base))
                        .zip(layout.carries.iter().copied())
                        .collect(),
                    live.clone(),
                    temporary,
                )?;
                let ingress = parallel(
                    layout
                        .carries
                        .iter()
                        .copied()
                        .zip(target[..n].iter().copied())
                        .collect(),
                    [],
                    temporary,
                )?;
                let exit = parallel(
                    layout
                        .carries
                        .iter()
                        .copied()
                        .zip(parameters[layout.after.0].iter().copied())
                        .collect(),
                    layout.carries.iter().copied(),
                    temporary,
                )?;
                if body.arguments.len() != n + 1 {
                    return Err("invalid Garnet binding destination".into());
                }
                Control::Iterate {
                    region,
                    iterator: shift(iterator, base),
                    binding: target[n],
                    body: layout.body,
                    after: layout.after,
                    setup,
                    ingress,
                    exit,
                }
            }
        };
        output.push(RegisterBlock {
            steps: block
                .steps
                .into_iter()
                .map(|step| shift_step(step, base))
                .collect(),
            control,
            source_line: block.source_line,
            region: block.region,
            window,
        });
    }
    Ok(Plan {
        entry,
        blocks: output,
        regions,
        loops,
        window_sizes: sizes,
        capacity: total,
        window_capacity,
        temporary,
    })
}
