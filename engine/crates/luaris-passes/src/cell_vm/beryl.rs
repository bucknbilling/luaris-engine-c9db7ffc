//! Beryl schedules operands through two FIFO queues backed by bounded rings.
//! Live values have spill homes; every operation enqueues a planned sequence,
//! consumes queue heads, and sends its result through an output queue. Joins
//! start with both queues empty, so there is no inherited stack shape.
use super::native::{self, Kernel, KernelKind, NativeNames};
use crate::onyx_vm::language::{
    self, BlockId, Graph, IterRegion, RegionId, ReturnValues, Target, Terminator, ValueId,
};
use crate::rng::Rng;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
mod terminal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Queue {
    First,
    Second,
}
impl Queue {
    fn index(self) -> usize {
        if self == Self::First {
            0
        } else {
            1
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Home(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Enqueue {
    pub queue: Queue,
    pub source: Home,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Spill {
    pub queue: Queue,
    pub destination: Home,
}
#[derive(Clone, Debug)]
pub(super) struct QueueInstruction {
    pub kernel: Kernel,
    pub enqueue: Vec<Enqueue>,
    pub consume: Vec<Queue>,
    pub spill: Option<Spill>,
    pub retire: Vec<Home>,
}
#[derive(Clone, Debug)]
pub(super) struct Edge {
    pub target: Target,
    pub arguments: Vec<Home>,
    pub unwind: Vec<RegionId>,
}
#[derive(Clone, Debug)]
pub(super) enum Control {
    Jump(Edge),
    Branch {
        condition: Home,
        truthy: Edge,
        falsy: Edge,
    },
    ReturnNone,
    ReturnOne(Home),
    ReturnTuple(Home),
    Iterate {
        region: RegionId,
        iterator: Home,
        bindings: Home,
        body: Edge,
        after: Edge,
    },
}
#[derive(Clone, Debug)]
pub(super) struct QueueBlock {
    pub parameters: Vec<Home>,
    pub initial_retire: Vec<Home>,
    pub instructions: Vec<QueueInstruction>,
    pub control: Control,
    pub source_line: usize,
    pub region: Option<RegionId>,
    pub homes: usize,
    pub queue_capacity: [usize; 2],
}
#[derive(Clone, Debug)]
pub(super) struct Plan {
    pub entry: BlockId,
    pub blocks: Vec<QueueBlock>,
    pub regions: Vec<IterRegion>,
    pub homes: usize,
    pub queue_capacity: [usize; 2],
}

struct Homes {
    live: HashMap<ValueId, Home>,
    free: Vec<Home>,
    count: usize,
    rng: Rng,
}
impl Homes {
    fn new(seed: u64) -> Self {
        Self {
            live: HashMap::new(),
            free: Vec::new(),
            count: 0,
            rng: Rng::new(seed),
        }
    }
    fn acquire(&mut self, value: ValueId) -> Result<Home, String> {
        if self.live.contains_key(&value) {
            return Err("Beryl value is defined twice".into());
        }
        let home = if self.free.is_empty() {
            self.count += 1;
            Home(self.count)
        } else {
            let i = (self.rng.next() % self.free.len() as u64) as usize;
            self.free.swap_remove(i)
        };
        self.live.insert(value, home);
        Ok(home)
    }
    fn read(&self, value: ValueId) -> Result<Home, String> {
        self.live
            .get(&value)
            .copied()
            .ok_or_else(|| format!("Beryl reads unbound value {}", value.0))
    }
    fn retire(&mut self, value: ValueId) -> Result<Home, String> {
        let home = self
            .live
            .remove(&value)
            .ok_or("Beryl value was already retired")?;
        self.free.push(home);
        Ok(home)
    }
}

fn terminal_values(control: &Terminator) -> Vec<ValueId> {
    let mut values = Vec::new();
    let mut edge = |e: &language::Edge| values.extend_from_slice(&e.arguments);
    match control {
        Terminator::Jump(e) => edge(e),
        Terminator::Branch {
            condition,
            truthy,
            falsy,
        } => {
            edge(truthy);
            edge(falsy);
            values.push(*condition);
        }
        Terminator::Return(ReturnValues::One(v)) => values.push(*v),
        Terminator::Return(ReturnValues::Tuple(t)) => values.push(t.0),
        Terminator::Return(ReturnValues::None) => {}
        Terminator::Iterate {
            iterator,
            body,
            after,
            ..
        } => {
            edge(body);
            edge(after);
            values.push(iterator.0);
        }
    }
    values
}
fn edge(edge: language::Edge, homes: &Homes) -> Result<Edge, String> {
    Ok(Edge {
        target: edge.target,
        arguments: edge
            .arguments
            .into_iter()
            .map(|v| homes.read(v))
            .collect::<Result<_, _>>()?,
        unwind: edge.unwind,
    })
}
fn control(control: Terminator, homes: &mut Homes) -> Result<Control, String> {
    Ok(match control {
        Terminator::Jump(e) => Control::Jump(edge(e, homes)?),
        Terminator::Branch {
            condition,
            truthy,
            falsy,
        } => Control::Branch {
            condition: homes.read(condition)?,
            truthy: edge(truthy, homes)?,
            falsy: edge(falsy, homes)?,
        },
        Terminator::Return(ReturnValues::None) => Control::ReturnNone,
        Terminator::Return(ReturnValues::One(v)) => Control::ReturnOne(homes.read(v)?),
        Terminator::Return(ReturnValues::Tuple(t)) => Control::ReturnTuple(homes.read(t.0)?),
        Terminator::Iterate {
            region,
            iterator,
            bindings,
            body,
            after,
        } => {
            let iterator = homes.read(iterator.0)?;
            let bindings = homes.acquire(bindings)?;
            Control::Iterate {
                region,
                iterator,
                bindings,
                body: edge(body, homes)?,
                after: edge(after, homes)?,
            }
        }
    })
}

/// Balance FIFO occupancy without reordering the language's effectful kernels.
/// Queue assignments alter movement only; each kernel's input order is fixed.
fn queues(count: usize, rng: &mut Rng) -> Vec<Queue> {
    let mut sizes = [0usize; 2];
    let mut output = Vec::with_capacity(count);
    for _ in 0..count {
        let queue = if sizes[0] < sizes[1] {
            Queue::First
        } else if sizes[1] < sizes[0] {
            Queue::Second
        } else if rng.next() & 1 == 0 {
            Queue::First
        } else {
            Queue::Second
        };
        sizes[queue.index()] += 1;
        output.push(queue);
    }
    output
}

pub(super) fn lower(graph: Graph, seed: u64) -> Result<Plan, String> {
    let Graph {
        entry,
        blocks,
        regions,
        ..
    } = graph;
    let mut output = Vec::with_capacity(blocks.len());
    let mut capacity = [1usize; 2];
    let mut maximum_homes = 0;
    for (index, block) in blocks.into_iter().enumerate() {
        let mut homes = Homes::new(seed ^ (index as u64).wrapping_mul(0xd6e8_feb8_6659_fd93));
        let mut rng = Rng::new(seed ^ (index as u64).wrapping_mul(0xa076_1d64_78bd_642f));
        let kernels = block
            .instructions
            .into_iter()
            .map(Kernel::from_instruction)
            .collect::<Vec<_>>();
        let mut last = HashMap::new();
        for (position, kernel) in kernels.iter().enumerate() {
            for value in &kernel.inputs {
                last.insert(*value, position);
            }
        }
        for value in terminal_values(&block.terminator) {
            last.insert(value, kernels.len());
        }
        let mut parameters = Vec::with_capacity(block.parameters.len());
        let mut initial_retire = Vec::new();
        for value in &block.parameters {
            parameters.push(homes.acquire(*value)?);
        }
        for value in block.parameters {
            if !last.contains_key(&value) {
                initial_retire.push(homes.retire(value)?);
            }
        }
        let mut instructions = Vec::with_capacity(kernels.len());
        let mut queue_capacity = [1usize; 2];
        for (position, kernel) in kernels.into_iter().enumerate() {
            let consume = queues(kernel.inputs.len(), &mut rng);
            let mut occupancy = [0usize; 2];
            let enqueue = kernel
                .inputs
                .iter()
                .zip(&consume)
                .map(|(value, &queue)| {
                    occupancy[queue.index()] += 1;
                    Ok(Enqueue {
                        queue,
                        source: homes.read(*value)?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            for q in 0..2 {
                queue_capacity[q] = queue_capacity[q].max(occupancy[q]);
            }
            let spill = kernel
                .output
                .map(|value| homes.acquire(value))
                .transpose()?
                .map(|destination| Spill {
                    queue: if rng.next() & 1 == 0 {
                        Queue::First
                    } else {
                        Queue::Second
                    },
                    destination,
                });
            let mut retire = Vec::new();
            let mut visited = HashSet::new();
            for value in &kernel.inputs {
                if last.get(value) == Some(&position) && visited.insert(*value) {
                    retire.push(homes.retire(*value)?);
                }
            }
            if let Some(value) = kernel.output {
                if !last.contains_key(&value) {
                    retire.push(homes.retire(value)?);
                }
            }
            instructions.push(QueueInstruction {
                kernel,
                enqueue,
                consume,
                spill,
                retire,
            });
        }
        let control = control(block.terminator, &mut homes)?;
        maximum_homes = maximum_homes.max(homes.count);
        for q in 0..2 {
            capacity[q] = capacity[q].max(queue_capacity[q]);
        }
        output.push(QueueBlock {
            parameters,
            initial_retire,
            instructions,
            control,
            source_line: block.source_line,
            region: block.region,
            homes: homes.count,
            queue_capacity,
        });
    }
    Ok(Plan {
        entry,
        blocks: output,
        regions,
        homes: maximum_homes,
        queue_capacity: capacity,
    })
}

struct Codes {
    control: [i64; 6],
    edge: [i64; 3],
}
fn write_edge(
    words: &mut Vec<i64>,
    edge: &Edge,
    codes: &Codes,
    gates: &[i64],
    regions: &[IterRegion],
) {
    let (kind, id) = match edge.target {
        Target::Block(id) => (codes.edge[0], id.0),
        Target::Continue(id) => (codes.edge[1], id.0),
        Target::Break(id) => (codes.edge[2], id.0),
    };
    words.extend([kind, id as i64 + 1, edge.arguments.len() as i64]);
    words.extend(edge.arguments.iter().map(|h| h.0 as i64));
    words.push(edge.unwind.len() as i64);
    words.extend(edge.unwind.iter().map(|id| id.0 as i64 + 1));
    let expected = match edge.target {
        Target::Block(id) => gates[id.0],
        Target::Continue(id) => gates[regions[id.0].body.0],
        Target::Break(id) => gates[regions[id.0].after.0],
    };
    words.push(expected);
}
fn write_control(
    words: &mut Vec<i64>,
    control: &Control,
    codes: &Codes,
    gates: &[i64],
    regions: &[IterRegion],
) {
    match control {
        Control::Jump(e) => {
            words.push(codes.control[0]);
            write_edge(words, e, codes, gates, regions);
        }
        Control::Branch {
            condition,
            truthy,
            falsy,
        } => {
            words.extend([codes.control[1], condition.0 as i64]);
            write_edge(words, truthy, codes, gates, regions);
            write_edge(words, falsy, codes, gates, regions);
        }
        Control::ReturnNone => words.push(codes.control[2]),
        Control::ReturnOne(h) => words.extend([codes.control[3], h.0 as i64]),
        Control::ReturnTuple(h) => words.extend([codes.control[4], h.0 as i64]),
        Control::Iterate {
            region,
            iterator,
            bindings,
            body,
            after,
        } => {
            words.extend([
                codes.control[5],
                region.0 as i64 + 1,
                iterator.0 as i64,
                bindings.0 as i64,
            ]);
            write_edge(words, body, codes, gates, regions);
            write_edge(words, after, codes, gates, regions);
        }
    }
}
fn validate(plan: &Plan) -> Result<usize, String> {
    if plan.blocks.is_empty() || plan.entry.0 >= plan.blocks.len() {
        return Err("Beryl entry is absent".into());
    }
    let home = |h: Home| h.0 > 0 && h.0 <= plan.homes;
    let edge = |e: &Edge| -> Result<(), String> {
        if e.arguments.iter().any(|h| !home(*h))
            || e.unwind.iter().any(|id| id.0 >= plan.regions.len())
        {
            return Err("Beryl edge operands are invalid".into());
        }
        match e.target {
            Target::Block(id)
                if id.0 >= plan.blocks.len()
                    || e.arguments.len() != plan.blocks[id.0].parameters.len() =>
            {
                Err("Beryl join arity differs".into())
            }
            Target::Continue(id) | Target::Break(id) if id.0 >= plan.regions.len() => {
                Err("Beryl loop target is absent".into())
            }
            _ => Ok(()),
        }
    };
    let mut depth = 1;
    for (id, r) in plan.regions.iter().enumerate() {
        if r.arity == 0
            || r.arity > 200
            || [r.entry, r.body, r.after]
                .iter()
                .any(|id| id.0 >= plan.blocks.len())
        {
            return Err("Beryl iterator bounds are invalid".into());
        }
        let mut parent = Some(RegionId(id));
        let mut seen = HashSet::new();
        let mut count = 1;
        while let Some(id) = parent {
            if id.0 >= plan.regions.len() || !seen.insert(id) {
                return Err("Beryl region ancestry is invalid".into());
            }
            parent = plan.regions[id.0].parent;
            count += 1;
        }
        depth = depth.max(count);
    }
    for b in &plan.blocks {
        if b.homes > plan.homes
            || b.parameters.len() > b.homes
            || b.queue_capacity
                .iter()
                .zip(plan.queue_capacity)
                .any(|(block, global)| *block > global)
            || b.region.is_some_and(|id| id.0 >= plan.regions.len())
            || b.parameters.iter().any(|h| !home(*h))
        {
            return Err("Beryl block admission is invalid".into());
        }
        for i in &b.instructions {
            if i.kernel.kind.shape()
                != (
                    i.enqueue.len(),
                    i.kernel.immediates.len(),
                    i.spill.is_some(),
                )
                || i.enqueue.len() != i.consume.len()
                || i.enqueue
                    .iter()
                    .zip(&i.consume)
                    .any(|(load, q)| load.queue != *q || !home(load.source))
                || i.spill.is_some_and(|s| !home(s.destination))
                || i.retire.iter().any(|h| !home(*h))
            {
                return Err("Beryl queue instruction is invalid".into());
            }
            for q in [Queue::First, Queue::Second] {
                if i.consume.iter().filter(|&&v| v == q).count() > plan.queue_capacity[q.index()] {
                    return Err("Beryl ring capacity is insufficient".into());
                }
            }
        }
        match &b.control {
            Control::Jump(e) => edge(e)?,
            Control::Branch {
                condition,
                truthy,
                falsy,
            } => {
                if !home(*condition) {
                    return Err("Beryl predicate is invalid".into());
                }
                edge(truthy)?;
                edge(falsy)?;
            }
            Control::ReturnOne(h) | Control::ReturnTuple(h) if !home(*h) => {
                return Err("Beryl return is invalid".into())
            }
            Control::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => {
                if region.0 >= plan.regions.len() || !home(*iterator) || !home(*bindings) {
                    return Err("Beryl iterator operands are invalid".into());
                }
                edge(body)?;
                edge(after)?;
                if !matches!(body.target, Target::Block(_))
                    || !matches!(after.target, Target::Block(_))
                {
                    return Err("Beryl iterator boundaries must be blocks".into());
                }
                if body.arguments.len() != after.arguments.len() + 1
                    || body.arguments[..after.arguments.len()] != after.arguments
                    || body.arguments.last() != Some(bindings)
                {
                    return Err("Beryl iterator carry layout differs".into());
                }
            }
            _ => {}
        }
    }
    Ok(depth)
}

/// Each semantic kernel consumes FIFO heads. Spill addresses and queue choices
/// are sealed operands; a shared primitive emitter supplies no runtime ISA.

pub(super) fn render(plan: &Plan, seed: u64) -> Result<String, String> {
    render_configured(plan, seed, &super::RenderPolicy::default())
}
pub(super) fn render_configured(
    plan: &Plan,
    seed: u64,
    policy: &super::RenderPolicy,
) -> Result<String, String> {
    let (driver, mut packets) = render_family(&[(plan, seed)], seed, policy)?;
    Ok(format!("({driver})({})", packets.remove(0)))
}
pub(super) fn render_family(
    plans: &[(&Plan, u64)],
    family_seed: u64,
    policy: &super::RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    policy.validate()?;
    if plans.is_empty() {
        return Err("empty Beryl family".into());
    }
    let mut rng = Rng::new(family_seed ^ 0x4245_5259_4c51_5545);
    let mut used = HashSet::new();
    let mut choose = || loop {
        let value = (rng.next() % 900_000_000 + 1000) as i64;
        if used.insert(value) {
            break value;
        }
    };
    let codes = Codes {
        control: std::array::from_fn(|_| choose()),
        edge: std::array::from_fn(|_| choose()),
    };
    let mut handlers = Vec::new();
    for (plan, _) in plans {
        validate(plan)?;
        for block in &plan.blocks {
            for instruction in &block.instructions {
                if !handlers
                    .iter()
                    .any(|(kind, _)| *kind == instruction.kernel.kind)
                {
                    handlers.push((instruction.kernel.kind, choose()));
                }
            }
        }
    }
    let decoys = (0..policy.decoy_block_count)
        .map(|_| choose())
        .collect::<Vec<_>>();
    let tags = std::array::from_fn::<_, 4, _>(|_| choose());
    let mut driver = String::new();
    let mut packets = Vec::with_capacity(plans.len());
    let has_terminal = plans.iter().any(|(plan,_)|terminal::eligible(plan));
    let has_general = plans.iter().any(|(plan,_)|!terminal::eligible(plan));
    for (index, (plan, seed)) in plans.iter().enumerate() {
        let seed = *seed ^ (index as u64 + 1).wrapping_mul(0xd6e8_feb8_6659_fd93);
        let (source, packet) = render_packet(
            plan,
            seed,
            family_seed,
            &codes,
            &handlers,
            &decoys,
            &tags,
            policy,
            index == 0,
            has_terminal,
            has_general,
        )?;
        if index == 0 {
            driver = source;
        }
        packets.push(packet);
    }
    Ok((driver, packets))
}
fn render_packet(
    plan: &Plan,
    seed: u64,
    family_seed: u64,
    codes: &Codes,
    handlers: &[(KernelKind, i64)],
    decoys: &[i64],
    tags: &[i64; 4],
    policy: &super::RenderPolicy,
    emit_driver: bool,
    has_terminal: bool,
    has_general: bool,
) -> Result<(String, String), String> {
    let depth = validate(plan)?;
    let names = NativeNames {
        input_bank: Some("I".into()),
        after_inputs: Some("release_inputs()".into()),
        ..Default::default()
    };
    let mut rng = Rng::new(seed ^ family_seed.rotate_left(17) ^ 0x4245_5259_4c50_414b);
    let mut gate_set = HashSet::new();
    let gates = (0..plan.blocks.len())
        .map(|_| loop {
            let value = (rng.next() % 900_000_000 + 1000) as i64;
            if gate_set.insert(value) {
                break value;
            }
        })
        .collect::<Vec<_>>();
    let mut records = Vec::new();
    let mut metadata = Vec::new();
    let mut operand_limit = plan.homes.max(1);

    for (block_index, block) in plan.blocks.iter().enumerate() {
        let mut entry = vec![
            block.source_line as i64,
            block.region.map_or(0, |id| id.0 as i64 + 1),
            block.parameters.len() as i64,
        ];
        entry.extend(block.parameters.iter().map(|h| h.0 as i64));
        entry.push(block.initial_retire.len() as i64);
        entry.extend(block.initial_retire.iter().map(|h| h.0 as i64));
        entry.push(gates[block_index]);
        records.push(entry);
        let entry_id = records.len();
        let first = records.len() + 1;
        for instruction in &block.instructions {
            operand_limit = operand_limit.max(instruction.enqueue.len());
            let code = handlers
                .iter()
                .find(|(kind, _)| *kind == instruction.kernel.kind)
                .ok_or("missing Beryl family kernel")?
                .1;
            let mut row = vec![
                code,
                instruction.kernel.source_line as i64,
                instruction.enqueue.len() as i64,
            ];
            for load in &instruction.enqueue {
                row.extend([load.queue.index() as i64 + 1, load.source.0 as i64]);
            }
            row.push(instruction.kernel.immediates.len() as i64);
            row.extend(&instruction.kernel.immediates);
            row.push(i64::from(instruction.spill.is_some()));
            if let Some(s) = instruction.spill {
                row.extend([s.queue.index() as i64 + 1, s.destination.0 as i64]);
            }
            row.push(instruction.retire.len() as i64);
            row.extend(instruction.retire.iter().map(|h| h.0 as i64));
            records.push(row);
        }
        let mut control = Vec::new();
        write_control(&mut control, &block.control, codes, &gates, &plan.regions);
        records.push(control);
        metadata.push(format!(
            "{{{entry_id},{first},{},{}}}",
            block.instructions.len(),
            records.len()
        ));
    }
    for code in decoys {
        records.push(vec![*code, 0, 0, 0, 0, 0]);
    }
    if terminal::eligible(plan) {
        let block=&plan.blocks[0];let instruction=&block.instructions[0];
        let spill=instruction.spill.unwrap();
        let code=handlers.iter().find(|(kind,_)|*kind==instruction.kernel.kind).unwrap().1;
        let route=(spill.queue.index() as i64+1)*16+spill.destination.0 as i64*4+1;
        let row=terminal::record(code,instruction.kernel.source_line,block.source_line,route,gates[0],&instruction.kernel.immediates)?;
        records=vec![row];
        for code in decoys {records.push(terminal::record(*code,0,0,0,gates[0],&[])?);}
        let mut order=(0..records.len()).collect::<Vec<_>>();rng.shuffle(&mut order);
        let entry=order.iter().position(|id|*id==0).unwrap()+1;
        records=order.into_iter().map(|id|records[id].clone()).collect();
        metadata=vec![format!("{{{entry},{entry},1,{entry}}}")];
    }
    let sealed = super::record::packet_configured(
        &records,
        seed ^ family_seed.rotate_left(17) ^ 0x4245_5259_4c52_4543,
        policy.intense_structure,
    )?;
    let arities = plan
        .regions
        .iter()
        .map(|r| r.arity.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let packet = format!(
        "{{{sealed},{{{}}},{{{arities}}},{},{},{operand_limit},{depth},{},{},{},{},{}}}",
        metadata.join(","),
        plan.entry.0 + 1,
        plan.homes.max(1),
        rng.next() % 1_000_000,
        rng.next() % 997 + 1,
        plan.queue_capacity[0].max(1),
        plan.queue_capacity[1].max(1),
        terminal::eligible(plan)
    );
    if !emit_driver {
        return Ok((String::new(), packet));
    }

    let mut lane_sources = vec![Vec::<(i64, String)>::new(); policy.dispatch_lanes as usize];
    for (kind, code) in handlers {
        let (inputs, immediates, produces) = kind.shape();
        let mut body = String::new();

        writeln!(body,"if size~={inputs} or R[immediates]~={immediates} or has~={} then __cv_F('BERYL_RECORD',0) end",usize::from(produces)).unwrap();
        let values = (1..=inputs).map(|i| format!("O[{i}]")).collect::<Vec<_>>();
        let immediate = (1..=immediates)
            .map(|i| format!("R[immediates+{i}]"))
            .collect::<Vec<_>>();
        body.push_str("local result\n");
        body.push_str(&native::emit(
            kind,
            &values,
            &immediate,
            produces.then_some("result"),
            &names,
        )?);
        if produces {
            body.push_str("put(outputQueue,result) if E[outputHome]==epoch then __cv_F('BERYL_LIFETIME',0) end store(outputHome,take(outputQueue))\n");
        }

        lane_sources[*code as usize % policy.dispatch_lanes as usize].push((*code, body));
    }
    for code in decoys {
        let body = if policy.poison_decoys {
            "clear(R) __cv_F('BERYL_POISON',0)\n".to_owned()
        } else {
            "decoyWitness=(decoyWitness*193+R[2]+1)%16777213 clear(R) __cv_F('BERYL_DECOY',0)\n"
                .to_owned()
        };
        lane_sources[*code as usize % policy.dispatch_lanes as usize].push((*code, body));
    }
    let mut operations = String::new();
    for (lane, entries) in lane_sources.iter().enumerate() {
        if policy.dispatch_lanes > 1 {
            writeln!(
                operations,
                "{} R[1]%{}=={lane} then",
                if lane == 0 { "if" } else { "elseif" },
                policy.dispatch_lanes
            )
            .unwrap();
        }
        for (index, (code, body)) in entries.iter().enumerate() {
            writeln!(
                operations,
                "{} R[1]=={code} then",
                if index == 0 { "if" } else { "elseif" }
            )
            .unwrap();
            operations.push_str(body);
        }
        if entries.is_empty() {
            operations.push_str("clear(R) __cv_F('BERYL_RECORD',0)\n");
        } else {
            operations.push_str("else clear(R) __cv_F('BERYL_RECORD',0) end\n");
        }
    }
    if policy.dispatch_lanes > 1 {
        operations.push_str("else clear(R) __cv_F('BERYL_LANE',0) end\n");
    }
    let decoder = super::record::factory(super::record::Layout::Columns);
    let mut out=format!("(function() local make_reader={decoder}\nreturn function(packet)\nlocal fetch=make_reader(packet[1]) local B,G,entry,capacity,operandLimit,depthLimit,saltBias,rotation=packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9] local terminal=packet[12] local invocation=0 local spare\nlocal queueFirstCapacity,queueSecondCapacity=packet[10],packet[11]\nreturn function(ctx)\n");
    if has_terminal {out=out.replacen("return function(packet)","local function clear_terminal(row) local size=row.n or 0 local prefix=#row if prefix>size then size=prefix end for i=1,size do row[i]=nil end row.n=0 end\nreturn function(packet)",1);}
    out.push_str(&native::bindings(&names));
    let replacements = [
        ("__TERMINAL__",if has_terminal {terminal::emit(handlers,decoys,policy)?} else {String::new()}),
        ("__CAPACITY__", "capacity".to_owned()),
        ("__HOMES__", "capacity".to_owned()),
        ("__OPERANDS__", "operandLimit".to_owned()),
        (
            "__IMMEDIATES__",
            crate::onyx_vm::language::RecipeCode::MAX_IMMEDIATES.to_string(),
        ),
        ("__REGIONS__", "#G".to_owned()),
        ("__ENTRY__", "entry".to_owned()),
        ("__DEPTH__", "depthLimit".to_owned()),
        ("__Q1__", "queueFirstCapacity".to_owned()),
        ("__Q2__", "queueSecondCapacity".to_owned()),
        ("__SALT__", "saltBias".to_owned()),
        ("__ROTATE__", "rotation".to_owned()),
        ("__STATE__", policy.state_chaining.to_string()),
        ("__RET__", tags[0].to_string()),
        ("__ESC__", tags[1].to_string()),
        ("__CONT__", tags[2].to_string()),
        ("__BRK__", tags[3].to_string()),
        ("__JUMP__", codes.control[0].to_string()),
        ("__BRANCH__", codes.control[1].to_string()),
        ("__RETURN_NONE__", codes.control[2].to_string()),
        ("__RETURN_ONE__", codes.control[3].to_string()),
        ("__RETURN_TUPLE__", codes.control[4].to_string()),
        ("__ITERATE__", codes.control[5].to_string()),
        ("__BLOCK_EDGE__", codes.edge[0].to_string()),
        ("__CONTINUE_EDGE__", codes.edge[1].to_string()),
        ("__BREAK_EDGE__", codes.edge[2].to_string()),
        ("__HANDLERS__", operations),
    ];
    let mut body = if has_general {RUNTIME.to_owned()} else {
        let (prefix,_)=RUNTIME.split_once("local function clear(row)").expect("Beryl general template boundary");
        format!("{prefix}__cv_F('BERYL_CONTROL',0)\nend end end)()\n")
    };
    for (key, value) in replacements {
        body = body.replace(key, &value);
    }
    out.push_str(&body);
    Ok((out, packet))
}

const RUNTIME: &str = r#"
invocation=invocation+1 local capacity=__HOMES__ local bias=(invocation*__ROTATE__+__SALT__)%capacity
__TERMINAL__
local function address(home) if __cv_T(home)~='number' or home%1~=0 or home<1 or home>capacity then __cv_F('BERYL_HOME',0) end return (home+bias-1)%capacity+1 end
local function clear(row) for i=1,row.n or 0 do row[i]=nil end row.n=0 end
local function count(row,index,max) local n=row[index] if __cv_T(n)~='number' or n%1~=0 or n<0 or n>max then __cv_F('BERYL_RECORD',0) end return n end
local function edge_end(row,e) local n=count(row,e+2,__OPERANDS__) local tail=e+3+n return tail+count(row,tail,__REGIONS__)+2 end
local banks={} __cv_O(banks)
for i=1,__DEPTH__ do local bank={{},{},{},{},{},#G>0 and {} or false,operandLimit>32 and {} or false,{},{},{},{},false,0} __cv_O(bank)
 -- Omitted banks retain own's pre/post checks without registering a non-table.
 for j=1,11 do if bank[j] then __cv_O(bank[j]) elseif __cv_G() then if __cv_G() then end end end
 local first={__cv_O({}),1,1,0,__Q1__} local second={__cv_O({}),1,1,0,__Q2__} __cv_O(first) __cv_O(second)
 if not __cv_G() then return __cv_STOP end
 first[2]=(invocation*17)%first[5]+1 first[3]=first[2] second[2]=(invocation*31)%second[5]+1 second[3]=second[2]
 bank[14]=first bank[15]=second banks[i]=bank end
local decoyWitness=(invocation*257+saltBias)%16777213
local offset=(invocation*196613)%2147483647 local RET,ESC,CONT,BRK=(__RET__+offset)%2147483647,(__ESC__+offset)%2147483647,(__CONT__+offset)%2147483647,(__BRK__+offset)%2147483647
local run
run=function(pc,active,depth,argumentCount)
 local bank=banks[depth] if not bank then __cv_F('BERYL_CONTROL',0) end
 local H,E,mark,used,A,X,I,O,R,C,J=bank[1],bank[2],bank[3],bank[4],bank[5],bank[6],bank[7],bank[8],bank[9],bank[10],bank[11]
 local first,second=bank[14],bank[15] local usedCount=#used local epoch local firstEntry=true
 local function queue(id) if id==1 then return first elseif id==2 then return second else __cv_F('BERYL_QUEUE',0) end end
 local function put(q,value) if q[4]>=q[5] then __cv_F('BERYL_OVERFLOW',0) end q[1][q[3]]=value q[3]=q[3]%q[5]+1 q[4]=q[4]+1 end
 local function take(q) if q[4]<1 then __cv_F('BERYL_UNDERFLOW',0) end local value=q[1][q[2]] q[1][q[2]]=nil q[2]=q[2]%q[5]+1 q[4]=q[4]-1 return value end
 local function read(home) local at=address(home) if E[at]~=epoch then __cv_F('BERYL_LIFETIME',0) end return H[at] end
 local function store(at,value) H[at]=value E[at]=epoch if mark[at]~=epoch then usedCount=usedCount+1 used[usedCount]=at mark[at]=epoch end end
 local deadAt,dead,has,outputQueue,outputHome,unusedOutput
 local function release_inputs() for i=1,dead do local at=address(R[deadAt+i])
  if has==1 and at==outputHome then unusedOutput=true else if E[at]~=epoch then __cv_F('BERYL_LIFETIME',0) end H[at]=nil E[at]=nil end
 end clear(R) end
 local function transfer(row,e,output,special,binding) local n=count(row,e+2,__OPERANDS__) for i=1,n do local home=row[e+2+i] if home==special then output[i]=binding else output[i]=read(home) end end return n end
 local ready
 local function owns(target) local block=B[target] if not block then __cv_F('BERYL_CONTROL',0) end if not fetch(ctx,block[1],J,bank[13]) then return false end local yes=J[2]==active if yes then ready=true else clear(J) end return yes end
 while true do
  if not __cv_G() then return __cv_STOP end local block=B[pc] if not block then __cv_F('BERYL_CONTROL',0) end
  if first[4]~=0 or second[4]~=0 then __cv_F('BERYL_JOIN_QUEUE',0) end
  for i=1,usedCount do local at=used[i] H[at]=nil E[at]=nil used[i]=nil end usedCount=0
  bank[13]=bank[13]+65537 if bank[13]>1000000000000 then bank[13]=65537 for i=1,capacity do mark[i]=nil end end epoch=bank[13]
  if ready then ready=false R,J=J,R
  elseif not fetch(ctx,block[1],R,__STATE__ and epoch or 0) then return __cv_STOP end
  local expected=A.challenge A.challenge=nil local challenge=R[R.n]
  if __STATE__ then if expected==nil then if not(firstEntry and active==0 and depth==1 and pc==entry) then __cv_F('BERYL_FLOW',0) end elseif expected~=challenge then __cv_F('BERYL_FLOW',0) end end firstEntry=false
  local line=R[1] if R[2]~=active then __cv_F('BERYL_CONTROL',0) end local parameters=count(R,3,capacity)
  if argumentCount~=parameters then __cv_F('BERYL_CONTROL',0) end
  for i=1,parameters do local at=address(R[3+i]) if E[at]==epoch then __cv_F('BERYL_LIFETIME',0) end store(at,A[i]) A[i]=nil end
  local initialAt=4+parameters local initialDead=count(R,initialAt,capacity) if R.n~=initialAt+initialDead+1 then __cv_F('BERYL_RECORD',0) end
  for i=1,initialDead do local at=address(R[initialAt+i]) H[at]=nil E[at]=nil end clear(R)
  for step=1,block[3] do
   if not fetch(ctx,block[2]+step-1,R,__STATE__ and (epoch+step) or 0) then return __cv_STOP end ctx.line=R[2]
   local size=count(R,3,__OPERANDS__) local immediates=4+size*2 local immediateCount=count(R,immediates,__IMMEDIATES__) local destination=immediates+immediateCount+1 has=count(R,destination,1)
   deadAt=destination+1+has*2 dead=count(R,deadAt,capacity) if R.n~=deadAt+dead then __cv_F('BERYL_RECORD',0) end
   unusedOutput=false outputQueue=nil outputHome=nil if has==1 then outputQueue=queue(R[destination+1]) outputHome=address(R[destination+2]) end
   for i=1,size do local at=4+(i-1)*2 put(queue(R[at]),read(R[at+1])) end
   for i=1,size do O[i]=take(queue(R[4+(i-1)*2])) end
   if first[4]~=0 or second[4]~=0 then __cv_F('BERYL_QUEUE',0) end
__HANDLERS__
   for i=1,size do O[i]=nil end
   if unusedOutput then H[outputHome]=nil E[outputHome]=nil end
   if first[4]~=0 or second[4]~=0 then __cv_F('BERYL_QUEUE',0) end clear(R)
  end
  if not __cv_G() then return __cv_STOP end ctx.line=line
  if not fetch(ctx,block[4],C,__STATE__ and (epoch+block[3]+1) or 0) then return __cv_STOP end local kind=C[1] local e
  if kind==__JUMP__ then e=2
  elseif kind==__BRANCH__ then put(first,read(C[2])) if take(first) then e=3 else e=edge_end(C,3) end
  elseif kind==__RETURN_NONE__ then clear(C) return RET,nil,__cv_P(),0
  elseif kind==__RETURN_ONE__ then put(first,read(C[2])) local value=take(first) clear(C) local scalar=ctx.one
   if scalar then local result,mode=scalar(value) if mode~=scalar then mode=false end return RET,nil,result,mode end
   return RET,nil,__cv_P(value),0
  elseif kind==__RETURN_TUPLE__ then put(first,read(C[2])) local result=take(first) clear(C) return RET,nil,result,0
  elseif kind==__ITERATE__ then
   local region=C[2] local arity=G[region] if not arity or not ctx.iterate[arity] then __cv_F('BERYL_CONTROL',0) end
   local body=5 local after=edge_end(C,body) local exitCount=transfer(C,after,X) put(first,read(C[3])) local iterator=take(first)
   local bodyTarget,afterTarget,bodyCount=C[body+1],C[after+1],count(C,body+2,__OPERANDS__) local bodyGate,afterGate=C[edge_end(C,body)-1],C[edge_end(C,after)-1] if bodyCount~=exitCount+1 then __cv_F('BERYL_CONTROL',0) end clear(C)
   local k,target,values,n=ctx.iterate[arity](iterator,line,function(...)
    if not __cv_G() then return __cv_STOP end local binding=__cv_P(...) if not __cv_G() then return __cv_STOP end
    local child=banks[depth+1] if not child then __cv_F('BERYL_CONTROL',0) end
    for i=1,exitCount do child[5][i]=X[i] end child[5][bodyCount]=binding child[5].challenge=bodyGate local k,t,v,n=run(bodyTarget,region,depth+1,bodyCount)
    if k==CONT and t==region then if __STATE__ and v.challenge~=bodyGate then __cv_F('BERYL_FLOW',0) end if n~=exitCount then __cv_F('BERYL_CONTROL',0) end for i=1,n do X[i]=v[i] end return nil end return k,t,v,n end)
   if not __cv_G() or k==__cv_STOP then return __cv_STOP end
   if k==nil then for i=1,exitCount do A[i]=X[i] X[i]=nil end argumentCount=exitCount A.challenge=afterGate pc=afterTarget
   elseif k==BRK and target==region then if __STATE__ and values.challenge~=afterGate then __cv_F('BERYL_FLOW',0) end A.challenge=values.challenge for i=1,n do A[i]=values[i] end argumentCount=n pc=afterTarget
   elseif k==ESC and owns(target) then A.challenge=values.challenge for i=1,n do A[i]=values[i] end argumentCount=n pc=target
   else clear(C) return k,target,values,n end
  else __cv_F('BERYL_CONTROL',0) end
  if e then argumentCount=transfer(C,e,A) local target,edgeKind=C[e+1],C[e] A.challenge=C[edge_end(C,e)-1] clear(C)
   if edgeKind==__CONTINUE_EDGE__ then return CONT,target,A,argumentCount
   elseif edgeKind==__BREAK_EDGE__ then return BRK,target,A,argumentCount
   elseif edgeKind~=__BLOCK_EDGE__ then __cv_F('BERYL_CONTROL',0)
   elseif owns(target) then pc=target else clear(C) return ESC,target,A,argumentCount end end clear(C)
 end
end
local kind,_,result,mode=run(__ENTRY__,0,1,0)
if kind==__cv_STOP or not __cv_G() then return __cv_STOP end
if kind~=RET then __cv_F('BERYL_CONTROL',0) end
if mode==false then __cv_F('BERYL_CONTROL',0) end
-- Malformed helper modes remain false across legacy zero normalization.
if mode==0 then mode=nil end
if mode~=nil then
 if ctx.one and mode==ctx.one then return result,mode end
 __cv_F('BERYL_CONTROL',0)
end
if __cv_T(result)~='table' or __cv_T(result.n)~='number' then __cv_F('BERYL_CONTROL',0) end
return result
end end end)()
"#;

#[cfg(test)]
#[path = "beryl/tests.rs"]
mod semantic_tests;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dual_fifo_schedule_preserves_input_sequence_and_balances_capacity() {
        for count in [0, 1, 2, 3, 7, 31, 200] {
            let schedule = queues(count, &mut Rng::new(73));
            let mut q = [
                std::collections::VecDeque::new(),
                std::collections::VecDeque::new(),
            ];
            for (i, queue) in schedule.iter().enumerate() {
                q[queue.index()].push_back(i);
            }
            assert!(q[0].len().abs_diff(q[1].len()) <= 1);
            let replay = schedule
                .iter()
                .map(|queue| q[queue.index()].pop_front().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(replay, (0..count).collect::<Vec<_>>());
            assert!(q.iter().all(|q| q.is_empty()));
        }
    }
    #[test]
    fn live_spill_homes_never_alias_and_retired_homes_are_reused() {
        let mut h = Homes::new(8);
        let a = h.acquire(ValueId(0)).unwrap();
        let b = h.acquire(ValueId(1)).unwrap();
        assert_ne!(a, b);
        h.retire(ValueId(0)).unwrap();
        assert_eq!(h.acquire(ValueId(2)).unwrap(), a);
        assert_eq!(h.read(ValueId(1)).unwrap(), b);
        assert!(h.read(ValueId(0)).is_err());
        assert!(h.acquire(ValueId(2)).is_err());
    }
}
