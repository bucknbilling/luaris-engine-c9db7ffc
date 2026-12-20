//! Spinel uses leased memory capabilities and memory-to-memory instructions.
//! A recycled address gets a new generation; operand permissions never grant
//! access to another live value, even when that value reuses the same address.
use super::native::{self, Kernel, KernelKind, NativeNames};
use crate::onyx_vm::language::{
    self, BlockId, Graph, IterRegion, RegionId, ReturnValues, Target, Terminator, ValueId,
};
use crate::rng::Rng;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
mod terminal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Permission {
    Read = 1,
    Write = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Capability {
    pub address: usize,
    pub generation: u32,
    pub permission: Permission,
}
impl Capability {
    fn reading(self) -> Self {
        Self {
            permission: Permission::Read,
            ..self
        }
    }
    fn writing(self) -> Self {
        Self {
            permission: Permission::Write,
            ..self
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct MemoryInstruction {
    pub kernel: Kernel,
    pub sources: Vec<Capability>,
    pub destination: Option<Capability>,
    pub retire: Vec<Capability>,
}
#[derive(Clone, Debug)]
pub(super) struct Edge {
    pub target: Target,
    pub arguments: Vec<Capability>,
    pub unwind: Vec<RegionId>,
}
#[derive(Clone, Debug)]
pub(super) enum Control {
    Jump(Edge),
    Branch {
        condition: Capability,
        truthy: Edge,
        falsy: Edge,
    },
    ReturnNone,
    ReturnOne(Capability),
    ReturnTuple(Capability),
    Iterate {
        region: RegionId,
        iterator: Capability,
        bindings: Capability,
        body: Edge,
        after: Edge,
    },
}
#[derive(Clone, Debug)]
pub(super) struct MemoryBlock {
    pub parameters: Vec<Capability>,
    pub initial_retire: Vec<Capability>,
    pub instructions: Vec<MemoryInstruction>,
    pub control: Control,
    pub source_line: usize,
    pub region: Option<RegionId>,
    pub capacity: usize,
}
#[derive(Clone, Debug)]
pub(super) struct Plan {
    pub entry: BlockId,
    pub blocks: Vec<MemoryBlock>,
    pub regions: Vec<IterRegion>,
    pub capacity: usize,
}

struct Allocator {
    live: HashMap<ValueId, Capability>,
    free: Vec<usize>,
    generations: Vec<u32>,
    rng: Rng,
}
impl Allocator {
    fn new(seed: u64) -> Self {
        Self {
            live: HashMap::new(),
            free: Vec::new(),
            generations: Vec::new(),
            rng: Rng::new(seed),
        }
    }
    fn acquire(&mut self, value: ValueId) -> Result<Capability, String> {
        if self.live.contains_key(&value) {
            return Err("Spinel value is defined twice".into());
        }
        let address = if self.free.is_empty() {
            self.generations.push(0);
            self.generations.len()
        } else {
            let index = (self.rng.next() % self.free.len() as u64) as usize;
            self.free.swap_remove(index)
        };
        let generation = self.generations[address - 1]
            .checked_add(1)
            .ok_or("Spinel lease generation overflow")?;
        self.generations[address - 1] = generation;
        let cap = Capability {
            address,
            generation,
            permission: Permission::Read,
        };
        self.live.insert(value, cap);
        Ok(cap)
    }
    fn read(&self, value: ValueId) -> Result<Capability, String> {
        self.live
            .get(&value)
            .copied()
            .map(Capability::reading)
            .ok_or_else(|| format!("Spinel reads unbound value {}", value.0))
    }
    fn retire(&mut self, value: ValueId) -> Result<Capability, String> {
        let cap = self
            .live
            .remove(&value)
            .ok_or("Spinel value was already retired")?;
        self.free.push(cap.address);
        Ok(cap)
    }
}

fn terminal_values(control: &Terminator) -> Vec<ValueId> {
    let mut values = Vec::new();
    let mut edge = |edge: &language::Edge| values.extend_from_slice(&edge.arguments);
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

fn edge(edge: language::Edge, allocator: &Allocator) -> Result<Edge, String> {
    Ok(Edge {
        target: edge.target,
        arguments: edge
            .arguments
            .into_iter()
            .map(|v| allocator.read(v))
            .collect::<Result<_, _>>()?,
        unwind: edge.unwind,
    })
}
fn control(control: Terminator, allocator: &mut Allocator) -> Result<Control, String> {
    Ok(match control {
        Terminator::Jump(e) => Control::Jump(edge(e, allocator)?),
        Terminator::Branch {
            condition,
            truthy,
            falsy,
        } => Control::Branch {
            condition: allocator.read(condition)?,
            truthy: edge(truthy, allocator)?,
            falsy: edge(falsy, allocator)?,
        },
        Terminator::Return(ReturnValues::None) => Control::ReturnNone,
        Terminator::Return(ReturnValues::One(v)) => Control::ReturnOne(allocator.read(v)?),
        Terminator::Return(ReturnValues::Tuple(t)) => Control::ReturnTuple(allocator.read(t.0)?),
        Terminator::Iterate {
            region,
            iterator,
            bindings,
            body,
            after,
        } => {
            let iterator = allocator.read(iterator.0)?;
            let bindings = allocator.acquire(bindings)?.writing();
            Control::Iterate {
                region,
                iterator,
                bindings,
                body: edge(body, allocator)?,
                after: edge(after, allocator)?,
            }
        }
    })
}

/// Consume language values into address/generation operands. The language CFG
/// never survives as the runtime's instruction tape or addressing scheme.
pub(super) fn lower(graph: Graph, seed: u64) -> Result<Plan, String> {
    let Graph {
        entry,
        blocks,
        regions,
        ..
    } = graph;
    let mut output = Vec::with_capacity(blocks.len());
    let mut capacity = 0;
    for (index, block) in blocks.into_iter().enumerate() {
        let mut allocator =
            Allocator::new(seed ^ (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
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
            parameters.push(allocator.acquire(*value)?.writing());
        }
        for value in block.parameters {
            if !last.contains_key(&value) {
                initial_retire.push(allocator.retire(value)?);
            }
        }
        let mut instructions = Vec::with_capacity(kernels.len());
        for (position, kernel) in kernels.into_iter().enumerate() {
            let sources = kernel
                .inputs
                .iter()
                .map(|v| allocator.read(*v))
                .collect::<Result<Vec<_>, _>>()?;
            // Allocate before retiring sources: granting a destination must
            // never invalidate an operand before its effect has committed.
            let destination = kernel
                .output
                .map(|v| allocator.acquire(v))
                .transpose()?
                .map(Capability::writing);
            let mut retire = Vec::new();
            let mut visited = HashSet::new();
            for value in &kernel.inputs {
                if last.get(value) == Some(&position) && visited.insert(*value) {
                    retire.push(allocator.retire(*value)?);
                }
            }
            if let Some(value) = kernel.output {
                if !last.contains_key(&value) {
                    retire.push(allocator.retire(value)?);
                }
            }
            instructions.push(MemoryInstruction {
                kernel,
                sources,
                destination,
                retire,
            });
        }
        let control = control(block.terminator, &mut allocator)?;
        let size = allocator.generations.len();
        capacity = capacity.max(size);
        output.push(MemoryBlock {
            parameters,
            initial_retire,
            instructions,
            control,
            source_line: block.source_line,
            region: block.region,
            capacity: size,
        });
    }
    Ok(Plan {
        entry,
        blocks: output,
        regions,
        capacity,
    })
}

struct Codes {
    control: [i64; 6],
    edge: [i64; 3],
}
fn cap(words: &mut Vec<i64>, capability: Capability) {
    // Generation precedes the address; read/write rights are encoded per use.
    words.extend([
        capability.generation as i64,
        capability.address as i64,
        capability.permission as i64,
    ]);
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
    for value in &edge.arguments {
        cap(words, *value);
    }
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
        Control::Jump(edge) => {
            words.push(codes.control[0]);
            write_edge(words, edge, codes, gates, regions);
        }
        Control::Branch {
            condition,
            truthy,
            falsy,
        } => {
            words.push(codes.control[1]);
            cap(words, *condition);
            write_edge(words, truthy, codes, gates, regions);
            write_edge(words, falsy, codes, gates, regions);
        }
        Control::ReturnNone => words.push(codes.control[2]),
        Control::ReturnOne(value) => {
            words.push(codes.control[3]);
            cap(words, *value);
        }
        Control::ReturnTuple(value) => {
            words.push(codes.control[4]);
            cap(words, *value);
        }
        Control::Iterate {
            region,
            iterator,
            bindings,
            body,
            after,
        } => {
            words.extend([codes.control[5], region.0 as i64 + 1]);
            cap(words, *iterator);
            cap(words, *bindings);
            write_edge(words, body, codes, gates, regions);
            write_edge(words, after, codes, gates, regions);
        }
    }
}

fn validate(plan: &Plan) -> Result<usize, String> {
    if plan.blocks.is_empty() || plan.entry.0 >= plan.blocks.len() {
        return Err("Spinel has no valid entry block".into());
    }
    let valid_cap = |c: Capability, permission: Permission| {
        c.address > 0
            && c.address <= plan.capacity
            && c.generation > 0
            && c.permission == permission
    };
    let valid_edge = |edge: &Edge| -> Result<(), String> {
        if edge
            .arguments
            .iter()
            .any(|c| !valid_cap(*c, Permission::Read))
        {
            return Err("Spinel control operand lacks read capability".into());
        }
        if edge.unwind.iter().any(|id| id.0 >= plan.regions.len()) {
            return Err("Spinel unwind region is absent".into());
        }
        match edge.target {
            Target::Block(id)
                if id.0 >= plan.blocks.len()
                    || edge.arguments.len() != plan.blocks[id.0].parameters.len() =>
            {
                Err("Spinel block join arity differs".into())
            }
            Target::Continue(id) | Target::Break(id) if id.0 >= plan.regions.len() => {
                Err("Spinel loop edge is absent".into())
            }
            _ => Ok(()),
        }
    };
    let mut depth = 1;
    for (id, region) in plan.regions.iter().enumerate() {
        if region.arity == 0
            || region.arity > 200
            || [region.entry, region.body, region.after]
                .iter()
                .any(|id| id.0 >= plan.blocks.len())
        {
            return Err("Spinel iterator bounds are invalid".into());
        }
        let mut parent = Some(RegionId(id));
        let mut seen = HashSet::new();
        let mut count = 1;
        while let Some(id) = parent {
            if id.0 >= plan.regions.len() || !seen.insert(id) {
                return Err("Spinel region ancestry is invalid".into());
            }
            parent = plan.regions[id.0].parent;
            count += 1;
        }
        depth = depth.max(count);
    }
    for block in &plan.blocks {
        if block.capacity > plan.capacity
            || block.parameters.len() > block.capacity
            || block.region.is_some_and(|id| id.0 >= plan.regions.len())
            || block
                .parameters
                .iter()
                .any(|c| !valid_cap(*c, Permission::Write))
        {
            return Err("Spinel block admission is invalid".into());
        }
        for instruction in &block.instructions {
            if instruction.kernel.kind.shape()
                != (
                    instruction.sources.len(),
                    instruction.kernel.immediates.len(),
                    instruction.destination.is_some(),
                )
                || instruction
                    .sources
                    .iter()
                    .any(|c| !valid_cap(*c, Permission::Read))
                || instruction
                    .destination
                    .is_some_and(|c| !valid_cap(c, Permission::Write))
                || instruction
                    .retire
                    .iter()
                    .any(|c| !valid_cap(*c, Permission::Read))
            {
                return Err("Spinel memory instruction is invalid".into());
            }
        }
        match &block.control {
            Control::Jump(edge) => valid_edge(edge)?,
            Control::Branch {
                condition,
                truthy,
                falsy,
            } => {
                if !valid_cap(*condition, Permission::Read) {
                    return Err("Spinel predicate is invalid".into());
                }
                valid_edge(truthy)?;
                valid_edge(falsy)?;
            }
            Control::ReturnOne(c) | Control::ReturnTuple(c) if !valid_cap(*c, Permission::Read) => {
                return Err("Spinel return is invalid".into())
            }
            Control::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => {
                if region.0 >= plan.regions.len()
                    || !valid_cap(*iterator, Permission::Read)
                    || !valid_cap(*bindings, Permission::Write)
                {
                    return Err("Spinel iteration admission is invalid".into());
                }
                valid_edge(body)?;
                valid_edge(after)?;
                if !matches!(body.target, Target::Block(_))
                    || !matches!(after.target, Target::Block(_))
                {
                    return Err("Spinel iterator boundaries must be blocks".into());
                }
                if body.arguments.len() != after.arguments.len() + 1
                    || body.arguments[..after.arguments.len()] != after.arguments
                    || body.arguments.last() != Some(&bindings.reading())
                {
                    return Err("Spinel iterator carry layout differs".into());
                }
            }
            _ => {}
        }
    }
    Ok(depth)
}

/// The only shared execution component is compile-time primitive expansion.
/// Spinel's wire layout, capability leases and memory dispatcher are its own.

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
        return Err("empty Spinel family".into());
    }
    let mut rng = Rng::new(family_seed ^ 0x5350_494e_454c_4d32);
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
    let mut rng = Rng::new(seed ^ family_seed.rotate_left(17) ^ 0x5350_494e_454c_504b);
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
    let mut operand_limit = plan.capacity.max(1);

    for (block_index, block) in plan.blocks.iter().enumerate() {
        let mut entry = vec![
            block.source_line as i64,
            block.region.map_or(0, |id| id.0 as i64 + 1),
            block.parameters.len() as i64,
        ];
        for value in &block.parameters {
            cap(&mut entry, *value);
        }
        entry.push(block.initial_retire.len() as i64);
        for value in &block.initial_retire {
            cap(&mut entry, *value);
        }
        entry.push(gates[block_index]);
        records.push(entry);
        let entry_id = records.len();
        let first = records.len() + 1;
        for instruction in &block.instructions {
            operand_limit = operand_limit.max(instruction.sources.len());
            let code = handlers
                .iter()
                .find(|(kind, _)| *kind == instruction.kernel.kind)
                .ok_or("missing Spinel family kernel")?
                .1;
            let mut row = vec![
                code,
                instruction.kernel.source_line as i64,
                instruction.sources.len() as i64,
            ];
            for value in &instruction.sources {
                cap(&mut row, *value);
            }
            row.push(instruction.kernel.immediates.len() as i64);
            row.extend(&instruction.kernel.immediates);
            row.push(i64::from(instruction.destination.is_some()));
            if let Some(value) = instruction.destination {
                cap(&mut row, value);
            }
            row.push(instruction.retire.len() as i64);
            for value in &instruction.retire {
                cap(&mut row, *value);
            }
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
        let block=&plan.blocks[0]; let instruction=&block.instructions[0];
        let destination=instruction.destination.unwrap();
        let code=handlers.iter().find(|(kind,_)|*kind==instruction.kernel.kind).unwrap().1;
        let row=terminal::record(code,instruction.kernel.source_line,block.source_line,Some(destination),gates[0],&instruction.kernel.immediates)?;
        records=vec![row];
        for code in decoys {records.push(terminal::record(*code,0,0,None,gates[0],&[])?);}
        let mut order=(0..records.len()).collect::<Vec<_>>();rng.shuffle(&mut order);
        let entry=order.iter().position(|id|*id==0).unwrap()+1;
        records=order.into_iter().map(|id|records[id].clone()).collect();
        metadata=vec![format!("{{{entry},{entry},1,{entry}}}")];
    }
    let sealed = super::record::packet_configured(
        &records,
        seed ^ family_seed.rotate_left(17) ^ 0x5350_494e_454c_5244,
        policy.intense_structure,
    )?;
    let arities = plan
        .regions
        .iter()
        .map(|r| r.arity.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let packet = format!(
        "{{{sealed},{{{}}},{{{arities}}},{},{},{operand_limit},{depth},{},{},{}}}",
        metadata.join(","),
        plan.entry.0 + 1,
        plan.capacity.max(1),
        rng.next() % 1_000_000,
        rng.next() % 997 + 1,
        terminal::eligible(plan)
    );
    if !emit_driver {
        return Ok((String::new(), packet));
    }

    let mut lane_sources = vec![Vec::<(i64, String)>::new(); policy.dispatch_lanes as usize];
    for (kind, code) in handlers {
        let (inputs, immediates, produces) = kind.shape();
        let mut body = String::new();

        writeln!(body,"if R[3]~={inputs} or R[m]~={immediates} or R[h]~={} then __cv_F('SPINEL_PACKET',0) end",usize::from(produces)).unwrap();
        let values = (0..inputs)
            .map(|i| format!("read(R,{})", 4 + i * 3))
            .collect::<Vec<_>>();
        let immediate = (1..=immediates)
            .map(|i| format!("R[m+{i}]"))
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
            body.push_str("write_fields(outputGeneration,outputAddress,outputPermission,result)\n");
        }

        lane_sources[*code as usize % policy.dispatch_lanes as usize].push((*code, body));
    }
    for code in decoys {
        let body = if policy.poison_decoys {
            "clear(R) __cv_F('SPINEL_POISON',0)\n".to_owned()
        } else {
            "decoyWitness=(decoyWitness*193+R[2]+1)%16777213 clear(R) __cv_F('SPINEL_DECOY',0)\n"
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
            operations.push_str("clear(R) __cv_F('SPINEL_RECORD',0)\n");
        } else {
            operations.push_str("else clear(R) __cv_F('SPINEL_RECORD',0) end\n");
        }
    }
    if policy.dispatch_lanes > 1 {
        operations.push_str("else clear(R) __cv_F('SPINEL_LANE',0) end\n");
    }
    let decoder = super::record::factory(super::record::Layout::Rows);
    let mut out=format!("(function() local make_reader={decoder}\nreturn function(packet)\nlocal fetch=make_reader(packet[1]) local B,G,entry,capacity,operandLimit,depthLimit,saltBias,rotation=packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9] local terminal=packet[10] local invocation=0 local spare\nreturn function(ctx)\n");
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
        let (prefix,_)=RUNTIME.split_once("local banks={} __cv_O(banks)").expect("Spinel general template boundary");
        format!("{prefix}__cv_F('SPINEL_CONTROL',0)\nend end end)()\n")
    };
    // Only wide kernels access I; pooled handlers cover every family program.
    if !handlers.iter().any(|(kind,_)|kind.shape().0>32) {
        body=body.replace("local bank={{},{},{},{},{},{},{},{},{},{},{},0}",
            "local bank={{},{},{},{},{},false,{},{},{},{},{},0}");
    }
    for (key, value) in replacements {
        body = body.replace(key, &value);
    }
    out.push_str(&body);
    Ok((out, packet))
}

const RUNTIME: &str = r#"
invocation=invocation+1
local capacity=__CAPACITY__ local bias=(invocation*__ROTATE__+__SALT__)%capacity
__TERMINAL__
local function position(address) if __cv_T(address)~='number' or address%1~=0 or address<1 or address>capacity then __cv_F('SPINEL_CAPABILITY',0) end return (address+bias-1)%capacity+1 end
local banks={} __cv_O(banks)
for i=1,__DEPTH__ do local bank={{},{},{},{},{},{},{},{},{},{},{},0} __cv_O(bank) for j=1,11 do if bank[j] then __cv_O(bank[j]) elseif __cv_G() then if __cv_G() then end end end if not __cv_G() then return __cv_STOP end banks[i]=bank end
local decoyWitness=(invocation*257+saltBias)%16777213
local offset=(invocation*130363)%2147483647 local RET,ESC,CONT,BRK=(__RET__+offset)%2147483647,(__ESC__+offset)%2147483647,(__CONT__+offset)%2147483647,(__BRK__+offset)%2147483647
local function clear(row) for i=1,row.n or 0 do row[i]=nil end row.n=0 end
local function count(row,index,maximum) local n=row[index] if __cv_T(n)~='number' or n%1~=0 or n<0 or n>maximum then __cv_F('SPINEL_PACKET',0) end return n end
local function edge_end(row,e) local n=count(row,e+2,__OPERANDS__) local tail=e+3+3*n local unwind=count(row,tail,__REGIONS__) return tail+unwind+2 end
local run
run=function(pc,active,depth,argumentCount)
 local bank=banks[depth] if not bank then __cv_F('SPINEL_CONTROL',0) end
 local M,E,P,A,X,I,used,mark,R,C,J=bank[1],bank[2],bank[3],bank[4],bank[5],bank[6],bank[7],bank[8],bank[9],bank[10],bank[11]
 local usedCount=#used local epoch local firstEntry=true
 local function valid(row,index,right) local generation,address,permission=row[index],row[index+1],row[index+2] local slot=position(address)
  if __cv_T(generation)~='number' or generation%1~=0 or generation<1 or permission~=right or E[slot]~=generation+epoch or P[slot]~=3 then __cv_F('SPINEL_CAPABILITY',0) end return slot end
 local function read(row,index) return M[valid(row,index,1)] end
 local function grant(row,index) local generation,address,permission=row[index],row[index+1],row[index+2] local slot=position(address)
  if __cv_T(generation)~='number' or generation%1~=0 or generation<1 or permission~=2 or E[slot]~=nil then __cv_F('SPINEL_LIFETIME',0) end E[slot]=generation+epoch P[slot]=3
  if mark[slot]~=epoch then usedCount=usedCount+1 used[usedCount]=slot mark[slot]=epoch end end
 local function write(row,index,value) M[valid(row,index,2)]=value end
 local function write_fields(generation,address,permission,value) local slot=position(address) if permission~=2 or E[slot]~=generation+epoch or P[slot]~=3 then __cv_F('SPINEL_CAPABILITY',0) end M[slot]=value end
 local function retire(row,index) local slot=valid(row,index,1) M[slot]=nil E[slot]=nil P[slot]=nil end
 local deadAt,dead,has,outputGeneration,outputAddress,outputPermission,unusedOutput
 local function release_inputs()
  for i=1,dead do local at=deadAt+1+(i-1)*3
   if has==1 and R[at]==outputGeneration and R[at+1]==outputAddress then unusedOutput=true else retire(R,at) end
  end clear(R) end
 local function transfer(row,e,output,special,binding)
  local n=count(row,e+2,__OPERANDS__)
  for i=1,n do local at=e+3+(i-1)*3 if special and row[at]==row[special] and row[at+1]==row[special+1] then output[i]=binding else output[i]=read(row,at) end end return n end
 local ready
 local function owns(target)
  local metadata=B[target] if not metadata then __cv_F('SPINEL_CONTROL',0) end
  if not fetch(ctx,metadata[1],J,bank[12]) then return false end
  local yes=J[2]==active if yes then ready=true else clear(J) end return yes end
 while true do
  if not __cv_G() then return __cv_STOP end local block=B[pc] if not block then __cv_F('SPINEL_CONTROL',0) end
  for i=1,usedCount do local slot=used[i] M[slot]=nil E[slot]=nil P[slot]=nil used[i]=nil end usedCount=0
  bank[12]=bank[12]+104729 if bank[12]>1000000000000 then bank[12]=104729 for i=1,capacity do mark[i]=nil end end epoch=bank[12]
  if ready then ready=false R,J=J,R
  elseif not fetch(ctx,block[1],R,__STATE__ and epoch or 0) then return __cv_STOP end
  local expected=A.challenge A.challenge=nil local challenge=R[R.n]
  if __STATE__ then if expected==nil then if not(firstEntry and active==0 and depth==1 and pc==entry) then __cv_F('SPINEL_FLOW',0) end elseif expected~=challenge then __cv_F('SPINEL_FLOW',0) end end firstEntry=false
  local line=R[1] if R[2]~=active then __cv_F('SPINEL_CONTROL',0) end
  local parameters=count(R,3,capacity) if argumentCount~=parameters then __cv_F('SPINEL_CONTROL',0) end
  for i=1,parameters do local at=4+(i-1)*3 grant(R,at) write(R,at,A[i]) A[i]=nil end
  local initialAt=4+parameters*3 local initialDead=count(R,initialAt,capacity) if R.n~=initialAt+initialDead*3+1 then __cv_F('SPINEL_PACKET',0) end
  for i=1,initialDead do retire(R,initialAt+1+(i-1)*3) end clear(R)
  for step=1,block[3] do
   if not fetch(ctx,block[2]+step-1,R,__STATE__ and (epoch+step) or 0) then return __cv_STOP end
   ctx.line=R[2] local size=count(R,3,__OPERANDS__) local m=4+size*3 local immediates=count(R,m,__IMMEDIATES__) local h=m+1+immediates has=count(R,h,1)
   deadAt=h+1+has*3 dead=count(R,deadAt,capacity) if R.n~=deadAt+dead*3 then __cv_F('SPINEL_PACKET',0) end
   unusedOutput=false outputGeneration=nil outputAddress=nil outputPermission=nil
   if has==1 then grant(R,h+1) outputGeneration=R[h+1] outputAddress=R[h+2] outputPermission=R[h+3] end
__HANDLERS__
   if unusedOutput then local slot=position(outputAddress) M[slot]=nil E[slot]=nil P[slot]=nil end
  end
  if not __cv_G() then return __cv_STOP end ctx.line=line
  if not fetch(ctx,block[4],C,__STATE__ and (epoch+block[3]+1) or 0) then return __cv_STOP end
  local kind=C[1] local e
  if kind==__JUMP__ then e=2
  elseif kind==__BRANCH__ then if read(C,2) then e=5 else e=edge_end(C,5) end
  elseif kind==__RETURN_NONE__ then clear(C) return RET,nil,__cv_P(),0
  elseif kind==__RETURN_ONE__ then local value=read(C,2) clear(C) local scalar=ctx.one
   if scalar then local result,mode=scalar(value) if mode~=scalar then mode=false end return RET,nil,result,mode end
   return RET,nil,__cv_P(value),0
  elseif kind==__RETURN_TUPLE__ then local result=read(C,2) clear(C) return RET,nil,result,0
  elseif kind==__ITERATE__ then
   local region=C[2] local arity=G[region] if not arity or not ctx.iterate[arity] then __cv_F('SPINEL_CONTROL',0) end
   local body=9 local after=edge_end(C,body) local exitCount=transfer(C,after,X) local iterator=read(C,3)
   local bodyTarget,afterTarget,bodyCount=C[body+1],C[after+1],count(C,body+2,__OPERANDS__) local bodyGate,afterGate=C[edge_end(C,body)-1],C[edge_end(C,after)-1]
   if bodyCount~=exitCount+1 then __cv_F('SPINEL_CONTROL',0) end clear(C)
   local k,target,values,n=ctx.iterate[arity](iterator,line,function(...)
    if not __cv_G() then return __cv_STOP end local binding=__cv_P(...) if not __cv_G() then return __cv_STOP end
    local child=banks[depth+1] if not child then __cv_F('SPINEL_CONTROL',0) end
    for i=1,exitCount do child[4][i]=X[i] end child[4][bodyCount]=binding child[4].challenge=bodyGate
    local k,t,v,n=run(bodyTarget,region,depth+1,bodyCount)
    if k==CONT and t==region then if __STATE__ and v.challenge~=bodyGate then __cv_F('SPINEL_FLOW',0) end if n~=exitCount then __cv_F('SPINEL_CONTROL',0) end for i=1,n do X[i]=v[i] end return nil end return k,t,v,n end)
   if not __cv_G() or k==__cv_STOP then return __cv_STOP end
   if k==nil then for i=1,exitCount do A[i]=X[i] X[i]=nil end argumentCount=exitCount A.challenge=afterGate pc=afterTarget
   elseif k==BRK and target==region then if __STATE__ and values.challenge~=afterGate then __cv_F('SPINEL_FLOW',0) end A.challenge=values.challenge for i=1,n do A[i]=values[i] end argumentCount=n pc=afterTarget
   elseif k==ESC and owns(target) then A.challenge=values.challenge for i=1,n do A[i]=values[i] end argumentCount=n pc=target
   else clear(C) return k,target,values,n end
  else __cv_F('SPINEL_CONTROL',0) end
  if e then argumentCount=transfer(C,e,A) local target,edgeKind=C[e+1],C[e] A.challenge=C[edge_end(C,e)-1] clear(C)
   if edgeKind==__CONTINUE_EDGE__ then return CONT,target,A,argumentCount
   elseif edgeKind==__BREAK_EDGE__ then return BRK,target,A,argumentCount
   elseif edgeKind~=__BLOCK_EDGE__ then __cv_F('SPINEL_CONTROL',0)
   elseif owns(target) then pc=target
   else clear(C) return ESC,target,A,argumentCount end end
  clear(C)
 end
end
local kind,_,result,mode=run(__ENTRY__,0,1,0)
if kind==__cv_STOP or not __cv_G() then return __cv_STOP end
if kind~=RET then __cv_F('SPINEL_CONTROL',0) end
if mode==false then __cv_F('SPINEL_CONTROL',0) end
-- Malformed helper modes remain false across legacy zero normalization.
if mode==0 then mode=nil end
if mode~=nil then
 if ctx.one and mode==ctx.one then return result,mode end
 __cv_F('SPINEL_CONTROL',0)
end
if __cv_T(result)~='table' or __cv_T(result.n)~='number' then __cv_F('SPINEL_CONTROL',0) end
return result
end end end)()
"#;

#[cfg(test)]
#[path = "spinel/tests.rs"]
mod semantic_tests;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retired_address_cannot_alias_a_live_capability() {
        let mut a = Allocator::new(1);
        let x = a.acquire(ValueId(0)).unwrap();
        let y = a.acquire(ValueId(1)).unwrap();
        assert_ne!(x.address, y.address);
        a.retire(ValueId(0)).unwrap();
        let z = a.acquire(ValueId(2)).unwrap();
        assert_eq!(z.address, x.address);
        assert_ne!(z.generation, x.generation);
        assert_eq!(a.read(ValueId(1)).unwrap(), y);
        assert!(a.read(ValueId(0)).is_err());
    }
    #[test]
    fn capability_rights_are_operand_specific() {
        let mut a = Allocator::new(9);
        let x = a.acquire(ValueId(0)).unwrap();
        assert_eq!(x.reading().permission, Permission::Read);
        assert_eq!(x.writing().permission, Permission::Write);
        assert_eq!(x.address, x.writing().address);
        assert!(a.acquire(ValueId(0)).is_err());
        a.retire(ValueId(0)).unwrap();
        assert!(a.retire(ValueId(0)).is_err());
    }
}
