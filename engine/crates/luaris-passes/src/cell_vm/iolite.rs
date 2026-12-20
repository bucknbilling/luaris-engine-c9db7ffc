//! Iolite is an ordered SSA dataflow machine. Values are immutable within a
//! block epoch; data and effect dependencies, rather than a virtual program
//! counter, release nodes onto its bounded ready queue.
use super::native::{self, Kernel, NativeNames};
use crate::onyx_vm::language::{
    self, BlockId, Graph, IterRegion, Operation, RegionId, ReturnValues, Target, Terminator,
    ValueId,
};
use crate::rng::Rng;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
mod terminal;
#[cfg(test)]
pub(crate) mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct Token(pub usize);

#[derive(Clone, Debug)]
pub(super) struct Node {
    pub id: usize,
    pub kernel: Kernel,
    pub inputs: Vec<Token>,
    pub output: Option<Token>,
    pub dependencies: Vec<usize>,
    pub effect: Option<usize>,
}

#[derive(Clone, Debug)]
pub(super) struct Edge {
    pub target: Target,
    pub arguments: Vec<Token>,
    pub unwind: Vec<RegionId>,
}

#[derive(Clone, Debug)]
pub(super) enum Control {
    Jump(Edge),
    Branch {
        condition: Token,
        truthy: Edge,
        falsy: Edge,
    },
    ReturnNone,
    ReturnOne(Token),
    ReturnTuple(Token),
    Iterate {
        region: RegionId,
        iterator: Token,
        bindings: Token,
        body: Edge,
        after: Edge,
    },
}

#[derive(Clone, Debug)]
pub(super) struct DataBlock {
    pub parameters: Vec<Token>,
    pub nodes: Vec<Node>,
    pub control: Control,
    pub source_line: usize,
    pub region: Option<RegionId>,
    pub capacity: usize,
}

#[derive(Clone, Debug)]
pub(super) struct Plan {
    pub entry: BlockId,
    pub blocks: Vec<DataBlock>,
    pub regions: Vec<IterRegion>,
    pub capacity: usize,
}

struct Tokens {
    values: HashMap<ValueId, Token>,
    free: Vec<usize>,
}
impl Tokens {
    fn new(capacity: usize, rng: &mut Rng) -> Self {
        let mut free = (1..=capacity).collect::<Vec<_>>();
        rng.shuffle(&mut free);
        Self {
            values: HashMap::new(),
            free,
        }
    }
    fn define(&mut self, value: ValueId) -> Result<Token, String> {
        if self.values.contains_key(&value) {
            return Err("Iolite value is defined twice".into());
        }
        let token = Token(
            self.free
                .pop()
                .ok_or("Iolite immutable token bank exhausted")?,
        );
        self.values.insert(value, token);
        Ok(token)
    }
    fn read(&self, value: ValueId) -> Result<Token, String> {
        self.values
            .get(&value)
            .copied()
            .ok_or_else(|| format!("Iolite reads unbound value {}", value.0))
    }
    fn edge(&self, edge: language::Edge) -> Result<Edge, String> {
        Ok(Edge {
            target: edge.target,
            arguments: edge
                .arguments
                .into_iter()
                .map(|v| self.read(v))
                .collect::<Result<_, _>>()?,
            unwind: edge.unwind,
        })
    }
}

/// A slot read is an effect dependency even though it cannot itself invoke
/// customer code. It must not float across a write, call, or metamethod.
fn ordered(operation: &Operation) -> bool {
    !matches!(operation, Operation::Nil | Operation::TupleGet { .. })
}

pub(super) fn lower(graph: Graph, seed: u64) -> Result<Plan, String> {
    let Graph {
        entry,
        blocks,
        regions,
        ..
    } = graph;
    if blocks.is_empty() || entry.0 >= blocks.len() {
        return Err("Iolite entry is absent".into());
    }
    let mut rng = Rng::new(seed ^ 0x10_11_7e_da_7a);
    let mut output = Vec::with_capacity(blocks.len());
    let mut maximum = 1;
    for block in blocks {
        let capacity = (block.parameters.len()
            + block
                .instructions
                .iter()
                .filter(|i| i.result.is_some())
                .count()
            + usize::from(matches!(block.terminator, Terminator::Iterate { .. })))
        .max(1);
        let mut tokens = Tokens::new(capacity, &mut rng);
        let parameters = block
            .parameters
            .into_iter()
            .map(|v| tokens.define(v))
            .collect::<Result<Vec<_>, _>>()?;
        let mut producers = HashMap::new();
        let mut effect = None;
        let mut ids = (1..=block.instructions.len()).collect::<Vec<_>>();
        rng.shuffle(&mut ids);
        let mut nodes = Vec::with_capacity(ids.len());
        for (instruction, id) in block.instructions.into_iter().zip(ids) {
            let is_ordered = ordered(&instruction.operation);
            let kernel = Kernel::from_instruction(instruction);
            let inputs = kernel
                .inputs
                .iter()
                .map(|&v| tokens.read(v))
                .collect::<Result<Vec<_>, _>>()?;
            let mut dependencies = kernel
                .inputs
                .iter()
                .filter_map(|v| producers.get(v).copied())
                .collect::<Vec<_>>();
            if is_ordered {
                dependencies.extend(effect);
            }
            dependencies.sort_unstable();
            dependencies.dedup();
            let output = kernel.output.map(|v| tokens.define(v)).transpose()?;
            if let Some(value) = kernel.output {
                producers.insert(value, id);
            }
            nodes.push(Node {
                id,
                kernel,
                inputs,
                output,
                dependencies,
                effect: if is_ordered { effect } else { None },
            });
            if is_ordered {
                effect = Some(id);
            }
        }
        let control = match block.terminator {
            Terminator::Jump(edge) => Control::Jump(tokens.edge(edge)?),
            Terminator::Branch {
                condition,
                truthy,
                falsy,
            } => Control::Branch {
                condition: tokens.read(condition)?,
                truthy: tokens.edge(truthy)?,
                falsy: tokens.edge(falsy)?,
            },
            Terminator::Return(ReturnValues::None) => Control::ReturnNone,
            Terminator::Return(ReturnValues::One(value)) => Control::ReturnOne(tokens.read(value)?),
            Terminator::Return(ReturnValues::Tuple(tuple)) => {
                Control::ReturnTuple(tokens.read(tuple.0)?)
            }
            Terminator::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => {
                let iterator = tokens.read(iterator.0)?;
                let bindings = tokens.define(bindings)?;
                Control::Iterate {
                    region,
                    iterator,
                    bindings,
                    body: tokens.edge(body)?,
                    after: tokens.edge(after)?,
                }
            }
        };
        rng.shuffle(&mut nodes);
        maximum = maximum.max(capacity);
        output.push(DataBlock {
            parameters,
            nodes,
            control,
            source_line: block.source_line,
            region: block.region,
            capacity,
        });
    }
    let plan = Plan {
        entry,
        blocks: output,
        regions,
        capacity: maximum,
    };
    validate(&plan)?;
    Ok(plan)
}

fn validate(plan: &Plan) -> Result<(), String> {
    fn edge(plan: &Plan, edge: &Edge) -> Result<(), String> {
        let expected = match edge.target {
            Target::Block(id) => plan.blocks.get(id.0).map(|b| b.parameters.len()),
            Target::Break(id) => plan
                .regions
                .get(id.0)
                .and_then(|r| plan.blocks.get(r.after.0))
                .map(|b| b.parameters.len()),
            Target::Continue(id) => plan
                .regions
                .get(id.0)
                .and_then(|r| plan.blocks.get(r.after.0))
                .map(|b| b.parameters.len()),
        }
        .ok_or("Iolite edge target is absent")?;
        if edge.arguments.len() != expected || edge.unwind.iter().any(|r| r.0 >= plan.regions.len())
        {
            return Err("Iolite edge parameter or unwind mismatch".into());
        }
        Ok(())
    }
    if plan.blocks.is_empty()
        || plan.entry.0 >= plan.blocks.len()
        || !plan.blocks[plan.entry.0].parameters.is_empty()
        || plan.capacity == 0
    {
        return Err("Iolite activation entry is malformed".into());
    }
    for (id, region) in plan.regions.iter().enumerate() {
        if !(1..=200).contains(&region.arity)
            || region.entry.0 >= plan.blocks.len()
            || region.body.0 >= plan.blocks.len()
            || region.after.0 >= plan.blocks.len()
            || region.parent.is_some_and(|p| p.0 >= id)
        {
            return Err("Iolite iteration region is malformed".into());
        }
    }
    for block in &plan.blocks {
        if block.capacity == 0 || block.capacity > plan.capacity {
            return Err("Iolite bank capacity mismatch".into());
        }
        if block.region.is_some_and(|r| r.0 >= plan.regions.len()) {
            return Err("Iolite block region is absent".into());
        }
        let mut defined = HashSet::new();
        let mut producers = HashMap::new();
        for token in &block.parameters {
            if token.0 == 0 || token.0 > block.capacity || !defined.insert(*token) {
                return Err("Iolite parameter token mismatch".into());
            }
        }
        for node in &block.nodes {
            if let Some(token) = node.output {
                if token.0 == 0 || token.0 > block.capacity || !defined.insert(token) {
                    return Err("Iolite output token is mutable or invalid".into());
                }
                producers.insert(token, node.id);
            }
        }
        let ids = block.nodes.iter().map(|n| n.id).collect::<HashSet<_>>();
        if ids.len() != block.nodes.len() || ids.iter().any(|id| *id == 0 || *id > ids.len()) {
            return Err("Iolite node identity mismatch".into());
        }
        for node in &block.nodes {
            if node.inputs.iter().any(|t| !defined.contains(t))
                || node
                    .dependencies
                    .iter()
                    .any(|id| !ids.contains(id) || *id == node.id)
                || node
                    .dependencies
                    .iter()
                    .copied()
                    .collect::<HashSet<_>>()
                    .len()
                    != node.dependencies.len()
                || node
                    .inputs
                    .iter()
                    .filter_map(|t| producers.get(t))
                    .any(|id| !node.dependencies.contains(id))
                || node
                    .effect
                    .is_some_and(|id| !node.dependencies.contains(&id))
            {
                return Err("Iolite node dependency mismatch".into());
            }
        }
        let mut remaining = vec![0; ids.len() + 1];
        let mut successors = vec![Vec::new(); ids.len() + 1];
        let mut queue = std::collections::VecDeque::new();
        for node in &block.nodes {
            remaining[node.id] = node.dependencies.len();
            if node.dependencies.is_empty() {
                queue.push_back(node.id);
            }
            for dependency in &node.dependencies {
                successors[*dependency].push(node.id);
            }
        }
        let mut completed = 0;
        while let Some(id) = queue.pop_front() {
            completed += 1;
            for successor in &successors[id] {
                remaining[*successor] -= 1;
                if remaining[*successor] == 0 {
                    queue.push_back(*successor);
                }
            }
        }
        if completed != block.nodes.len() {
            return Err("Iolite node dependency cycle".into());
        }
        let mut control_tokens = Vec::new();
        let mut collect_edge = |edge: &Edge| control_tokens.extend(edge.arguments.iter().copied());
        match &block.control {
            Control::Jump(e) => {
                edge(plan, e)?;
                collect_edge(e);
            }
            Control::Branch {
                condition,
                truthy,
                falsy,
            } => {
                edge(plan, truthy)?;
                edge(plan, falsy)?;
                collect_edge(truthy);
                collect_edge(falsy);
                control_tokens.push(*condition);
            }
            Control::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => {
                let r = plan
                    .regions
                    .get(region.0)
                    .ok_or("Iolite iterator region is absent")?;
                if body.target != Target::Block(r.body) || after.target != Target::Block(r.after) {
                    return Err("Iolite iterator exits disagree".into());
                }
                edge(plan, body)?;
                edge(plan, after)?;
                collect_edge(body);
                collect_edge(after);
                control_tokens.push(*iterator);
                if bindings.0 == 0 || bindings.0 > block.capacity || !defined.insert(*bindings) {
                    return Err("Iolite iteration binding token mismatch".into());
                }
            }
            Control::ReturnOne(t) | Control::ReturnTuple(t) => control_tokens.push(*t),
            _ => {}
        }
        if control_tokens.iter().any(|t| !defined.contains(t)) {
            return Err("Iolite control reads unbound value".into());
        }
    }
    Ok(())
}

struct WireCodes {
    roles: [i64; 2],
    control: [i64; 6],
    edge: [i64; 3],
}
struct Encoding {
    wire: WireCodes,
    handlers: Vec<(super::native::KernelKind, i64)>,
    decoys: Vec<i64>,
    used: HashSet<i64>,
    rng: Rng,
}
impl Encoding {
    fn new(seed: u64, policy: &super::RenderPolicy) -> Self {
        let mut rng = Rng::new(seed ^ 0x7a12_1e10_117e);
        let mut used = HashSet::new();
        let mut next = || loop {
            let code = (rng.next() % 900_000_000 + 1000) as i64;
            if used.insert(code) {
                break code;
            }
        };
        let wire = WireCodes {
            roles: std::array::from_fn(|_| next()),
            control: std::array::from_fn(|_| next()),
            edge: std::array::from_fn(|_| next()),
        };
        let decoys = (0..policy.decoy_block_count).map(|_| next()).collect();
        Self {
            wire,
            handlers: Vec::new(),
            decoys,
            used,
            rng,
        }
    }
    fn code(&mut self) -> i64 {
        loop {
            let code = (self.rng.next() % 900_000_000 + 1000) as i64;
            if self.used.insert(code) {
                return code;
            }
        }
    }
    fn handler(&mut self, kind: super::native::KernelKind) -> i64 {
        if let Some((_, code)) = self.handlers.iter().find(|(k, _)| *k == kind) {
            *code
        } else {
            let code = self.code();
            self.handlers.push((kind, code));
            code
        }
    }
}

struct EncodedPacket {
    records: Vec<Vec<i64>>,
    block_rows: Vec<usize>,
    capacity: usize,
    depth: usize,
    entry: usize,
    block_count: usize,
    region_count: usize,
    rotate: u64,
    salt: u64,
    entry_challenge: i64,
    seed: u64,
    terminal: bool,
}
impl EncodedPacket {
    fn lua(&self, policy: &super::RenderPolicy) -> Result<String, String> {
        let sealed = super::record::packet_configured(
            &self.records,
            self.seed ^ 0x10_117e,
            policy.intense_structure,
        )?;
        Ok(format!(
            "{{{sealed},{{{}}},{},{},{},{},{},{},{},{},{},{}}}",
            self.block_rows
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(","),
            self.capacity,
            self.depth,
            self.entry,
            self.block_count,
            self.region_count,
            self.records.len(),
            self.rotate,
            self.salt,
            self.entry_challenge,
            self.terminal
        ))
    }
}

fn write_edge(
    words: &mut Vec<i64>,
    edge: &Edge,
    codes: &WireCodes,
    plan: &Plan,
    challenges: &[i64],
) {
    let (kind, target, challenge) = match edge.target {
        Target::Block(id) => (
            codes.edge[0],
            id.0 + 1 + plan.blocks.len() * plan.blocks[id.0].region.map_or(0, |r| r.0 + 1),
            challenges[id.0],
        ),
        Target::Continue(id) => (
            codes.edge[1],
            id.0 + 1,
            challenges[plan.regions[id.0].entry.0],
        ),
        Target::Break(id) => (
            codes.edge[2],
            id.0 + 1,
            challenges[plan.regions[id.0].after.0],
        ),
    };
    words.extend([kind, target as i64, challenge, edge.arguments.len() as i64]);
    words.extend(edge.arguments.iter().map(|t| t.0 as i64));
    words.push(edge.unwind.len() as i64);
    words.extend(edge.unwind.iter().map(|r| r.0 as i64 + 1));
}
fn write_control(
    words: &mut Vec<i64>,
    control: &Control,
    codes: &WireCodes,
    plan: &Plan,
    challenges: &[i64],
) {
    words.push(codes.roles[1]);
    match control {
        Control::Jump(edge) => {
            words.push(codes.control[0]);
            write_edge(words, edge, codes, plan, challenges);
        }
        Control::Branch {
            condition,
            truthy,
            falsy,
        } => {
            words.extend([codes.control[1], condition.0 as i64]);
            write_edge(words, truthy, codes, plan, challenges);
            write_edge(words, falsy, codes, plan, challenges);
        }
        Control::ReturnNone => words.push(codes.control[2]),
        Control::ReturnOne(token) => words.extend([codes.control[3], token.0 as i64]),
        Control::ReturnTuple(token) => words.extend([codes.control[4], token.0 as i64]),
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
                plan.regions[region.0].arity as i64,
            ]);
            write_edge(words, body, codes, plan, challenges);
            write_edge(words, after, codes, plan, challenges);
        }
    }
}

fn encode_plan(
    plan: &Plan,
    seed: u64,
    encoding: &mut Encoding,
    policy: &super::RenderPolicy,
) -> Result<EncodedPacket, String> {
    validate(plan)?;
    let mut rng = Rng::new(seed ^ 0x27ac_1e10_117e);
    let mut seen = HashSet::new();
    let challenges = (0..plan.blocks.len())
        .map(|_| {
            if policy.state_chaining {
                loop {
                    let nonce = (rng.next() % 900_000_000 + 1000) as i64;
                    if seen.insert(nonce) {
                        break nonce;
                    }
                }
            } else {
                0
            }
        })
        .collect::<Vec<_>>();
    let total = plan.blocks.len() * 2
        + plan.blocks.iter().map(|b| b.nodes.len()).sum::<usize>()
        + encoding.decoys.len();
    let mut allocation = (1..=total).collect::<Vec<_>>();
    rng.shuffle(&mut allocation);
    let block_rows = (0..plan.blocks.len())
        .map(|_| allocation.pop().unwrap())
        .collect::<Vec<_>>();
    let controls = (0..plan.blocks.len())
        .map(|_| allocation.pop().unwrap())
        .collect::<Vec<_>>();
    let node_rows = plan
        .blocks
        .iter()
        .map(|block| {
            let mut ids = vec![0; block.nodes.len() + 1];
            for node in &block.nodes {
                ids[node.id] = allocation.pop().unwrap();
            }
            ids
        })
        .collect::<Vec<_>>();
    let mut records = vec![Vec::new(); total];
    for (block_index, block) in plan.blocks.iter().enumerate() {
        let rows = &node_rows[block_index];
        let mut header = vec![
            encoding.wire.roles[0],
            block.source_line as i64,
            block.region.map_or(0, |r| r.0 as i64 + 1),
            block.capacity as i64,
            controls[block_index] as i64,
            challenges[block_index],
            block.parameters.len() as i64,
        ];
        header.extend(block.parameters.iter().map(|t| t.0 as i64));
        header.push(block.nodes.len() as i64);
        let mut successors = vec![Vec::new(); block.nodes.len() + 1];
        for node in &block.nodes {
            header.extend([rows[node.id] as i64, node.dependencies.len() as i64]);
            for dependency in &node.dependencies {
                successors[*dependency].push(rows[node.id]);
            }
        }
        records[block_rows[block_index] - 1] = header;
        write_control(
            &mut records[controls[block_index] - 1],
            &block.control,
            &encoding.wire,
            plan,
            &challenges,
        );
        for node in &block.nodes {
            if node.kernel.kind.shape()
                != (
                    node.inputs.len(),
                    node.kernel.immediates.len(),
                    node.output.is_some(),
                )
            {
                return Err("Iolite kernel shape mismatch".into());
            }
            let mut words = vec![
                rows[node.id] as i64,
                encoding.handler(node.kernel.kind),
                node.kernel.source_line as i64,
                node.output.map_or(0, |t| t.0 as i64),
                node.effect.map_or(0, |id| rows[id] as i64),
                node.inputs.len() as i64,
                node.kernel.immediates.len() as i64,
            ];
            words.extend(node.inputs.iter().map(|t| t.0 as i64));
            words.extend(node.kernel.immediates.iter().copied());
            words.push(successors[node.id].len() as i64);
            words.extend(successors[node.id].iter().map(|id| *id as i64));
            records[rows[node.id] - 1] = words;
        }
    }
    for code in &encoding.decoys {
        let row = allocation.pop().unwrap();
        records[row - 1] = vec![
            row as i64,
            *code,
            0,
            0,
            0,
            0,
            1,
            (rng.next() % 900_000_000 + 1000) as i64,
            0,
        ];
    }
    assert!(allocation.is_empty());
    // A proven singleton has no edges, dependencies or join operands to encode.
    // Authenticate its producer and exact return together, before any callback.
    let terminal = terminal::eligible(plan);
    let block_rows = if terminal {
        let node = &plan.blocks[0].nodes[0];
        let control_line=plan.blocks[0].source_line;
        let operation_line=node.kernel.source_line;
        let flags=3+4*node.kernel.immediates.len() as i64;
        let mut row=vec![encoding.wire.roles[0],0,challenges[0],
            encoding.handler(node.kernel.kind),encoding.wire.control[3]];
        // Compact common line coordinates; the escape retains every wide coordinate.
        if control_line<4096 && operation_line<4096 {
            row[1]=((control_line as i64*4096+operation_line as i64)*64)+flags;
        } else {
            row[1]=-1;row.extend([control_line as i64,operation_line as i64,flags]);
        }
        row.extend_from_slice(&node.kernel.immediates);
        records = vec![row];
        for code in &encoding.decoys {
            records.push(vec![encoding.wire.roles[0],4,challenges[0],*code,
                encoding.wire.control[3],(rng.next()%900_000_000+1000) as i64]);
        }
        let mut order = (0..records.len()).collect::<Vec<_>>();
        rng.shuffle(&mut order);
        let entry = order.iter().position(|index| *index==0).unwrap()+1;
        records = order.into_iter().map(|index|records[index].clone()).collect();
        vec![entry]
    } else { block_rows };
    let depth = plan
        .regions
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let mut parent = Some(RegionId(index));
            let mut depth = 1;
            while let Some(id) = parent {
                depth += 1;
                parent = plan.regions[id.0].parent;
            }
            depth
        })
        .max()
        .unwrap_or(1);
    Ok(EncodedPacket {
        records,
        block_rows,
        capacity: plan.capacity,
        depth,
        entry: plan.entry.0 + 1,
        block_count: plan.blocks.len(),
        region_count: plan.regions.len(),
        rotate: rng.next() % 997 + 1,
        salt: rng.next() % 900_000_000 + 1000,
        entry_challenge: challenges[plan.entry.0],
        seed,
        terminal,
    })
}

/// Emit one driver for all prototypes using this family and policy. Packets
/// contain only their sealed physical records and bounded activation metadata.
pub(super) fn render_family(
    plans: &[(&Plan, u64)],
    family_seed: u64,
    policy: &super::RenderPolicy,
) -> Result<(String, Vec<String>), String> {
    policy.validate()?;
    if plans.is_empty() {
        return Err("Iolite family needs a prototype".into());
    }
    let mut encoding = Encoding::new(family_seed, policy);
    let mut packets = Vec::with_capacity(plans.len());
    for (plan, seed) in plans {
        packets.push(encode_plan(plan, *seed, &mut encoding, policy)?.lua(policy)?);
    }
    let has_terminal=plans.iter().any(|(plan,_)|terminal::eligible(plan));
    let has_general=plans.iter().any(|(plan,_)|!terminal::eligible(plan));
    Ok((emit_driver(&mut encoding, policy, has_terminal, has_general)?, packets))
}

pub(super) fn render_configured(
    plan: &Plan,
    seed: u64,
    policy: &super::RenderPolicy,
) -> Result<String, String> {
    let (driver, mut packets) = render_family(&[(plan, seed)], seed, policy)?;
    Ok(format!("({driver})({})", packets.remove(0)))
}
pub(super) fn render(plan: &Plan, seed: u64) -> Result<String, String> {
    render_configured(plan, seed, &super::RenderPolicy::default())
}

fn emit_driver(encoding: &mut Encoding, policy: &super::RenderPolicy, has_terminal: bool, has_general: bool) -> Result<String, String> {
    let names = NativeNames {
        input_bank: Some("I".into()),
        after_inputs: Some("wipe(n)".into()),
        ..Default::default()
    };
    let mut lanes = (0..policy.dispatch_lanes)
        .map(|_| Vec::<(i64, String)>::new())
        .collect::<Vec<_>>();
    for (kind, code) in &encoding.handlers {
        let (inputs, immediates, produces) = kind.shape();
        let mut body = format!(
            "if n[6]~={inputs} or n[7]~={immediates} then __cv_F('LUARIS_VM_RECORD',0) end\n"
        );
        let values = (1..=inputs)
            .map(|i| format!("V[position(n[{}])]", 7 + i))
            .collect::<Vec<_>>();
        let operands = (1..=immediates)
            .map(|i| format!("n[{}]", 7 + inputs + i))
            .collect::<Vec<_>>();
        body.push_str(&native::emit(
            kind,
            &values,
            &operands,
            produces.then_some("V[destination]"),
            &names,
        )?);
        lanes[*code as usize % policy.dispatch_lanes as usize].push((*code, body));
    }
    for code in &encoding.decoys {
        let body = if policy.poison_decoys {
            "wipe(n) __cv_F('LUARIS_VM_DECOY',0)\n".to_owned()
        } else {
            "local proof=n[8] wipe(n) I[0]=(proof+epoch+row)%2147483647 __cv_F('LUARIS_VM_CONTROL',0)\n".to_owned()
        };
        lanes[*code as usize % policy.dispatch_lanes as usize].push((*code, body));
    }
    let mut operations = format!("local lane=n[2]%{}\n", policy.dispatch_lanes);
    for (index, handlers) in lanes.iter().enumerate() {
        writeln!(
            operations,
            "{} lane=={index} then",
            if index == 0 { "if" } else { "elseif" }
        )
        .unwrap();
        for (index, (code, body)) in handlers.iter().enumerate() {
            writeln!(
                operations,
                "{} n[2]=={code} then\n{body}",
                if index == 0 { "if" } else { "elseif" }
            )
            .unwrap();
        }
        if handlers.is_empty() {
            operations.push_str("__cv_F('LUARIS_VM_RECORD',0)\n");
        } else {
            operations.push_str("else __cv_F('LUARIS_VM_RECORD',0) end\n");
        }
    }
    operations.push_str("else __cv_F('LUARIS_VM_RECORD',0) end\n");
    let tags = (0..4)
        .map(|_| encoding.code().to_string())
        .collect::<Vec<_>>();
    let mut out=format!("(function() local make_read={}\nreturn function(packet)\nlocal read=make_read(packet[1]) local blockRows,capacity,depthLimit,entry,blockCount,regionCount,recordCount,rotate,salt,entryChallenge=packet[2],packet[3],packet[4],packet[5],packet[6],packet[7],packet[8],packet[9],packet[10],packet[11]\nlocal terminal=packet[12] packet=nil local invocation=0 local spare\nreturn function(ctx)\n",super::record::factory(super::record::Layout::Rows));
    if has_terminal {out=out.replacen("return function(packet)","local function clear_terminal(row) local size=row.n or 0 local prefix=#row if prefix>size then size=prefix end for i=1,size do row[i]=nil end row.n=0 end\nreturn function(packet)",1);}
    out.push_str(&native::bindings(&names));
    out.push_str(&native::guard(&names));

    let runtime = r#"
invocation=invocation+1
local bias=(invocation*rotate+salt)%capacity
local function position(token) if __cv_T(token)~='number' or token<1 or token>capacity then __cv_F('LUARIS_VM_DATAFLOW',0) end return (token+bias-1)%capacity+1 end
__TERMINAL__
local function wipe(words) local count=words.n for i=1,count or 0 do words[i]=nil end if count~=nil then words.n=0 end end
local function target(code) if __cv_T(code)~='number' or code<1 or code>__BLOCKS__*(__REGIONS__+1) then __cv_F('LUARIS_VM_CONTROL',0) end return (code-1)%__BLOCKS__+1,__cv_FL((code-1)/__BLOCKS__) end
local banks={} __cv_O(banks)
for i=1,__DEPTH__ do
 local bank={{},{},{},{},{},false,{},{},false,false,{}}
 if regionCount>0 then bank[6]={} bank[9]={} bank[10]={} end
 bank.epoch=0 __cv_O(bank)
 for j=1,11 do if bank[j] then __cv_O(bank[j]) elseif __cv_G() then if __cv_G() then end end end
 if not __cv_G() then return __cv_STOP end
 banks[i]=bank
end
local offset=(invocation*104729)%2147483647
local RET,ESC,CONT,BRK=(__RET__+offset)%2147483647,(__ESC__+offset)%2147483647,(__CONT__+offset)%2147483647,(__BRK__+offset)%2147483647
local function edgeEnd(words,index)
 local count=words[index+3] if __cv_T(count)~='number' or count<0 then __cv_F('LUARIS_VM_CONTROL',0) end
 local unwind=words[index+4+count] if __cv_T(unwind)~='number' or unwind<0 then __cv_F('LUARIS_VM_CONTROL',0) end
 return index+5+count+unwind
end
local function value(token,V,E,epoch) local slot=position(token) if E[slot]~=epoch then __cv_F('LUARIS_VM_DATAFLOW',0) end return V[slot] end
local function transfer(words,index,output,V,E,epoch,special,mask)
 local count=words[index+3]
 for i=1,count do local token=words[index+3+i]
  if mask then mask[i]=token==special end
  if token~=special then output[i]=value(token,V,E,epoch) else output[i]=nil end
 end
 return count
end
local run
run=function(pc,active,depth,argumentCount,expected)
 local bank=banks[depth] if not bank then __cv_F('LUARIS_VM_CONTROL',0) end
 local V,E,R,Q,A,X,I,n,Y,M,S=bank[1],bank[2],bank[3],bank[4],bank[5],bank[6],bank[7],bank[8],bank[9],bank[10],bank[11]
 while true do
  if not __cv_G() then wipe(n) return __cv_STOP end
  if not blockRows[pc] then __cv_F('LUARIS_VM_CONTROL',0) end
  bank.epoch=bank.epoch+1 local epoch=bank.epoch
  if epoch>=1000000000 then for i=1,capacity do E[i]=nil end for i=1,__RECORDS__ do R[i]=nil end bank.epoch=1 epoch=1 end
  if not read(ctx,blockRows[pc],n,epoch+invocation+expected) then wipe(n) return __cv_STOP end
  if n[1]~=__HEADER_ROLE__ or n[3]~=active or n[4]<1 or n[4]>capacity or n[7]~=argumentCount or (__CHAIN__ and n[6]~=expected) then __cv_F('LUARIS_VM_CONTROL',0) end
  local line,control,headerChallenge=n[2],n[5],n[6] A.challenge=nil
  for i=1,argumentCount do local slot=position(n[7+i]) V[slot]=A[i] E[slot]=epoch A[i]=nil end
  local start=8+argumentCount local nodeCount=n[start] start=start+1
  if n.n~=start-1+nodeCount*2 then __cv_F('LUARIS_VM_RECORD',0) end
  local head,tail,completed=1,0,0
  for i=1,nodeCount do local index=start+((i+invocation-1)%nodeCount)*2 local row=n[index] local pending=n[index+1]
   if pending<0 or pending>nodeCount then __cv_F('LUARIS_VM_DATAFLOW',0) end R[row]=pending
   if pending==0 then tail=tail+1 Q[tail]=row end
  end
  wipe(n)
  while head<=tail do
   local row=Q[head] Q[head]=nil head=head+1
   if not read(ctx,row,n,epoch+completed+invocation) then wipe(n) return __cv_STOP end
   if n[1]~=row or R[row]~=0 or (n[5]~=0 and R[n[5]]~=-epoch) then __cv_F('LUARIS_VM_DATAFLOW',0) end
   for i=1,n[6] do if E[position(n[7+i])]~=epoch then __cv_F('LUARIS_VM_DATAFLOW',0) end end
   local output=n[4] local destination=output>0 and position(output) or 0
   if output>0 and E[destination]==epoch then __cv_F('LUARIS_VM_DATAFLOW',0) end
   local successorAt=8+n[6]+n[7] local successorCount=n[successorAt]
   if n.n~=successorAt+successorCount then __cv_F('LUARIS_VM_RECORD',0) end
   for i=1,successorCount do S[i]=n[successorAt+i] end
   ctx.line=n[3]
__HANDLERS__
   if n.n~=0 then __cv_F('LUARIS_VM_RECORD',0) end
   if output>0 then E[destination]=epoch end R[row]=-epoch completed=completed+1
   for i=1,successorCount do local successor=S[i] S[i]=nil local pending=R[successor] if not pending or pending<1 then __cv_F('LUARIS_VM_DATAFLOW',0) end R[successor]=pending-1 if pending==1 then tail=tail+1 Q[tail]=successor end end
  end
  if completed~=nodeCount then __cv_F('LUARIS_VM_DATAFLOW',0) end
  if not read(ctx,control,n,epoch+completed+invocation) then wipe(n) return __cv_STOP end
  if n[1]~=__CONTROL_ROLE__ then __cv_F('LUARIS_VM_CONTROL',0) end
  ctx.line=line
  local kind=n[2] local edge
  if kind==__JUMP__ then edge=3
  elseif kind==__BRANCH__ then if value(n[3],V,E,epoch) then edge=4 else edge=edgeEnd(n,4) end
  elseif kind==__RETURN_NONE__ then wipe(n) return RET,nil,__cv_P(),0
  elseif kind==__RETURN_ONE__ then local result=value(n[3],V,E,epoch) wipe(n) local scalar=ctx.one
   if scalar then local value,mode=scalar(result) if mode~=scalar then mode=false end return RET,nil,value,mode end
   return RET,nil,__cv_P(result),0
  elseif kind==__RETURN_TUPLE__ then local result=value(n[3],V,E,epoch) wipe(n) return RET,nil,result,0
  elseif kind==__ITERATE__ then
   local region,bindings,arity=n[3],n[5],n[6] local iterator=value(n[4],V,E,epoch)
   local body=7 local after=edgeEnd(n,body)
   local bodyTarget,bodyOwner=target(n[body+1]) local afterTarget,afterOwner=target(n[after+1]) local bodyChallenge,afterChallenge=n[body+2],n[after+2]
   if bodyOwner~=region or afterOwner~=active or not ctx.iterate[arity] then __cv_F('LUARIS_VM_CONTROL',0) end
   local bodyCount=transfer(n,body,Y,V,E,epoch,bindings,M) local exitCount=transfer(n,after,X,V,E,epoch)
   wipe(n)
   local k,escaped,values,count=ctx.iterate[arity](iterator,line,function(...)
    if not __cv_G() then return __cv_STOP end local binding=__cv_P(...) if not __cv_G() then return __cv_STOP end
    local child=banks[depth+1] if not child then __cv_F('LUARIS_VM_CONTROL',0) end
    for i=1,bodyCount do if M[i] then child[5][i]=binding else child[5][i]=Y[i] end end
    child[5].challenge=bodyChallenge local k,t,v,c=run(bodyTarget,region,depth+1,bodyCount,bodyChallenge)
    if k==CONT and t==region then if __CHAIN__ and v.challenge~=headerChallenge then __cv_F('LUARIS_VM_CONTROL',0) end return nil end return k,t,v,c end)
   for i=1,bodyCount do Y[i]=nil M[i]=nil end
   if not __cv_G() or k==__cv_STOP then return __cv_STOP end
   if k==nil then for i=1,exitCount do A[i]=X[i] X[i]=nil end argumentCount=exitCount expected=afterChallenge pc=afterTarget
   elseif k==BRK and escaped==region then if __CHAIN__ and values.challenge~=afterChallenge then __cv_F('LUARIS_VM_CONTROL',0) end for i=1,exitCount do X[i]=nil end for i=1,count do A[i]=values[i] end argumentCount=count expected=afterChallenge pc=afterTarget
   elseif k==ESC then local destination,owner=target(escaped) if owner==active then for i=1,count do A[i]=values[i] end argumentCount=count expected=values.challenge pc=destination else return k,escaped,values,count end
   else return k,escaped,values,count end
  else __cv_F('LUARIS_VM_CONTROL',0) end
  if edge then
   local route,destination,challenge=n[edge],n[edge+1],n[edge+2] argumentCount=transfer(n,edge,A,V,E,epoch) A.challenge=challenge wipe(n)
   if route==__CONTINUE_EDGE__ then return CONT,destination,A,argumentCount
   elseif route==__BREAK_EDGE__ then return BRK,destination,A,argumentCount
   elseif route==__BLOCK_EDGE__ then local destinationBlock,owner=target(destination) if owner==active then expected=challenge pc=destinationBlock else return ESC,destination,A,argumentCount end
   else __cv_F('LUARIS_VM_CONTROL',0) end
  end
 end
end
local kind,_,result,mode=run(__ENTRY__,0,1,0,entryChallenge)
if kind==__cv_STOP or not __cv_G() then return __cv_STOP end
if kind~=RET then __cv_F('LUARIS_VM_CONTROL',0) end
if mode==false then __cv_F('LUARIS_VM_CONTROL',0) end
-- Malformed helper modes remain false across legacy zero normalization.
if mode==0 then mode=nil end
if mode~=nil then
 if ctx.one and mode==ctx.one then return result,mode end
 __cv_F('LUARIS_VM_CONTROL',0)
end
if __cv_T(result)~='table' or __cv_T(result.n)~='number' then __cv_F('LUARIS_VM_CONTROL',0) end
return result
end end end)()
"#;

    let replacements = [
        ("__TERMINAL__", if has_terminal {terminal::emit(encoding,policy)?} else {String::new()}),
        ("__BLOCKS__", "blockCount".to_owned()),
        ("__REGIONS__", "regionCount".to_owned()),
        ("__RECORDS__", "recordCount".to_owned()),
        ("__DEPTH__", "depthLimit".to_owned()),
        ("__ENTRY__", "entry".to_owned()),
        ("__CHAIN__", policy.state_chaining.to_string()),
        ("__HEADER_ROLE__", encoding.wire.roles[0].to_string()),
        ("__CONTROL_ROLE__", encoding.wire.roles[1].to_string()),
        ("__RET__", tags[0].clone()),
        ("__ESC__", tags[1].clone()),
        ("__CONT__", tags[2].clone()),
        ("__BRK__", tags[3].clone()),
        ("__JUMP__", encoding.wire.control[0].to_string()),
        ("__BRANCH__", encoding.wire.control[1].to_string()),
        ("__RETURN_NONE__", encoding.wire.control[2].to_string()),
        ("__RETURN_ONE__", encoding.wire.control[3].to_string()),
        ("__RETURN_TUPLE__", encoding.wire.control[4].to_string()),
        ("__ITERATE__", encoding.wire.control[5].to_string()),
        ("__BLOCK_EDGE__", encoding.wire.edge[0].to_string()),
        ("__CONTINUE_EDGE__", encoding.wire.edge[1].to_string()),
        ("__BREAK_EDGE__", encoding.wire.edge[2].to_string()),
        ("__HANDLERS__", operations),
    ];
    let mut runtime = if has_general {runtime.to_owned()} else {
        // This boundary belongs to the authored template, before packet insertion.
        let (prefix,_)=runtime.split_once("local function wipe(words)").expect("Iolite general template boundary");
        format!("{prefix}__cv_F('LUARIS_VM_CONTROL',0)\nend end end)()\n")
    };
    for (key, value) in replacements {
        runtime = runtime.replace(key, &value);
    }
    out.push_str(&runtime);
    Ok(out)
}
