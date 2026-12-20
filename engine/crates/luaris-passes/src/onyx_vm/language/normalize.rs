use super::*;
use std::collections::{HashSet, VecDeque};

fn error(pc: usize, reason: impl Into<String>) -> CompileError {
    CompileError {
        instruction: Some(pc + 1),
        reason: reason.into(),
    }
}

pub(super) fn prototype(source: OnyxProgram) -> Result<Prototype, CompileError> {
    let OnyxProgram {
        mut constants,
        code,
        source_lines,
        locals,
        parameters,
        has_vararg,
        free_names,
        capture_access,
        children,
        captures,
        cell_slots,
        external,
        external_factory,
        language_policy,
        language_profile,
        ..
    } = source;
    if external_factory.is_some() {
        return Err(error(0, "frontend external factory was already emitted"));
    }
    if capture_access.len()!=free_names.len() || capture_access.iter().any(|&access|access>3) {
        return Err(error(0,"invalid capture permissions"));
    }
    if code.len() != source_lines.len() {
        return Err(error(0, "instruction/source-origin lengths differ"));
    }
    if external.is_none() && parameters > locals {
        return Err(error(0, "parameter count exceeds local storage"));
    }
    let mut cells = Vec::with_capacity(cell_slots.len());
    let mut cell_set = HashSet::with_capacity(cell_slots.len());
    for slot in cell_slots {
        if slot <= 0 || slot as usize > locals || !cell_set.insert(SlotId(slot as usize)) {
            return Err(error(0, "invalid or duplicate lexical cell slot"));
        }
        cells.push(SlotId(slot as usize));
    }
    let captures = captures
        .into_iter()
        .map(|slot| {
            if slot > 0 {
                Ok(CaptureRoute::ParentCell(SlotId(slot as usize)))
            } else if slot < 0 {
                slot.checked_neg()
                    .map(|slot| CaptureRoute::ParentUpvalue(CaptureId(slot as usize)))
                    .ok_or_else(|| error(0, "capture route overflows"))
            } else {
                Err(error(0, "zero capture route"))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let children = children
        .into_iter()
        .map(prototype)
        .collect::<Result<Vec<_>, _>>()?;
    for child in &children {
        if child.captures.len() != child.free_names.len() {
            return Err(error(0, "child capture/free-binding lengths differ"));
        }
        for route in &child.captures {
            match route {
                CaptureRoute::ParentCell(slot) if !cell_set.contains(slot) => {
                    return Err(error(0, "child references an unboxed parent local"))
                }
                CaptureRoute::ParentUpvalue(slot) if slot.0 == 0 || slot.0 > free_names.len() => {
                    return Err(error(0, "child references an absent parent capture"))
                }
                _ => {}
            }
        }
    }
    let body = if let Some(ast) = external {
        Body::External(ast)
    } else {
        let mut graph = graph(
            &code,
            &source_lines,
            locals,
            constants.len(),
            free_names.len(),
            children.len(),
            &cells,
            has_vararg,
        )?;
        super::local_values::forward(&mut graph, &cells)?;
        super::fusion::specialize(&mut graph, &constants, locals, &cells)?;
        super::constant_pool::compact(&mut graph, &mut constants)?;
        Body::Graph(graph)
    };
    Ok(Prototype {
        parameters,
        has_vararg,
        locals,
        cells,
        constants,
        free_names,
        capture_access,
        captures,
        requested_vm: language_policy,
        language_profile,
        children,
        body,
    })
}

#[derive(Clone, Debug)]
struct Region {
    entry: usize,
    after: usize,
    arity: usize,
    parent: Option<usize>,
}
impl Region {
    fn contains(&self, pc: usize) -> bool {
        pc >= self.entry + 2 && pc < self.after
    }
}

fn regions(code: &[(u8, i64)]) -> Result<Vec<Region>, CompileError> {
    let mut regions: Vec<Region> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    for (pc, &(op, arg)) in code.iter().enumerate() {
        while open.last().is_some_and(|&id| regions[id].after <= pc) {
            open.pop();
        }
        if op != ITERATE {
            continue;
        }
        let Some(&(JMP, end)) = code.get(pc + 1) else {
            return Err(error(pc, "iterator region lacks its exit jump"));
        };
        if arg <= 0 || arg > 200 || end <= pc as i64 + 2 || end as usize > code.len() {
            return Err(error(pc, "invalid iterator region bounds or binding arity"));
        }
        let after = end as usize - 1;
        let parent = open.last().copied();
        if let Some(parent) = parent {
            if after > regions[parent].after {
                return Err(error(pc, "crossing iterator regions"));
            }
        }
        regions.push(Region {
            entry: pc,
            after,
            arity: arg as usize,
            parent,
        });
        open.push(regions.len() - 1);
    }
    Ok(regions)
}

struct RegionIndex {
    owner: Vec<Option<usize>>,
    entry: Vec<Option<usize>>,
    metadata: Vec<bool>,
}
impl RegionIndex {
    fn new(regions: &[Region], len: usize) -> Self {
        let mut owner = vec![None; len];
        let mut entry = vec![None; len];
        let mut metadata = vec![false; len];
        let mut open: Vec<usize> = Vec::new();
        let mut next = 0;
        for (id, region) in regions.iter().enumerate() {
            entry[region.entry] = Some(id);
            metadata[region.entry + 1] = true;
        }
        for pc in 0..len {
            while open.last().is_some_and(|&id| regions[id].after <= pc) {
                open.pop();
            }
            if next < regions.len() && regions[next].entry + 2 == pc {
                open.push(next);
                next += 1;
            }
            owner[pc] = open.last().copied();
        }
        Self {
            owner,
            entry,
            metadata,
        }
    }
    fn owners(&self, regions: &[Region], pc: usize) -> Vec<usize> {
        let mut owned = Vec::new();
        let mut next = self.owner[pc];
        while let Some(id) = next {
            owned.push(id);
            next = regions[id].parent;
        }
        owned
    }
}
fn classify(
    regions: &[Region],
    index: &RegionIndex,
    pc: usize,
    target: usize,
) -> (Target, Vec<usize>) {
    let owned = index.owners(regions, pc);
    for (index, &id) in owned.iter().enumerate() {
        if target == regions[id].entry {
            return (Target::Continue(RegionId(id)), owned[..index].to_vec());
        }
        if target == regions[id].after {
            return (Target::Break(RegionId(id)), owned[..index].to_vec());
        }
    }
    let unwind = owned
        .into_iter()
        .take_while(|&id| !regions[id].contains(target))
        .collect();
    (Target::Block(BlockId(target)), unwind)
}

fn validate(
    code: &[(u8, i64)],
    locals: usize,
    constants: usize,
    captures: usize,
    children: usize,
    cells: &[SlotId],
    regions: &[Region],
    index: &RegionIndex,
    has_vararg: bool,
) -> Result<(), CompileError> {
    let cells = cells.iter().copied().collect::<HashSet<_>>();
    for (pc, &(op, arg)) in code.iter().enumerate() {
        if arg < 0 {
            return Err(error(pc, "negative unfused operand"));
        }
        let bounded = |bound: usize| arg > 0 && arg as usize <= bound;
        let valid = match op {
            PUSHK | GETGLOBAL | PREPARE_METHOD => bounded(constants),
            METHOD => arg == 0 || bounded(constants),
            PUSHL | STOREL => bounded(locals) && !cells.contains(&SlotId(arg as usize)),
            DECLARE | PUSHCELL | STORECELL => {
                bounded(locals) && cells.contains(&SlotId(arg as usize))
            }
            GETUP | SETUP => bounded(captures),
            CLOSURE => bounded(children),
            FORCHECK | FORNEXT | FORPREP => {
                arg > 0
                    && (arg as usize).checked_add(2).is_some_and(|last| {
                        last <= locals
                            && (arg as usize..=last).all(|slot| !cells.contains(&SlotId(slot)))
                    })
            }
            JMP | JMPIFNOT | ANDJMP | ORJMP => bounded(code.len()),
            TUPLEGET | SETLIST => arg > 0,
            PACK | CALL_FIXED | INTERPOLATE => arg as u64 <= u32::MAX as u64,
            ITERATE => index.entry[pc].is_some(),
            VARARGS => arg == 0 && has_vararg,
            // Luau's constructor allocation shape (array*4096+hash).
            NEWTABLE => arg < 4095 * 4096,
            ADD | SUB | MUL | DIV | MOD | POW | NEG | RET | PUSHNIL | EQ | NE | LT | LE | GT
            | GE | NOT | GETINDEX | SETKEEP | SETINDEX | LEN | EMPTY | FIRST | CALL
            | DROP | RETONE | CONCAT | IDIV | SWAP => arg == 0,
            _ => false,
        };
        if !valid {
            return Err(error(
                pc,
                format!("invalid or fused frontend instruction {op}"),
            ));
        }
        if matches!(op, JMP | JMPIFNOT | ANDJMP | ORJMP) {
            let target = arg as usize - 1;
            if index.metadata[target] {
                return Err(error(pc, "branch enters iterator metadata"));
            }
            if index.owner[target].is_some_and(|id| !regions[id].contains(pc)) {
                return Err(error(pc, "branch enters iterator body without bindings"));
            }
        }
    }
    Ok(())
}

fn shape(op: u8, arg: i64) -> Option<(usize, usize)> {
    Some(match op {
        PUSHK | PUSHL | PUSHNIL | NEWTABLE | GETGLOBAL | EMPTY | VARARGS | GETUP | CLOSURE
        | PUSHCELL | FORCHECK => (0, 1),
        STOREL | DROP | DECLARE | SETUP | STORECELL => (1, 0),
        ADD | SUB | MUL | DIV | MOD | POW | EQ | NE | LT | LE | GT | GE | CONCAT | IDIV
        | GETINDEX | CALL | METHOD => (2, 1),
        NEG | NOT | LEN | FIRST | TUPLEGET | PREPARE_METHOD => (1, 1),
        SETKEEP => (3, 1),
        SETINDEX => (3, 0),
        SETLIST => (2, 1),
        PACK | INTERPOLATE | CALL_FIXED => (arg as usize + 1, 1),
        FORNEXT | FORPREP => (0, 0),
        SWAP => (2, 2),
        _ => return None,
    })
}

fn heights(
    code: &[(u8, i64)],
    regions: &[Region],
    index: &RegionIndex,
) -> Result<Vec<Option<usize>>, CompileError> {
    if code.is_empty() {
        return Err(error(0, "empty frontend program"));
    }
    let mut heights: Vec<Option<usize>> = vec![None; code.len()];
    heights[0] = Some(0);
    let mut pending = VecDeque::from([0]);
    while let Some(pc) = pending.pop_front() {
        let height = heights[pc].unwrap();
        let (op, arg) = code[pc];
        let mut propagate =
            |target: usize, out: usize, structured: bool| -> Result<(), CompileError> {
                if target >= code.len() {
                    return Err(error(pc, "control falls outside program"));
                }
                let (kind, _) = if structured {
                    (Target::Block(BlockId(target)), Vec::new())
                } else {
                    classify(regions, index, pc, target)
                };
                let destination = match kind {
                    Target::Block(_) => Some(target),
                    Target::Continue(RegionId(id)) | Target::Break(RegionId(id)) => {
                        let baseline = heights[regions[id].entry]
                            .ok_or_else(|| error(pc, "iterator exit has no live entry"))?
                            .checked_sub(1)
                            .ok_or_else(|| error(pc, "iterator entry has no iterator tuple"))?;
                        if baseline != out {
                            return Err(error(pc, "iterator exit retains temporary values"));
                        }
                        if matches!(kind, Target::Break(_)) {
                            Some(regions[id].after)
                        } else {
                            None
                        }
                    }
                };
                if let Some(target) = destination {
                    match heights[target] {
                        None => {
                            heights[target] = Some(out);
                            pending.push_back(target);
                        }
                        Some(previous) if previous != out => {
                            return Err(error(pc, "incompatible value counts at control-flow join"))
                        }
                        _ => {}
                    }
                }
                Ok(())
            };
        let require = |count| {
            if height < count {
                Err(error(pc, "frontend operand underflow"))
            } else {
                Ok(())
            }
        };
        match op {
            JMP => propagate(arg as usize - 1, height, false)?,
            JMPIFNOT => {
                require(1)?;
                propagate(arg as usize - 1, height - 1, false)?;
                propagate(pc + 1, height - 1, false)?;
            }
            ANDJMP | ORJMP => {
                require(1)?;
                propagate(arg as usize - 1, height, false)?;
                propagate(pc + 1, height - 1, false)?;
            }
            RET | RETONE => require(1)?,
            ITERATE => {
                require(1)?;
                let region = &regions[index.entry[pc].unwrap()];
                propagate(region.after, height - 1, true)?;
                propagate(pc + 2, height, true)?;
            }
            _ => {
                let (pop, push) =
                    shape(op, arg).ok_or_else(|| error(pc, "missing frontend stack contract"))?;
                require(pop)?;
                propagate(pc + 1, height - pop + push, false)?;
            }
        }
    }
    Ok(heights)
}

struct Builder {
    values: usize,
}
impl Builder {
    fn value(&mut self) -> ValueId {
        let id = ValueId(self.values);
        self.values += 1;
        id
    }
    fn emit(
        &mut self,
        output: &mut Vec<Instruction>,
        line: usize,
        operation: Operation,
        result: bool,
    ) -> Option<ValueId> {
        let result = result.then(|| self.value());
        output.push(Instruction {
            result,
            operation,
            source_line: line,
        });
        result
    }
}

// Coalesce before allocating block parameters, so pass-through aliases and
// code-times-depth temporary parameter arrays are never constructed.
fn chains(
    code: &[(u8, i64)],
    heights: &[Option<usize>],
    regions: &[Region],
    index: &RegionIndex,
) -> Result<(Vec<usize>, Vec<Option<usize>>, Vec<Option<BlockId>>), CompileError> {
    let mut predecessors = vec![0usize; code.len()];
    let mut next = vec![None; code.len()];
    let mut protected = vec![false; code.len()];
    protected[0] = true;
    for r in regions {
        protected[r.entry] = true;
        protected[r.entry + 2] = true;
        protected[r.after] = true;
    }
    for (pc, &(op, arg)) in code.iter().enumerate() {
        if heights[pc].is_none() {
            continue;
        }
        let mut add = |target: usize| {
            let (target, unwind) = classify(regions, index, pc, target);
            match target {
                Target::Block(BlockId(target)) => {
                    predecessors[target] += 1;
                    if unwind.is_empty() {
                        Some(target)
                    } else {
                        None
                    }
                }
                Target::Break(RegionId(id)) => {
                    predecessors[regions[id].after] += 1;
                    None
                }
                Target::Continue(_) => None,
            }
        };
        match op {
            JMP => next[pc] = add(arg as usize - 1),
            JMPIFNOT | ANDJMP | ORJMP => {
                add(arg as usize - 1);
                add(pc + 1);
            }
            RET | RETONE => {}
            ITERATE => {
                let r = &regions[index.entry[pc].unwrap()];
                predecessors[pc + 2] += 1;
                predecessors[r.after] += 1;
            }
            _ => next[pc] = add(pc + 1),
        }
    }
    let mut merged = vec![false; code.len()];
    for pc in 0..code.len() {
        if let Some(target) = next[pc] {
            if predecessors[target] == 1
                && !protected[target]
                && index.owner[pc] == index.owner[target]
            {
                merged[target] = true;
            } else {
                next[pc] = None;
            }
        }
    }
    let heads = (0..code.len())
        .filter(|&pc| heights[pc].is_some() && !merged[pc])
        .collect::<Vec<_>>();
    let mut map = vec![None; code.len()];
    for (id, &head) in heads.iter().enumerate() {
        let mut pc = head;
        loop {
            if map[pc].replace(BlockId(id)).is_some() {
                return Err(error(pc, "cyclic or overlapping straight-line chain"));
            }
            match next[pc] {
                Some(target) => pc = target,
                None => break,
            }
        }
    }
    if heights
        .iter()
        .zip(&map)
        .any(|(height, id)| height.is_some() && id.is_none())
    {
        return Err(error(0, "reachable cycle has no basic-block head"));
    }
    Ok((heads, next, map))
}

fn graph(
    code: &[(u8, i64)],
    lines: &[usize],
    locals: usize,
    constants: usize,
    captures: usize,
    children: usize,
    cells: &[SlotId],
    has_vararg: bool,
) -> Result<Graph, CompileError> {
    let regions = regions(code)?;
    let index = RegionIndex::new(&regions, code.len());
    validate(
        code, locals, constants, captures, children, cells, &regions, &index, has_vararg,
    )?;
    let heights = heights(code, &regions, &index)?;
    let (heads, next, map) = chains(code, &heights, &regions, &index)?;
    let mut region_map = vec![None; regions.len()];
    let mut live_regions = Vec::new();
    for (id, region) in regions.iter().enumerate() {
        if map[region.entry].is_some() {
            region_map[id] = Some(RegionId(live_regions.len()));
            live_regions.push(id);
        }
    }
    let mut builder = Builder { values: 0 };
    let mut blocks = Vec::new();
    let edge = |pc: usize, target: usize, arguments: Vec<ValueId>| -> Result<Edge, CompileError> {
        let (target, unwind) = classify(&regions, &index, pc, target);
        let target = match target {
            Target::Block(BlockId(pc)) => Target::Block(
                map[pc].ok_or_else(|| error(pc, "edge has no reachable destination"))?,
            ),
            Target::Continue(RegionId(id)) => {
                Target::Continue(region_map[id].ok_or_else(|| error(pc, "continue has no region"))?)
            }
            Target::Break(RegionId(id)) => {
                Target::Break(region_map[id].ok_or_else(|| error(pc, "break has no region"))?)
            }
        };
        Ok(Edge {
            target,
            arguments,
            unwind: unwind
                .into_iter()
                .map(|id| region_map[id].unwrap())
                .collect(),
        })
    };
    for head in heads {
        let height = heights[head].unwrap();
        let parameters = (0..height).map(|_| builder.value()).collect::<Vec<_>>();
        let mut values = parameters.clone();
        let mut instructions = Vec::new();
        let mut pc = head;
        loop {
            let (op, arg) = code[pc];
            let line = lines[pc];
            macro_rules! pop {
                () => {
                    values.pop().expect("verified value count")
                };
            }
            macro_rules! result {
                ($operation:expr) => {{
                    let id = builder
                        .emit(&mut instructions, line, $operation, true)
                        .unwrap();
                    values.push(id);
                }};
            }
            macro_rules! effect {
                ($operation:expr) => {{
                    builder.emit(&mut instructions, line, $operation, false);
                }};
            }
            let mut terminator = None;
            match op {
                PUSHK => result!(Operation::Constant(ConstantId(arg as usize))),
                PUSHNIL => result!(Operation::Nil),
                PUSHL | PUSHCELL => result!(Operation::ReadSlot {
                    slot: SlotId(arg as usize),
                    storage: if op == PUSHCELL {
                        Storage::Cell
                    } else {
                        Storage::Local
                    }
                }),
                STOREL | STORECELL => {
                    let value = pop!();
                    effect!(Operation::WriteSlot {
                        slot: SlotId(arg as usize),
                        storage: if op == STORECELL {
                            Storage::Cell
                        } else {
                            Storage::Local
                        },
                        value
                    });
                }
                DECLARE => {
                    let value = pop!();
                    effect!(Operation::DeclareCell {
                        slot: SlotId(arg as usize),
                        value
                    });
                }
                GETUP => result!(Operation::ReadCapture(CaptureId(arg as usize))),
                SETUP => {
                    let value = pop!();
                    effect!(Operation::WriteCapture {
                        capture: CaptureId(arg as usize),
                        value
                    });
                }
                GETGLOBAL => result!(Operation::ReadGlobal(ConstantId(arg as usize))),
                ADD | SUB | MUL | DIV | MOD | POW | EQ | NE | LT | LE | GT | GE | CONCAT | IDIV => {
                    let right = pop!();
                    let left = pop!();
                    let operator = match op {
                        ADD => Binary::Add,
                        SUB => Binary::Subtract,
                        MUL => Binary::Multiply,
                        DIV => Binary::Divide,
                        MOD => Binary::Modulo,
                        POW => Binary::Power,
                        EQ => Binary::Equal,
                        NE => Binary::NotEqual,
                        LT => Binary::Less,
                        LE => Binary::LessEqual,
                        GT => Binary::Greater,
                        GE => Binary::GreaterEqual,
                        CONCAT => Binary::Concat,
                        _ => Binary::FloorDivide,
                    };
                    result!(Operation::Binary {
                        operator,
                        left,
                        right
                    });
                }
                NEG | NOT | LEN => {
                    let value = pop!();
                    let operator = match op {
                        NEG => Unary::Negate,
                        NOT => Unary::Not,
                        _ => Unary::Length,
                    };
                    result!(Operation::Unary { operator, value });
                }
                NEWTABLE => result!(Operation::NewTable(arg)),
                GETINDEX => {
                    let key = pop!();
                    let table = pop!();
                    result!(Operation::Binary {operator:Binary::Index,left:table,right:key});
                }
                SETKEEP | SETINDEX => {
                    let value = pop!();
                    let key = pop!();
                    let table = pop!();
                    effect!(Operation::SetIndex { table, key, value });
                    if op == SETKEEP {
                        values.push(table);
                    }
                }
                EMPTY => result!(Operation::EmptyTuple),
                PACK => {
                    let tail = TupleId(pop!());
                    let fixed = values.split_off(values.len() - arg as usize);
                    result!(Operation::Pack { fixed, tail });
                }
                FIRST | TUPLEGET => {
                    let tuple = TupleId(pop!());
                    result!(Operation::TupleGet {
                        tuple,
                        index: if op == FIRST { 1 } else { arg as usize }
                    });
                }
                VARARGS => result!(Operation::Varargs),
                SETLIST => {
                    let tuple = TupleId(pop!());
                    let table = pop!();
                    effect!(Operation::AppendTuple {
                        table,
                        first: arg as usize,
                        tuple
                    });
                    values.push(table);
                }
                CALL => {
                    let arguments = Arguments::Tuple(TupleId(pop!()));
                    let callee = pop!();
                    result!(Operation::Call {
                        callee,
                        arguments,
                        results: CallResults::Tuple
                    });
                }
                CALL_FIXED => {
                    let arguments = Arguments::Fixed(values.split_off(values.len() - arg as usize));
                    let callee = pop!();
                    result!(Operation::Call {
                        callee,
                        arguments,
                        results: CallResults::Tuple
                    });
                }
                METHOD => {
                    let arguments = TupleId(pop!());
                    let receiver = pop!();
                    result!(Operation::MethodCall {
                        receiver,
                        key: (arg > 0).then_some(ConstantId(arg as usize)),
                        arguments,
                        results: CallResults::Tuple,
                    });
                }
                PREPARE_METHOD => {
                    let receiver = pop!();
                    result!(Operation::PrepareMethod {
                        receiver,
                        key: ConstantId(arg as usize)
                    });
                }
                CLOSURE => result!(Operation::Closure(ChildId(arg as usize))),
                INTERPOLATE => {
                    let arguments = values.split_off(values.len() - arg as usize);
                    let format = pop!();
                    result!(Operation::Interpolate { format, arguments });
                }
                FORPREP => effect!(Operation::ForPrepare(SlotId(arg as usize))),
                FORNEXT => effect!(Operation::ForAdvance(SlotId(arg as usize))),
                FORCHECK => result!(Operation::ForCheck(SlotId(arg as usize))),
                SWAP => {
                    let right = pop!();
                    let left = pop!();
                    values.push(right);
                    values.push(left);
                }
                DROP => {
                    pop!();
                }
                JMP if next[pc].is_some() => {}
                JMP => {
                    terminator = Some(Terminator::Jump(edge(
                        pc,
                        arg as usize - 1,
                        values.clone(),
                    )?))
                }
                JMPIFNOT => {
                    let condition = pop!();
                    terminator = Some(Terminator::Branch {
                        condition,
                        truthy: edge(pc, pc + 1, values.clone())?,
                        falsy: edge(pc, arg as usize - 1, values.clone())?,
                    });
                }
                ANDJMP | ORJMP => {
                    let condition = *values.last().unwrap();
                    let kept = edge(pc, arg as usize - 1, values.clone())?;
                    pop!();
                    let consumed = edge(pc, pc + 1, values.clone())?;
                    let (truthy, falsy) = if op == ANDJMP {
                        (consumed, kept)
                    } else {
                        (kept, consumed)
                    };
                    terminator = Some(Terminator::Branch {
                        condition,
                        truthy,
                        falsy,
                    });
                }
                RET => terminator = Some(Terminator::Return(ReturnValues::Tuple(TupleId(pop!())))),
                RETONE => terminator = Some(Terminator::Return(ReturnValues::One(pop!()))),
                ITERATE => {
                    let id = index.entry[pc].unwrap();
                    let region = &regions[id];
                    let iterator = TupleId(pop!());
                    let bindings = builder.value();
                    let after = Edge {
                        target: Target::Block(map[region.after].unwrap()),
                        arguments: values.clone(),
                        unwind: vec![],
                    };
                    values.push(bindings);
                    let body = Edge {
                        target: Target::Block(map[pc + 2].unwrap()),
                        arguments: values.clone(),
                        unwind: vec![],
                    };
                    terminator = Some(Terminator::Iterate {
                        region: region_map[id].unwrap(),
                        iterator,
                        bindings,
                        body,
                        after,
                    });
                }
                _ => return Err(error(pc, "missing neutral operation")),
            }
            if let Some(target) = next[pc] {
                pc = target;
                continue;
            }
            let terminator = match terminator {
                Some(value) => value,
                None => Terminator::Jump(edge(pc, pc + 1, values)?),
            };
            let region = index.owner[pc].and_then(|id| region_map[id]);
            blocks.push(Block {
                parameters,
                instructions,
                terminator,
                source_line: lines[pc],
                region,
            });
            break;
        }
    }
    let regions = live_regions
        .into_iter()
        .map(|id| {
            let r = &regions[id];
            IterRegion {
                arity: r.arity,
                entry: map[r.entry].unwrap(),
                body: map[r.entry + 2].unwrap(),
                after: map[r.after].unwrap(),
                parent: r.parent.and_then(|id| region_map[id]),
            }
        })
        .collect();
    let mut graph = Graph {
        entry: BlockId(0),
        blocks,
        regions,
        value_count: builder.values,
    };
    super::calls::specialize(&mut graph)?;
    Ok(graph)
}
