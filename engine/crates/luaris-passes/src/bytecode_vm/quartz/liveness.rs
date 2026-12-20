//! Conservative register liveness over the shared frontend IR. This changes
//! only private state transfer; no customer expression is reordered or removed.
use super::*;
pub(super) struct LiveState {
    pub inputs: HashMap<usize, Vec<usize>>,
    pub touched: HashMap<usize, Vec<usize>>,
}

fn effects(c: &Compiler, row: &[i64; 5]) -> (HashSet<usize>, HashSet<usize>, HashSet<usize>) {
    let semantic = (1..=OPCODE_COUNT as u8)
        .find(|semantic| i64::from(c.opcodes.encode(*semantic)) == row[0])
        .expect("Quartz real semantic opcode");
    let (a, b, d, e) = (
        row[1] as usize,
        row[2] as usize,
        row[3] as usize,
        row[4] as usize,
    );
    let mut read = HashSet::new();
    let mut defined = HashSet::new();
    let mut written = HashSet::new();
    macro_rules! r {
        ($reg:expr) => {{
            read.insert($reg);
        }};
    }
    macro_rules! w {
        ($reg:expr) => {{
            defined.insert($reg);
            written.insert($reg);
        }};
    }
    macro_rules! may {
        ($reg:expr) => {{
            written.insert($reg);
        }};
    }
    match semantic {
        LOADK | LOADBOOL | LOADNIL | NEWTABLE | GETUP | VARARG | VARARG_PACK | LITERAL_SUBTRACT => {
            w!(a);
        }
        MOVE => {
            r!(b);
            w!(a);
        }
        GETTABLE => {
            r!(b);
            r!(d);
            w!(a);
        }
        SETTABLE => {
            r!(a);
            r!(b);
            r!(d);
        }
        SELF => {
            r!(b);
            w!(a);
            w!(a + 1);
        }
        SETUP => {
            r!(a);
        }
        CALL | RETCALL => {
            for register in a..=a + b {
                r!(register);
            }
            if e > 0 {
                r!(e - 1);
            }
            if semantic == CALL {
                if row[3] < 0 {
                    w!(a);
                } else {
                    for register in a..a + d {
                        w!(register);
                    }
                }
            }
        }
        RET => {
            for register in a..a + b {
                r!(register);
            }
            if e > 0 {
                r!(e - 1);
            }
        }
        RETNONE | JMP => {}
        TEST => {
            r!(a);
        }
        BIN => {
            r!(b);
            r!(e);
            w!(a);
        }
        UN => {
            r!(d);
            w!(a);
        }
        FORPREP => {
            for register in a..a + 3 {
                r!(register);
                w!(register);
            }
            may!(a + 3);
        }
        FORLOOP => {
            for register in a..a + 3 {
                r!(register);
            }
            w!(a);
            may!(a + 3);
        }
        CONST_GETTABLE => {
            if b != d {
                r!(b);
            }
            w!(d);
            w!(a);
        }
        CONST_SETTABLE => {
            if a != d {
                r!(a);
            }
            if b != d {
                r!(b);
            }
            w!(d);
        }
        HOSTCASE => {
            r!(0);
            r!(1);
        }
        ITERATE => {
            for register in a..a + 3 {
                r!(register);
            }
            for register in a + 3..a + 3 + b {
                w!(register);
            }
        }
        SETLIST_EXPAND => {
            r!(a);
            r!(d);
        }
        RADIX_ACCUMULATE | LITERAL_POWER_SCALE => {
            r!(a);
            w!(a);
        }
        op if (BINARY_OPCODE_BASE..BINARY_OPCODE_BASE + 14).contains(&op) => {
            r!(b);
            r!(e);
            w!(a);
        }
        op if (UNARY_OPCODE_BASE..UNARY_OPCODE_BASE + 3).contains(&op) => {
            r!(d);
            w!(a);
        }
        op if (CONST_BINARY_BASE..CONST_BINARY_BASE + 14).contains(&op) => {
            if b != d {
                r!(b);
            }
            w!(d);
            w!(a);
        }
        op if (COMPARE_BRANCH_BASE..COMPARE_BRANCH_BASE + 6).contains(&op) => {
            r!(b);
            r!(d);
            w!(a);
        }
        op if (FIXED_CALL_BASE..FIXED_CALL_BASE + 21).contains(&op) => {
            let args = ((op - FIXED_CALL_BASE) / 3) as usize;
            let results = ((op - FIXED_CALL_BASE) % 3) as usize;
            for register in a..=a + args {
                r!(register);
            }
            for register in a..a + results {
                w!(register);
            }
        }
        op if (REGISTER_BINARY_BASE..REGISTER_BINARY_BASE + 14).contains(&op) => {
            r!(e);
            if b != d {
                r!(b);
            }
            w!(d);
            w!(a);
        }
        op if (FIXED_RETCALL_BASE..FIXED_RETCALL_BASE + 7).contains(&op) => {
            for register in a..=a + (op - FIXED_RETCALL_BASE) as usize {
                r!(register);
            }
        }
        op if (REGISTER_CALL_BASE..REGISTER_CALL_BASE + 18).contains(&op)
            || (CONSTANT_CALL_BASE..CONSTANT_CALL_BASE + 18).contains(&op) =>
        {
            let family = if op >= CONSTANT_CALL_BASE {
                CONSTANT_CALL_BASE
            } else {
                REGISTER_CALL_BASE
            };
            let args = 1 + ((op - family) / 3) as usize;
            let results = ((op - family) % 3) as usize;
            if family == REGISTER_CALL_BASE {
                r!(b);
            }
            for register in a..a + args {
                r!(register);
            }
            w!(a + args);
            for register in a..a + results {
                w!(register);
            }
        }
        op if (CONST_COMPARE_BRANCH_BASE..CONST_COMPARE_BRANCH_BASE + 6).contains(&op) => {
            let result = a % 4096;
            let scratch = a / 4096;
            if b != scratch {
                r!(b);
            }
            w!(scratch);
            w!(result);
        }
        _ => panic!("Quartz missing liveness semantics for opcode {semantic}"),
    }
    (read, defined, written)
}

pub(super) fn analyze(c: &Compiler, blocks: &[BlockPlan]) -> LiveState {
    let indices: HashMap<_, _> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let mut uses = Vec::new();
    let mut definitions = Vec::new();
    let mut writes = Vec::new();
    let mut successors = Vec::new();
    for block in blocks {
        let mut used = HashSet::new();
        let mut defined = HashSet::new();
        let mut written = HashSet::new();
        for row in &c.code[block.start - 1..block.end - 1] {
            let (read, def, write) = effects(c, row);
            used.extend(
                read.into_iter()
                    .filter(|register| !defined.contains(register)),
            );
            defined.extend(def);
            written.extend(write);
        }
        let mut next = Vec::new();
        if let Some(row) = c.code.get(block.end.saturating_sub(2)) {
            if let Some(field) = c.branch_field(row[0]) {
                if let Some(index) = indices.get(&(row[field] as usize)) {
                    next.push(*index);
                }
            }
            let unconditional = row[0] == i64::from(c.opcodes.encode(JMP))
                || row[0] == i64::from(c.opcodes.encode(HOSTCASE));
            if !unconditional && !c.is_return_opcode(row[0]) {
                if let Some(index) = indices.get(&block.end) {
                    next.push(*index);
                }
            }
        }
        uses.push(used);
        definitions.push(defined);
        writes.push(written);
        successors.push(next);
    }
    let mut live = vec![HashSet::new(); blocks.len()];
    loop {
        let mut changed = false;
        for index in (0..blocks.len()).rev() {
            let mut input = uses[index].clone();
            for successor in &successors[index] {
                input.extend(
                    live[*successor]
                        .iter()
                        .filter(|register| !definitions[index].contains(register))
                        .copied(),
                );
            }
            if live[index] != input {
                live[index] = input;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut inputs = HashMap::new();
    let mut touched = HashMap::new();
    for (index, block) in blocks.iter().enumerate() {
        let mut input = live[index].iter().copied().collect::<Vec<_>>();
        input.sort_unstable();
        let mut touch = live[index]
            .union(&writes[index])
            .copied()
            .collect::<Vec<_>>();
        touch.sort_unstable();
        inputs.insert(block.start, input);
        touched.insert(block.start, touch);
    }
    LiveState { inputs, touched }
}
