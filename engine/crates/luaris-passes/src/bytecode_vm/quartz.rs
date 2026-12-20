//! Continuation VM: cached native operation bundles, capability edges and a
//! per-activation register bank with independent, fresh transition grants.
//! There is no retained numeric instruction tape or generic opcode dispatcher.
//! Native operations remain observable; this is diversity, not runtime secrecy.
use super::*;
mod liveness;
mod shared_driver;
mod call_helpers;

struct BlockPlan {
    start: usize,
    end: usize,
    ticket: u64,
    offset: u64,
    stride: u64,
}

fn identifier(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
fn replace_atom(source: &str, needle: &str, replacement: &str) -> String {
    let mut result = String::new();
    let mut cursor = 0;
    while let Some(relative) = source[cursor..].find(needle) {
        let start = cursor + relative;
        let end = start + needle.len();
        result.push_str(&source[cursor..start]);
        let before = start == 0
            || (!identifier(source.as_bytes()[start - 1])
                && !matches!(source.as_bytes()[start - 1], b'.' | b':'));
        let after = !identifier(*needle.as_bytes().last().unwrap())
            || end == source.len()
            || !identifier(source.as_bytes()[end]);
        result.push_str(if before && after { replacement } else { needle });
        cursor = end;
    }
    result.push_str(&source[cursor..]);
    result
}

fn issue_returns(
    body: &str,
    caps: &str,
    epoch: &str,
    frame: &str,
    ticket_slot: usize,
    mul: u64,
    target_mul: u64,
    add: u64,
) -> String {
    let needle = format!("return {caps}[");
    let mut output = String::new();
    let mut cursor = 0;
    while let Some(relative) = body[cursor..].find(&needle) {
        let start = cursor + relative;
        let index = start + needle.len();
        let end = index + body[index..].find(']').expect("owned capability index");
        output.push_str(&body[cursor..start]);
        let cap = &body[start + 7..=end];
        output.push_str(&format!("return {cap},({epoch}*{mul}+{cap}[{ticket_slot}]*{target_mul}+{add})%{STATE_MOD},{frame}"));
        cursor = end + 1;
    }
    output.push_str(&body[cursor..]);
    output
}

/// Rewrite only the compiler's fresh register identifier. Bracket nesting is
/// handled recursively, so customer table indexing and strings are untouched.
fn bank_addresses(source: &str, register: &str, stride: u64, base: &str) -> String {
    let needle = format!("{register}[");
    let mut result = String::new();
    let mut cursor = 0;
    while let Some(relative) = source[cursor..].find(&needle) {
        let begin = cursor + relative;
        if begin > 0 && identifier(source.as_bytes()[begin - 1]) {
            result.push_str(&source[cursor..begin + needle.len()]);
            cursor = begin + needle.len();
            continue;
        }
        result.push_str(&source[cursor..begin]);
        let expression = begin + needle.len();
        let mut depth = 1;
        let mut end = expression;
        for (offset, byte) in source.as_bytes()[expression..].iter().enumerate() {
            match byte {
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = expression + offset;
                break;
            }
        }
        assert_eq!(depth, 0, "owned register expression must close");
        let inner = bank_addresses(&source[expression..end], register, stride, base);
        let folded = literal_bank_address(&inner, stride, base);
        if let Some((physical, epoch)) = folded {
            result.push_str(&format!("{register}[{physical}+{epoch}]"));
        } else {
            result.push_str(&format!("{register}[(({inner})*{stride}+{base})]"));
        }
        cursor = end + 1;
    }
    result.push_str(&source[cursor..]);
    result
}

/// Partial evaluation of emitter-owned literal slots, before the POST pass
/// freezes parenthesized arithmetic to preserve customer N2E expressions.
/// All intermediates must be exact Lua doubles; dynamic expressions retain the
/// original evaluation order. The physical address and fresh epoch are unchanged.
fn literal_bank_address<'a>(index: &str, stride: u64, base: &'a str) -> Option<(u64, &'a str)> {
    let (offset, epoch) = base.split_once('+')?;
    let (index, offset, epoch) = (index.trim(), offset.trim(), epoch.trim());
    if index.is_empty()
        || !index.bytes().all(|byte| byte.is_ascii_digit())
        || offset.is_empty()
        || !offset.bytes().all(|byte| byte.is_ascii_digit())
        || epoch.is_empty()
        || epoch.as_bytes()[0].is_ascii_digit()
        || !epoch.bytes().all(identifier)
    {
        return None;
    }
    let index = index.parse::<u64>().ok()?;
    let offset = offset.parse::<u64>().ok()?;
    const EXACT: u64 = 1 << 53;
    if index > EXACT || stride > EXACT || offset > EXACT {
        return None;
    }
    let product = index.checked_mul(stride)?;
    let physical = product.checked_add(offset)?;
    (product <= EXACT && physical <= EXACT).then_some((physical, epoch))
}

fn biased_kill_offsets(registers: &[usize], stride: u64) -> Option<Vec<u64>> {
    registers.iter().map(|register| {
        let value=u64::try_from(*register).ok()?.checked_mul(stride)?;
        (value<=1u64<<53).then_some(value)
    }).collect()
}

fn operations(c: &Compiler) -> HashMap<u8, String> {
    let (r, k, i, u) = (&c.rvar, &c.kvar, &c.ivar, &c.uvar);
    let a = format!("{i}[{}]", c.field(1));
    let b = format!("{i}[{}]", c.field(2));
    let d = format!("{i}[{}]", c.field(3));
    let op = |semantic| c.opcodes.encode(semantic);
    let mut bodies:HashMap<_,_>=vec![
        (op(LOADK),format!("{r}[{a}]={k}({b})")),
        (op(LOADBOOL),format!("{r}[{a}]=({b}~=0)")),
        (op(LOADNIL),format!("{r}[{a}]=nil")),
        (op(MOVE),format!("{r}[{a}]={r}[{b}]")),
        (op(GETUP),format!("{r}[{a}]={u}({b},{d})")),
        (op(SETUP),format!("{u}({b},{d},{r}[{a}])")),
        (op(VARARG),format!("{r}[{a}]={}[{b}]",c.vararg_var)),
        (op(GETTABLE),format!("{r}[{a}]={r}[{b}][{r}[{d}]]")),
        (op(SETTABLE),format!("{r}[{a}][{r}[{b}]]={r}[{d}]")),
        (op(NEWTABLE),c.new_table_body(r,&a,&b)),
        (op(SELF),format!("{r}[{a}+1]={r}[{b}] {r}[{a}]={r}[{b}][{k}({d})]")),
        (op(RETNONE),format!("{}={}() return 0",c.ret_slot_var,c.shared.portable_pack)),
        (op(JMP),format!("return {a}")),
        (op(TEST),format!("if not {r}[{a}] then return {b} end")),
        (op(BIN),c.bin_dispatch(r,i)),
        (op(UN),format!("local {}={r}[{d}] local {}={b} if {}==1 then {r}[{a}]=-{} elseif {}==2 then {r}[{a}]=not {} else {r}[{a}]=#{} end",c.operand_left_var,c.selector_var,c.selector_var,c.operand_left_var,c.selector_var,c.operand_left_var,c.operand_left_var)),
    ].into_iter().collect();
    bodies.extend(c.specialized_operation_bodies(r, i));
    bodies.extend(c.extended_operation_bodies(r, k, i, None));
    bodies.extend(c.tuple_operation_bodies(r, i, true));
    // Native cases can finish with any return arity, including nil holes. Their
    // continuation sentinel never becomes a customer return value.
    let results = &c.results_var;
    let args = &c.vararg_var;
    let ret = &c.ret_slot_var;
    let pack = &c.shared.portable_pack;
    let unpack = &c.shared.portable_unpack;
    let failure = c.shared.integrity_failure.as_deref().unwrap_or("error");
    // Continuation-only cases also check their sentinel. This separate arm does
    // not pack a tuple on every generic-iteration state transition.
    let gate = c
        .shared
        .revoked()
        .map(|revoked| format!("if {revoked} then return 0 end"))
        .unwrap_or_default();
    bodies.insert(op(HOSTCASE),format!("if {d}==1 then local {results}={r}[0][{a}]({unpack}({args},1,{args}.n)) {gate} if {results}~={r}[1] then {failure}(\"LUARIS_VM_CASE\",0) end else local {results}={pack}({r}[0][{a}]({unpack}({args},1,{args}.n))) {gate} if {results}[1]~={r}[1] then {ret}={results} return 0 end end if {b}==0 then {ret}=0 return 0 end return {b}"));
    // The common threaded templates populate a return tuple when revocation
    // denies a callback. Quartz's driver checks revocation before reading any
    // return slot, so that write is unnecessary and could repopulate a purged
    // activation. Keep denial entirely outside private mutable state.
    let denied = format!("{ret}={pack}() return 0");
    for body in bodies.values_mut() {
        *body = replace_atom(body, &denied, "return 0");
    }
    bodies
}

fn plan(c: &Compiler) -> Vec<BlockPlan> {
    let count = c.code.len();
    let mut leaders = HashSet::from([1]);
    for (index, row) in c.code.iter().enumerate() {
        if let Some(field) = c.branch_field(row[0]) {
            if row[field] > 0 && row[field] as usize <= count {
                leaders.insert(row[field] as usize);
            }
            if index + 1 < count {
                leaders.insert(index + 2);
            }
        } else if c.is_return_opcode(row[0]) && index + 1 < count {
            leaders.insert(index + 2);
        }
    }
    let mut rng = Rng::new(c.layout_seed ^ 0x5155_4152_545a);
    let mut natural: Vec<_> = leaders.iter().copied().collect();
    natural.sort_unstable();
    for (index, start) in natural.iter().copied().enumerate() {
        let end = natural.get(index + 1).copied().unwrap_or(count + 1);
        let mut split = start;
        loop {
            split += 16 + (rng.next() % 17) as usize;
            if split >= end {
                break;
            }
            leaders.insert(split);
        }
    }
    let mut ordered: Vec<_> = leaders.into_iter().collect();
    ordered.sort_unstable();
    let mut tickets = HashSet::new();
    ordered
        .iter()
        .copied()
        .enumerate()
        .map(|(index, start)| {
            let mut ticket = 1 + rng.next() % (STATE_MOD - 1);
            while !tickets.insert(ticket) {
                ticket = 1 + rng.next() % (STATE_MOD - 1);
            }
            BlockPlan {
                start,
                end: ordered.get(index + 1).copied().unwrap_or(count + 1),
                ticket,
                offset: 1024 + rng.next() % 1_048_576,
                stride: 3 + rng.next() % 29,
            }
        })
        .collect()
}

/// A potentially user-defined operator must finish before writing private bank
/// state. If its metamethod revoked the build, no purged record is repopulated.
fn guard_writes(body: &str, r: &str, gate: &str, temp: &str) -> String {
    if gate.is_empty() {
        return body.to_owned();
    }
    let ast = parse(body).expect("owned Quartz operation");
    let locals = crate::scope::resolve(&ast, 0);
    let gate_ast = parse(gate).expect("owned Quartz revocation gate");
    let gate_tokens = gate_ast.nodes().stmts().next().unwrap().tokens()
        .map(|token| token.token().to_string()).collect::<Vec<_>>();
    // Fixed call templates already check revocation after each authenticated
    // read/call. A lexical-local read cannot invoke user code between that check
    // and the following private-bank assignment. Repeating the same gate in a
    // second wrapper only enlarges every native bundle; do not carry this proof
    // across intervening statements, branches or an unproven/global read.
    struct Prechecked<'a> {
        locals: &'a HashMap<usize, String>,
        gate: &'a [String],
        copies: HashSet<usize>,
    }
    impl full_moon::visitors::Visitor for Prechecked<'_> {
        fn visit_block(&mut self, block: &Block) {
            let mut checked = false;
            for statement in block.stmts() {
                if checked {
                    if let Stmt::Assignment(binding) = statement {
                        if binding.variables().len() == 1 && binding.expressions().len() == 1 {
                            if let Some(Expression::Var(Var::Name(name))) = binding.expressions().iter().next() {
                                if self.locals.contains_key(&name.token().start_position().bytes()) {
                                    self.copies.insert(binding.start_position().unwrap().bytes());
                                }
                            }
                        }
                    }
                }
                checked = statement.tokens().map(|token| token.token().to_string())
                    .eq(self.gate.iter().cloned());
            }
        }
    }
    let mut prechecked = Prechecked { locals: &locals, gate: &gate_tokens, copies: HashSet::new() };
    full_moon::visitors::Visitor::visit_ast(&mut prechecked, &ast);
    struct Guard<'a> {
        register: &'a str,
        gate: &'a str,
        temp: &'a str,
        prechecked: HashSet<usize>,
        depth: usize,
    }
    impl Guard<'_> {
        fn guarded(&self, statement: &Stmt) -> Option<Vec<Stmt>> {
            let Stmt::Assignment(binding) = statement else { return None };
            if binding.variables().len() != 1 || binding.expressions().len() != 1 {
                return None;
            }
            let Some(Var::Expression(var)) = binding.variables().iter().next() else { return None };
            if !matches!(var.prefix(),Prefix::Name(name) if name.token().to_string()==self.register)
                || var.suffixes().count() != 1
                || self.prechecked.contains(&binding.start_position().unwrap().bytes())
            {
                return None;
            }
            let (temp, gate, value) = (self.temp, self.gate, binding.expressions().iter().next().unwrap());
            // Same evaluation, gate and write order. At the bundle's own level the
            // block declares one `temp` local (see `block_prologue`); nested functions keep a scoped one.
            let source = if self.depth == 0 {
                format!("{temp}={value} {gate} {var}={temp}\n")
            } else {
                format!("do local {temp}={value} {gate} {var}={temp} end\n")
            };
            Some(parse(&source).expect("owned guarded bank write").nodes().stmts().cloned().collect())
        }
    }
    impl VisitorMut for Guard<'_> {
        fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
            self.depth += 1;
            body
        }
        fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
            self.depth -= 1;
            body
        }
        fn visit_block_end(&mut self, block: Block) -> Block {
            let (statements, last) = crate::util::take_block_statements(block);
            let mut spliced = Vec::with_capacity(statements.len());
            for (statement, separator) in statements {
                match self.guarded(&statement) {
                    Some(replacement) => spliced.extend(replacement.into_iter().map(|statement| (statement, None))),
                    None => spliced.push((statement, separator)),
                }
            }
            Block::new().with_stmts(spliced).with_last_stmt(last)
        }
    }
    print(
        &Guard {
            register: r,
            gate,
            temp,
            prechecked: prechecked.copies,
            depth: 0,
        }
        .visit_ast(ast),
    )
}

/// Whole-identifier occurrence (over-approximates: field names and strings also count).
fn mentions(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(start, _)| {
        let end = start + name.len();
        (start == 0 || !identifier(code.as_bytes()[start - 1]))
            && (end == code.len() || !identifier(code.as_bytes()[end]))
    })
}

/// A row needs its own `do ... end` only for top-level locals or a final return/break.
fn needs_scope(body: &str) -> bool {
    let ast = parse(body).expect("owned Quartz operation");
    // A leading parenthesis could continue the previous row as a call.
    body.trim_start().starts_with('(')
        || ast.nodes().last_stmt().is_some()
        || ast.nodes().stmts().any(|statement| matches!(statement, Stmt::LocalAssignment(_) | Stmt::LocalFunction(_)))
}

/// Native bundles declare only the frame fields and guard temporary they use.
/// Frame slots are plain private table reads, so omitting unused ones is unobservable.
fn block_prologue(code: &str, temp: &str, frame: &str, fields: &[(&str, usize)]) -> String {
    let used = |name: &str| mentions(code, name);
    let mut prologue = String::new();
    if used(temp) {
        prologue.push_str(&format!("local {temp}\n"));
    }
    let (names, reads): (Vec<_>, Vec<_>) = fields
        .iter()
        .filter(|(name, _)| used(name))
        .map(|(name, slot)| (name.to_string(), format!("{frame}[{slot}]")))
        .unzip();
    if !names.is_empty() {
        prologue.push_str(&format!("local {}={}\n", names.join(","), reads.join(",")));
    }
    prologue
}

/// A fixed result shape is useful only when every reachable return proves it.
/// The frontend appends a defensive RETNONE after the source body; unreachable
/// tails do not change a real scalar return into a dynamic tuple. Unknown native
/// cases, tail calls and expanded results deliberately retain the generic path.
fn fixed_return_arity(c: &Compiler) -> Option<usize> {
    let opcode = |semantic| i64::from(c.opcodes.encode(semantic));
    let mut pending = vec![1usize];
    let mut visited = HashSet::new();
    let mut arity = None;
    while let Some(pc) = pending.pop() {
        if !visited.insert(pc) { continue; }
        let row = c.code.get(pc.checked_sub(1)?)?;
        if row[0] == opcode(HOSTCASE) { return None; }
        if c.is_return_opcode(row[0]) {
            let count = if row[0] == opcode(RETNONE) { 0 }
                else if row[0] == opcode(RET) && row[4] == 0 && (0..=16).contains(&row[2]) { row[2] as usize }
                else { return None; };
            if arity.is_some_and(|previous| previous != count) { return None; }
            arity = Some(count);
            continue;
        }
        if let Some(field) = c.branch_field(row[0]) {
            let target = usize::try_from(row[field]).ok()?;
            if target == 0 || target > c.code.len() { return None; }
            pending.push(target);
        }
        if row[0] != opcode(JMP) { pending.push(pc+1); }
    }
    arity
}

pub(super) fn render(c: &Compiler) -> String {
    let mut reserved = HashSet::new();
    c.shared.reserved_names(&mut reserved);
    reserved.extend(c.locals.iter().map(|(name, _)| name.clone()));
    // Closure factories are expressions, not names.
    reserved.extend(c.captures.iter().filter(|name| name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')).cloned());
    reserved.extend(c.params_snapshot.iter().map(|(name, _)| name.clone()));
    // Existing operation bodies reference these compiler-owned locals.
    reserved.extend(
        [
            &c.rvar,
            &c.kvar,
            &c.cvar,
            &c.pcvar,
            &c.ivar,
            &c.ovar,
            &c.uvar,
            &c.vararg_var,
            &c.decoded_pc_var,
            &c.next_pc_var,
            &c.state_key_var,
            &c.state_witness_var,
            &c.witness_counter_var,
            &c.key_mask_var,
            &c.integrity_const_var,
            &c.layout_seal_var,
            &c.lane_var,
            &c.ret_slot_var,
            &c.dummy_var,
            &c.call_base_var,
            &c.arg_count_var,
            &c.result_count_var,
            &c.args_var,
            &c.loop_index_var,
            &c.results_var,
            &c.operand_left_var,
            &c.operand_right_var,
            &c.selector_var,
            &c.capture_setter_var,
        ]
        .into_iter()
        .cloned(),
    );
    let mut names = NameGen::new(c.layout_seed ^ 0x5155_4152_545a_4142, reserved);
    let frame = names.fresh();
    let blocks = names.fresh();
    let caps = names.fresh();
    let layouts = names.fresh();
    let context = names.fresh();
    let witnesses = names.fresh();
    let drive = names.fresh();
    let prototype = names.fresh();
    let epoch = names.fresh();
    let bank_epoch = names.fresh();
    let previous = names.fresh();
    let edge = names.fresh();
    let target = names.fresh();
    let layout = names.fresh();
    let scratch = names.fresh();
    let cursor = names.fresh();
    let old_base = names.fresh();
    let old_stride = names.fresh();
    let index = names.fresh();
    let value = names.fresh();
    let invocation = names.fresh();
    let bank_unpack = names.fresh();
    let unpack_values = names.fresh();
    let inputs = names.fresh();
    let issued = names.fresh();
    let issued_frame = names.fresh();
    let initial_registers = names.fresh();
    let mut rng = Rng::new(c.layout_seed ^ 0x5155_4152_545a_534c);
    // One build's constructor vocabulary can share native code without hot
    // descriptor-index lookups. Tickets, contexts, readers and activation
    // counters remain prototype-private; the schema changes between builds.
    let driver_seed = shared_driver::seed(c);
    let mut schema_rng = Rng::new(if c.shared.executor.is_some() { driver_seed } else { c.layout_seed ^ 0x5155_4152_545a_534c });
    let mut slots = [1, 2, 3, 4, 5, 6, 7];
    schema_rng.shuffle(&mut slots);
    let [bank_slot, k_slot, u_slot, arg_slot, epoch_slot, ret_slot, cursor_slot] = slots;
    let mut cap_slots = [1, 2, 3, 4, 5];
    schema_rng.shuffle(&mut cap_slots);
    let [issuer_slot, target_slot, ticket_slot, context_slot, kill_slot] = cap_slots;
    let bank_epoch_slot = 8 + schema_rng.next() % 8;
    // Iteration re-entry stores its sub-driver beside the bank epoch. Derive the
    // slot without drawing from the schema stream, so other layouts stay stable.
    let sub_slot = 8 + (bank_epoch_slot - 8 + 1 + driver_seed % 7) % 8;
    let iterates = c.code.iter().any(|row| row[0] == i64::from(c.opcodes.encode(ITERATE)));
    // A nonzero modular translation has no fixed point: adjacent transitions,
    // including self-loops and wraparound, always use different bank epochs.
    let epoch_delta = 1 + schema_rng.next() % (STATE_MOD - 1);
    let witness_mul = 17 + schema_rng.next() % 101;
    let witness_add = 1 + schema_rng.next() % (STATE_MOD - 1);
    let grant_mul = 31 + schema_rng.next() % 89;
    let grant_target = 17 + schema_rng.next() % 101;
    let grant_add = 1 + schema_rng.next() % (STATE_MOD - 1);
    let result_base = 16 + (schema_rng.next() % 16) as usize;
    let failure = c.shared.integrity_failure.as_deref().unwrap_or("error");
    let r = &c.rvar;
    let k = &c.kvar;
    let u = &c.uvar;
    let args = &c.vararg_var;
    let unpack = &c.shared.portable_unpack;
    let owned = c
        .shared
        .revocation_state
        .as_ref()
        .map(|state| format!("{state}.v"))
        .unwrap_or_else(|| "nil".to_owned());
    let own = |table: &str| {
        c.shared
            .revocation_state
            .as_ref()
            .map(|state| format!("{state}.v[{table}]=true\n"))
            .unwrap_or_default()
    };
    let revoked = c.shared.revoked();
    let deny = revoked
        .as_ref()
        .map(|condition| format!("if {condition} then return end\n"))
        .unwrap_or_default();
    let block_gate = revoked
        .as_ref()
        .map(|condition| format!("if {condition} then return 0 end\n"))
        .unwrap_or_default();
    let mut plans = plan(c);
    // Keep one physical mapping during an activation. Re-keying every edge
    // forces sparse-table churn and three value-copy loops even on tiny blocks.
    // The bank changes between activations; continuation epochs and grants
    // remain fresh at every edge, independently of the physical mapping.
    let (bank_offset, bank_stride) = if c.shared.executor.is_some() {
        (1024 + schema_rng.next() % 1_048_576, 3 + schema_rng.next() % 29)
    } else { (plans[0].offset, plans[0].stride) };
    for block in &mut plans {
        block.offset = bank_offset;
        block.stride = bank_stride;
    }
    let live = liveness::analyze(c, &plans);
    let start_ticket = plans[0].ticket;
    let lookup: HashMap<_, _> = plans
        .iter()
        .map(|block| (block.start, block.ticket))
        .collect();
    // Parse and guard each used semantic template once, before literal operand
    // specialization. Large functions no longer construct a CST per row.
    let semantics: HashMap<_, _> = (1..=OPCODE_COUNT as u8)
        .map(|semantic| (i64::from(c.opcodes.encode(semantic)), semantic))
        .collect();
    let used: HashSet<_> = c.code.iter().map(|row| row[0] as u8).collect();
    let bodies: HashMap<_, _> = operations(c)
        .into_iter()
        .filter(|(wire, _)| used.contains(wire))
        .map(|(wire, body)| {
            let semantic = semantics[&i64::from(wire)];
            let pure = matches!(
                semantic,
                LOADK
                    | LOADBOOL
                    | LOADNIL
                    | MOVE
                    | NEWTABLE
                    | VARARG
                    | VARARG_PACK
                    | JMP
                    | TEST
                    | RET
                    | RETNONE
            );
            let body = if pure {
                body
            } else {
                guard_writes(&body, r, &block_gate, &value)
            };
            let scoped = needs_scope(&body);
            (wire, (body, scoped))
        })
        .collect();
    let mut initializer=format!("local {blocks},{caps},{layouts},{context},{witnesses}={{}},{{}},{{}},{{}},{{}}\n{}{}{}{}{}",own(&blocks),own(&caps),own(&layouts),own(&context),own(&witnesses));
    let bank_layout=names.fresh();
    initializer.push_str(&format!("--QUARTZ_BANK_LAYOUT\nlocal {bank_layout}={{{bank_offset},{bank_stride}}}\n{}",own(&bank_layout)));
    if c.shared.executor.is_none() {initializer.push_str(&format!("local {invocation}=0\n"));}
    let initial_needed = &live.inputs[&plans[0].start];
    let initialization = if c
        .params_snapshot
        .iter()
        .all(|(_, register)| *register < bank_offset as usize)
    {
        // Raw parameters occupy the first registers. The seeded bank starts
        // above every raw slot, so each needed value can move directly without
        // scratch storage or a runtime loop; nil holes remain absent entries.
        c.params_snapshot
            .iter()
            .map(|(_, register)| {
                let copied = if initial_needed.contains(register) {
                    format!(
                        "{r}[{}+{old_base}]={r}[{register}]\n",
                        register * bank_stride as usize
                    )
                } else {
                    String::new()
                };
                format!("{copied}{r}[{register}]=nil\n")
            })
            .collect::<String>()
    } else {
        let initial_inputs = names.fresh();
        let registers = c
            .params_snapshot
            .iter()
            .map(|(_, register)| register.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let needed = c
            .params_snapshot
            .iter()
            .filter(|(_, register)| initial_needed.contains(register))
            .map(|(_, register)| register.to_string())
            .collect::<Vec<_>>()
            .join(",");
        initializer.push_str(&format!(
            "local {initial_registers}={{{registers}}}\nlocal {initial_inputs}={{{needed}}}\n{}{}",
            own(&initial_registers),
            own(&initial_inputs)
        ));
        format!("local {inputs}={initial_inputs}\nfor {index}=1,#{inputs} do {scratch}[{index}+64]={r}[{inputs}[{index}]] end\nfor {index}=1,#{initial_registers} do {r}[{initial_registers}[{index}]]=nil end\nfor {index}=1,#{inputs} do {r}[{inputs}[{index}]*{old_stride}+{old_base}]={scratch}[{index}+64] {scratch}[{index}+64]=nil end\n")
    };
    let codec_seed = c.layout_seed % STATE_MOD;
    let codec_key = (c
        .shared
        .context_value
        .as_ref()
        .map(|_| c.shared.context_expected)
        .unwrap_or(0)
        + c.initial_state_key)
        % STATE_MOD;
    let key_expression = c
        .shared
        .context_value
        .as_ref()
        .map(|name| format!("({name}+{})%{STATE_MOD}", c.initial_state_key))
        .unwrap_or_else(|| c.initial_state_key.to_string());
    let constants = vm_codec::seal_constants(&c.consts, codec_key, codec_seed);
    initializer.push_str(&format!(
        "local {k}={}[2]({{{constants}}},{key_expression},{codec_seed},{owned},true)\n",
        c.shared.codec
    ));
    // Only generic, variable-width returns need this gatherer. Fixed calls and
    // operations continue to access bank cells directly without proxy tables.
    let bank_unpack_definition=format!("local function {bank_unpack}({r},{old_base},{old_stride},{index},{value})--QUARTZ_BANK_GATHERER\nlocal {unpack_values}={{}} for {cursor}={index},{value} do {unpack_values}[{cursor}-{index}+1]={r}[{cursor}*{old_stride}+{old_base}] end return {unpack}({unpack_values},1,{value}-{index}+1) end\n");
    let call_helpers=call_helpers::emit(c,&mut names,&frame,bank_slot,bank_stride,&block_gate,&mut initializer);
    let mut edges = Vec::<(usize, u64, u64)>::new();
    let mut edge_map = HashMap::<(u64, u64), usize>::new();
    let mut edge_for = |source: u64, destination: u64| -> String {
        if destination == 0 {
            return "0".to_owned();
        }
        let next = edge_map.len() + 1;
        let id = *edge_map.entry((source, destination)).or_insert_with(|| {
            edges.push((next, source, destination));
            next
        });
        format!("{caps}[{id}]")
    };
    let initial_edge = edge_for(0, start_ticket);
    rng.shuffle(&mut plans);
    for block in &plans {
        let base = format!("0+{bank_epoch}");
        let mut code = String::new();
        let mut terminated = false;
        // The cursor is an activation-private plain table. Native operations,
        // calls and yields cannot change its line; repeated stores of the same
        // known line within this block are redundant. Do not carry the proof
        // across a block entry, an unmapped row or a native HOSTCASE boundary.
        let mut last_source_line = None;
        for logical in block.start..block.end {
            let row = &c.code[logical - 1];
            if row[0] == i64::from(c.opcodes.encode(ITERATE)) {
                // The real native loop keeps __iter, __call, locked metatables,
                // yields and the caller's thread exact; each step re-enters the
                // body blocks through the authenticated sub-driver.
                let entry = edge_for(block.ticket, lookup[&(logical + 1)]);
                let after = lookup[&(row[3] as usize)];
                let exit = edge_for(block.ticket, after);
                let [function, state, control, status] = [(); 4].map(|_| names.fresh());
                let variables = (0..row[2]).map(|_| names.fresh()).collect::<Vec<_>>();
                let stores = variables
                    .iter()
                    .enumerate()
                    .map(|(offset, variable)| format!("{r}[{}]={variable} ", row[1] + 3 + offset as i64))
                    .collect::<String>();
                let body = format!(
                    "local {function},{state},{control}={r}[{}],{r}[{}],{r}[{}] local {status}=2\nfor {} in {function},{state},{control} do\n{block_gate}{stores}{status}={frame}[{sub_slot}]({frame},{entry},{},{after}) if {status}~=1 then break end {status}=2\nend\nif {status}==3 then return 0 end\nreturn {exit}",
                    row[1], row[1] + 1, row[1] + 2, variables.join(","), block.ticket
                );
                let body = bank_addresses(&body, r, block.stride, &base);
                let body = issue_returns(&body, &caps, &epoch, &frame, ticket_slot, grant_mul, grant_target, grant_add);
                if let Some(line) = c.source_lines.get(logical - 1).copied().filter(|line| *line > 0) {
                    code.push_str(&format!("{frame}[{cursor_slot}][1]={line}\n"));
                }
                code.push_str(&format!("do {body}\nend\n"));
                terminated = true;
                break;
            }
            let (template, mut scoped) = bodies
                .get(&(row[0] as u8))
                .expect("every Quartz opcode has native semantics");
            let mut body = template.clone();
            for field in 1..=4 {
                let replacement = if c.branch_field(row[0]) == Some(field) {
                    let destination = lookup.get(&(row[field] as usize)).copied().unwrap_or(0);
                    edge_for(block.ticket, destination)
                } else {
                    row[field].to_string()
                };
                body = replace_atom(
                    &body,
                    &format!("{}[{}]", c.ivar, c.field(field)),
                    &replacement,
                );
            }
            body = replace_atom(&body, &c.ret_slot_var, &format!("{frame}[{ret_slot}]"));
            let semantic = semantics[&row[0]];
            if let Some(helper)=call_helpers.get(&(row[0] as u8)) {
                if let Some((physical,_))=literal_bank_address(&row[1].to_string(),block.stride,&base) {
                    body=format!("if not {helper}({frame},{physical}+{bank_epoch},{}) then return 0 end",row[2]);
                    scoped = false;
                }
            } else if semantic == RET && row[4] == 0 && row[2] <= 16 {
                scoped = true;
                body = format!("{frame}[{ret_slot}]={} ", row[2]);
                for position in 0..row[2] {
                    body.push_str(&format!(
                        "{frame}[{}]={r}[{}] ",
                        result_base + position as usize,
                        row[1] + position
                    ));
                }
                body.push_str("return 0");
            } else if semantic == RETNONE {
                body = format!("{frame}[{ret_slot}]=0 return 0");
                scoped = true;
            }
            // Address arithmetic does not alter the evaluation order of any
            // customer operand; the bank is a private plain Lua table.
            body = replace_atom(
                &body,
                &format!("{unpack}({r},"),
                &format!("{bank_unpack}({r},{base},{},", block.stride),
            );
            body = bank_addresses(&body, r, block.stride, &base);
            body = issue_returns(
                &body,
                &caps,
                &epoch,
                &frame,
                ticket_slot,
                grant_mul,
                grant_target,
                grant_add,
            );
            let source_line = c.source_lines.get(logical - 1).copied().filter(|line| *line > 0);
            if let Some(line) = source_line {
                if last_source_line != Some(line) || semantic == HOSTCASE {
                    code.push_str(&format!("{frame}[{cursor_slot}][1]={line}\n"));
                }
            }
            last_source_line = if semantic == HOSTCASE { None } else { source_line };
            let post_gate =
                if matches!(semantic, SETTABLE | CONST_SETTABLE | SETUP | SETLIST_EXPAND) {
                    block_gate.as_str()
                } else {
                    ""
                };
            // A row needs its own scope only for top-level locals or a final return.
            if scoped {
                code.push_str(&format!("do {body}\nend\n{post_gate}"));
            } else {
                code.push_str(&format!("{body}\n{post_gate}"));
            }
            if c.is_return_opcode(row[0])
                || row[0] == i64::from(c.opcodes.encode(JMP))
                || row[0] == i64::from(c.opcodes.encode(HOSTCASE))
            {
                terminated = true;
                break;
            }
        }
        if !terminated {
            code.push_str(&format!(
                "{}\n",
                issue_returns(
                    &format!(
                        "return {}",
                        edge_for(block.ticket, lookup.get(&block.end).copied().unwrap_or(0))
                    ),
                    &caps,
                    &epoch,
                    &frame,
                    ticket_slot,
                    grant_mul,
                    grant_target,
                    grant_add
                )
            ));
        }
        let prologue = block_prologue(&code, &value, &frame, &[
            (r.as_str(), bank_slot), (k.as_str(), k_slot), (u.as_str(), u_slot), (args.as_str(), arg_slot),
            (epoch.as_str(), epoch_slot), (bank_epoch.as_str(), bank_epoch_slot as usize),
        ]);
        initializer.push_str(&format!("{blocks}[{}]=function({frame})--{}\n{prologue}{block_gate}{code}end\n",block.ticket,c.shared.generated_body_marker));
        let layout_expression = format!("{layouts}[{blocks}[{}]]", block.ticket);
        initializer.push_str(&format!("{layout_expression}={bank_layout}\n"));
    }
    let kill_cache = names.fresh();
    let prebiased_kills=biased_kill_offsets(&[c.peak_reg],bank_stride).is_some();
    initializer.push_str(&format!("{}local {kill_cache}={{}}\n{}",if prebiased_kills {"--QUARTZ_PREBIASED_KILLS\n"}else{""},own(&kill_cache)));
    // Capabilities share one constructor helper: the same table shape, field
    // order, block reads and owner registration as the unrolled statements.
    let edge_helper = (edges.len() >= 3).then(|| {
        let [helper, id, source, destination, kills, edge] = [(); 6].map(|_| names.fresh());
        initializer.push_str(&format!("local function {helper}({id},{source},{destination},{kills})--{}\nlocal {edge}={{[{issuer_slot}]={source},[{target_slot}]={blocks}[{destination}],[{ticket_slot}]={destination},[{context_slot}]={context},[{kill_slot}]={kills}}}\n{caps}[{id}]={edge}\n{}end\n", c.shared.generated_body_marker, own(&edge)));
        helper
    });
    let mut kill_lists = HashMap::<Vec<usize>, String>::new();
    for (id, source, destination) in &edges {
        let mut killed = Vec::new();
        if *source != 0 {
            let from = plans.iter().find(|block| block.ticket == *source).unwrap();
            let to = plans
                .iter()
                .find(|block| block.ticket == *destination)
                .unwrap();
            let needed: HashSet<_> = live.inputs[&to.start].iter().copied().collect();
            killed.extend(
                live.inputs[&from.start]
                    .iter()
                    .chain(&live.touched[&from.start])
                    .copied()
                    .filter(|register| !needed.contains(register)),
            );
            killed.sort_unstable();
            killed.dedup();
        }
        let kills = if let Some(list) = kill_lists.get(&killed) {
            list.clone()
        } else {
            let list = format!("{kill_cache}[{}]", kill_lists.len() + 1);
            let stored=if prebiased_kills {
                biased_kill_offsets(&killed,bank_stride).expect("live registers remain within the compiler bank extent")
            } else {killed.iter().map(|register|*register as u64).collect()};
            initializer.push_str(&format!(
                "{list}={{{}}}\n{}",
                stored
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                own(&list)
            ));
            kill_lists.insert(killed, list.clone());
            list
        };
        if let Some(helper) = &edge_helper {
            let source = if *source == 0 { "false".to_owned() } else { format!("{blocks}[{source}]") };
            initializer.push_str(&format!("{helper}({id},{source},{destination},{kills})\n"));
        } else {
            let source = if *source == 0 {
                "false".to_owned()
            } else {
                format!("{blocks}[{source}]")
            };
            initializer.push_str(&format!("{caps}[{id}]={{[{issuer_slot}]={source},[{target_slot}]={blocks}[{destination}],[{ticket_slot}]={destination},[{context_slot}]={context},[{kill_slot}]={kills}}}\n{}",own(&format!("{caps}[{id}]"))));
        }
        if c.config.intense_structure {
            initializer.push_str(&format!("{witnesses}[{caps}[{id}]]=({destination}*{witness_mul}+{witness_add})%{STATE_MOD}\n"));
        }
    }
    if c.config.decoy_block_count > 0 {
        let factory = names.fresh();
        let left = names.fresh();
        let right = names.fresh();
        let finish = if c.config.poison_decoys {
            format!("{failure}(\"QUARTZ_DECOY\",0)")
        } else {
            format!("{frame}[{result_base}]={value} {frame}[{ret_slot}]=0 return 0")
        };
        let source = format!("local function {factory}({left},{right})--{}\nreturn function({frame})--{}\n--QUARTZ_DECOY_BODY\n{block_gate}local {value}=({frame}[{epoch_slot}]*{left}+{right})%{STATE_MOD} {value}=({value}*{value}+{left})%{STATE_MOD}\n{finish}\nend\nend\n",c.shared.generated_body_marker,c.shared.generated_body_marker);
        // Each prototype keeps its own decoy factory: sharing one per build would let a
        // single search enumerate every decoy in the program.
        initializer.push_str(&source);
        let mut tickets = plans
            .iter()
            .map(|block| block.ticket)
            .collect::<HashSet<_>>();
        let mut rows = String::new();
        for _ in 0..c.config.decoy_block_count {
            let mut ticket = 1 + rng.next() % (STATE_MOD - 1);
            while !tickets.insert(ticket) {
                ticket = 1 + rng.next() % (STATE_MOD - 1);
            }
            let salt = 17 + rng.next() % 101;
            let add = 1 + rng.next() % (STATE_MOD - 1);
            let offset = 1024 + rng.next() % 1_048_576;
            let stride = 3 + rng.next() % 29;
            rows.push_str(&format!("--QUARTZ_DECOY_SLOT\n{ticket},{salt},{add},{offset},{stride},\n"));
        }
        // One data row per decoy instead of three unrolled statements. The loop
        // stores the same closures, layouts and owner registrations in the same order.
        let (list, row, decoy, decoy_layout) = (names.fresh(), names.fresh(), names.fresh(), names.fresh());
        initializer.push_str(&format!(
            "do local {list}={{\n{rows}}}\nfor {row}=1,{},5 do\nlocal {decoy}={factory}({list}[{row}+1],{list}[{row}+2])\n--QUARTZ_DECOY_STORE\n{blocks}[{list}[{row}]]={decoy}\nlocal {decoy_layout}={{{list}[{row}+3],{list}[{row}+4]}}\n{layouts}[{decoy}]={decoy_layout}\n{}end end\n",
            5 * usize::from(c.config.decoy_block_count),
            own(&decoy_layout)
        ));
    }
    let intense = if c.config.intense_structure {
        format!("if {witnesses}[{edge}]~=({edge}[{ticket_slot}]*{witness_mul}+{witness_add})%{STATE_MOD} then {failure}(\"QUARTZ_WITNESS\",0) end\n")
    } else {
        String::new()
    };
    let numeric_type = c.shared.numeric_type();
    // ConstantArray may seal strings after VM emission. Keep type checks on
    // the hot edge path, but resolve their immutable tags once per prototype.
    // Allocate after other generated names so the existing layouts stay stable.
    let number_tag = names.fresh();
    let table_tag = names.fresh();
    let tags=format!("local {number_tag},{table_tag}=\"number\",\"table\"\n");
    let initial_cap=names.fresh();
    let driver_edge=if c.shared.executor.is_some(){initial_cap.clone()}else{initial_edge.clone()};
    let return_values = if let Some(count) = fixed_return_arity(c) {
        let values = (0..count).map(|position| format!("{frame}[{}]",result_base+position)).collect::<Vec<_>>().join(",");
        format!("--QUARTZ_FIXED_RETURN:{count}\n  if {value}~={count} then {failure}(\"QUARTZ_RETURN\",0) end return {values}")
    } else {
        format!("if {value}==nil then return end if {numeric_type}({value})=={number_tag} then return {unpack}({frame},{result_base},{result_base}+{value}-1) end return {unpack}({value},1,{value}.n)")
    };
    let dead_address=if prebiased_kills {format!("{inputs}[{index}]+{old_base}")}
        else {format!("{inputs}[{index}]*{old_stride}+{old_base}")};
    let driver=format!(r#"
local function {drive}({frame})--{marker}
 local {r},{u},{args},{cursor}={frame}[{bank_slot}],{frame}[{u_slot}],{frame}[{arg_slot}],{frame}[{cursor_slot}]
 local {scratch}={frame}
 {invocation}=({invocation}+1)%{modulus}
 local {epoch}={invocation}
 local {bank_epoch}={bank_offset}+({invocation}*{epoch_delta})%{modulus}
 {frame}[{bank_epoch_slot}]={bank_epoch}
 local {old_base},{old_stride}={bank_epoch},{bank_stride}
 {initialization}
 local {edge},{previous},{issued},{issued_frame}={driver_edge},false,nil,nil
 {deny}
 while true do
  if {edge}[{issuer_slot}]~={previous} or {edge}[{context_slot}]~={context} then {failure}("QUARTZ_CONTINUATION",0) end
  local {target}={edge}[{target_slot}]
  if {blocks}[{edge}[{ticket_slot}]]~={target} then {failure}("QUARTZ_CAPABILITY",0) end
  {intense}
  local {layout}={layouts}[{target}]
  if not {layout} then {failure}("QUARTZ_LAYOUT",0) end
  local {inputs}={edge}[{kill_slot}]
  for {index}=1,#{inputs} do {r}[{dead_address}]=nil end
  {epoch}=({epoch}+{epoch_delta})%{modulus}
  {frame}[{epoch_slot}]={epoch}
  {previous}={target}
  --QUARTZ_ISSUED
  {edge},{issued},{issued_frame}={target}({frame})
  {deny}
  if {frame}[{epoch_slot}]~={epoch} or {frame}[{bank_epoch_slot}]~={bank_epoch} or {frame}[{bank_slot}]~={r} or {frame}[{k_slot}]~={k} or {frame}[{u_slot}]~={u} or {frame}[{arg_slot}]~={args} or {frame}[{cursor_slot}]~={cursor} then {failure}("QUARTZ_FRAME",0) end
  if {edge}==0 then local {value}={frame}[{ret_slot}] {return_values} end
  if {issued_frame}~={frame} or {numeric_type}({edge})~={table_tag} or {numeric_type}({edge}[{ticket_slot}])~={number_tag} or {issued}~=({epoch}*{grant_mul}+{edge}[{ticket_slot}]*{grant_target}+{grant_add})%{modulus} then {failure}("QUARTZ_GRANT",0) end
 end
end
"#,marker=c.shared.generated_body_marker,modulus=STATE_MOD);
    let [sub, sub_loop, sub_after, sub_saved] = [(); 4].map(|_| names.fresh());
    let frame_check = format!("if {frame}[{epoch_slot}]~={epoch} or {frame}[{bank_epoch_slot}]~={bank_epoch} or {frame}[{bank_slot}]~={r} or {frame}[{k_slot}]~={k} or {frame}[{u_slot}]~={u} or {frame}[{arg_slot}]~={args} or {frame}[{cursor_slot}]~={cursor} then {failure}(\"QUARTZ_FRAME\",0) end");
    let grant_check = format!("if {issued_frame}~={frame} or {numeric_type}({edge})~={table_tag} or {numeric_type}({edge}[{ticket_slot}])~={number_tag} or {issued}~=({epoch}*{grant_mul}+{edge}[{ticket_slot}]*{grant_target}+{grant_add})%{STATE_MOD} then {failure}(\"QUARTZ_GRANT\",0) end");
    // Same continuation, capability, kill, frame and grant checks as the main
    // driver, entered from an ITERATE block. It returns 1 to continue, 2 to
    // leave the loop and 3 when the body returned; the bank epoch is shared and
    // the caller's edge epoch is restored before control goes back to it.
    let sub_driver = if iterates { format!(r#"
local function {sub}({frame},{edge},{sub_loop},{sub_after})--{marker}
 local {r},{u},{args},{cursor}={frame}[{bank_slot}],{frame}[{u_slot}],{frame}[{arg_slot}],{frame}[{cursor_slot}]
 local {sub_saved}={frame}[{epoch_slot}]
 {invocation}=({invocation}+1)%{modulus}
 local {epoch}=({sub_saved}+{invocation}*{epoch_delta})%{modulus}
 local {bank_epoch}={frame}[{bank_epoch_slot}]
 local {old_base},{old_stride}={bank_epoch},{bank_stride}
 local {previous},{issued},{issued_frame}={blocks}[{sub_loop}],nil,nil
 {deny}
 while true do
  if {edge}[{issuer_slot}]~={previous} or {edge}[{context_slot}]~={context} then {failure}("QUARTZ_CONTINUATION",0) end
  local {target}={edge}[{target_slot}]
  if {blocks}[{edge}[{ticket_slot}]]~={target} then {failure}("QUARTZ_CAPABILITY",0) end
  {intense}
  local {layout}={layouts}[{target}]
  if not {layout} then {failure}("QUARTZ_LAYOUT",0) end
  local {inputs}={edge}[{kill_slot}]
  for {index}=1,#{inputs} do {r}[{dead_address}]=nil end
  {epoch}=({epoch}+{epoch_delta})%{modulus}
  {frame}[{epoch_slot}]={epoch}
  {previous}={target}
  {edge},{issued},{issued_frame}={target}({frame})
  {deny}
  {frame_check}
  if {edge}==0 then {frame}[{epoch_slot}]={sub_saved} return 3 end
  {grant_check}
  local {value}={edge}[{ticket_slot}]
  if {value}=={sub_loop} then {frame}[{epoch_slot}]={sub_saved} return 1 end
  if {value}=={sub_after} then {frame}[{epoch_slot}]={sub_saved} return 2 end
 end
end
"#,marker=c.shared.generated_body_marker,modulus=STATE_MOD) } else { String::new() };
    let driver = driver + &sub_driver;
    let drive_exports = if iterates { format!("{drive},{sub}") } else { drive.clone() };
    // ConstantArray runs after VM emission. Immutable protocol coefficients
    // must pass through it once in the cached factory, rather than invoking a
    // sealed getter for every physical-bank access and continuation check.
    // Only our bounded vocabulary is eligible; nested customer scopes stay
    // untouched and generated names are checked against the complete AST.
    let coefficients = [
        bank_offset,
        bank_stride,
        epoch_delta,
        STATE_MOD,
        witness_mul,
        witness_add,
        grant_mul,
        grant_target,
        grant_add,
    ]
    .into_iter()
    .filter(|value| *value >= 256)
    .collect::<Vec<_>>();
    if c.shared.executor.is_some() {
        let mut roles=vec![frame.as_str(),blocks.as_str(),layouts.as_str(),context.as_str(),witnesses.as_str(),drive.as_str(),epoch.as_str(),bank_epoch.as_str(),previous.as_str(),edge.as_str(),target.as_str(),layout.as_str(),scratch.as_str(),cursor.as_str(),old_base.as_str(),old_stride.as_str(),index.as_str(),value.as_str(),invocation.as_str(),inputs.as_str(),issued.as_str(),issued_frame.as_str(),initial_registers.as_str(),number_tag.as_str(),table_tag.as_str(),initial_cap.as_str(),r.as_str(),k.as_str(),u.as_str(),args.as_str()];
        if iterates { roles.extend([sub.as_str(),sub_loop.as_str(),sub_after.as_str(),sub_saved.as_str()]); }
        let constructor=shared_driver::intern(c,&driver,&roles,&[&blocks,&layouts,&context,&witnesses,k,&initial_cap,&invocation],&drive_exports,&tags,&coefficients);
        let private_counter=1+(c.layout_seed.rotate_left(23)^0x5155_4152)% (STATE_MOD-1);
        initializer.push_str(&format!("local {drive_exports}={}[{constructor}]({{{blocks},{layouts},{context},{witnesses},{k},{initial_edge},{private_counter}}})\n",c.shared.prototypes));
    } else {
        initializer.insert_str(0,&tags);
        initializer.push_str(&driver);
    }
    // Define the gatherer before any bundle that captures it. Keep its fresh
    // name allocation stable, but omit its code/closure when no specialized
    // operation actually needs a variable-width register-bank unpack.
    if mentions(&initializer, &bank_unpack) {
        initializer.insert_str(0,&bank_unpack_definition);
    }
    initializer.push_str(&format!("return {{{k},{drive_exports}}}\n"));
    let factory = vm_codec::bind_known_coefficients(
        parse(&format!("return function()\n{initializer}\nend"))
            .expect("owned Quartz prototype factory"),
        &coefficients,
        c.layout_seed ^ 0x5155_434f_4546_464e,
    );
    let factory = print(&factory);
    let factory = factory
        .trim()
        .strip_prefix("return ")
        .expect("owned Quartz factory expression")
        .trim();
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        eprintln!("[profile] Quartz prototype: {} instructions, {} blocks, {} factory bytes",c.code.len(),plans.len(),factory.len());
    }
    let mut output = format!(
        "--{}\n--QUARTZ_CONTINUATION_BANK\n",
        c.shared.generated_body_marker
    );
    if let Some(dynamic) = &c.shared.dynamic_environment {
        output.push_str(&dynamic.entry_prefix());
    }
    output.push_str(&deny);
    if c.shared.executor.is_some() {
        let mut program = c
            .shared
            .program
            .lock()
            .expect("shared Quartz prototype cache");
        program.prototypes.push(factory.to_owned());
        output.push_str(&format!(
            "local {prototype}={}[{}]\n",
            c.shared.prototypes,
            program.prototypes.len()
        ));
    } else {
        output.push_str(&format!("local {prototype}=({factory})()\n"));
    }
    output.push_str(&format!("local {k}={prototype}[1]\n"));
    c.activation_prelude(&mut output, true);
    let sub_field = if iterates { format!(",[{sub_slot}]={prototype}[3]") } else { String::new() };
    output.push_str(&format!("local {cursor}={{}}\nlocal {frame}={{[{bank_slot}]={r},[{k_slot}]={k},[{u_slot}]={u},[{arg_slot}]={args},[{cursor_slot}]={cursor}{sub_field}}}\n{}{}",own(&cursor),own(&frame)));
    let call = if c.source_lines.iter().any(|line| *line > 0) {
        c.shared
            .native_source_errors
            .store(true, std::sync::atomic::Ordering::Relaxed);
        format!(
            "{}({prototype}[2],{cursor},{frame})",
            c.shared.native_error_handler()
        )
    } else {
        format!("{prototype}[2]({frame})")
    };
    output.push_str(&format!(
        "return {}\n",
        c.shared
            .dynamic_environment
            .as_ref()
            .map(|dynamic| dynamic.preserve_frame(&call))
            .unwrap_or(call)
    ));
    debug_assert!(parse(&output).is_ok(), "Quartz entry must parse:\n{output}");
    output
}

#[cfg(test)]
mod adversarial;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod iteration_tests;
#[cfg(test)]
mod closure_tests;
