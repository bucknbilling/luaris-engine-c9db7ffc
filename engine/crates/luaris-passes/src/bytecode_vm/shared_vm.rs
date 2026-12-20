//! One execution engine per protected chunk; each closure passes an isolated
//! frame and its own wire alphabet, layout, captures, constants and integrity
//! coefficients. Bootstrap stages deliberately use the independent backend.
use super::*;

#[derive(Debug)]
pub(super) struct Program {
    pub prototypes: Vec<String>,
    pub quartz_drivers: HashMap<String, usize>,
    pub quartz_seed: Option<u64>,
    pub paged_register_bootstrap: bool,
    pub opal_policy: bool,
    weights: [usize; 256],
    decoys: usize,
    sequences: HashMap<Vec<u8>, usize>,
    source_errors: bool,
}
impl Default for Program {
    fn default() -> Self {
        Self {
            prototypes: Vec::new(),
            quartz_drivers: HashMap::new(),
            quartz_seed: None,
            paged_register_bootstrap: false,
            opal_policy: false,
            weights: [0; 256],
            decoys: 0,
            sequences: HashMap::new(),
            source_errors: false,
        }
    }
}

pub(super) fn factory_cache(
    shared: &SharedRuntime,
    names: &mut NameGen,
    cache: &str,
    entries: &str,
    own_result: bool,
) -> (String, String) {
    let builders = names.fresh();
    let table = names.fresh();
    let index = names.fresh();
    let builder = names.fresh();
    let value = names.fresh();
    let failure = shared.integrity_failure.as_deref().unwrap_or("error");
    let pending = format!("{builders}[{index}]");
    let mut owner_check = String::new();
    let mut register_value = String::new();
    let mut register_cache = String::new();
    if let Some(state) = &shared.revocation_state {
        let owner = onyx_owner_expression(shared);
        owner_check = format!("if not ({owner}) then return {failure}(\"LUARIS_VM_INIT\",0) end\n");
        register_cache = format!("if {owner} then {state}.v[{builders}]=true {state}.v[{cache}]=true end\n");
        if own_result {
            register_value = format!("{state}.v[{value}]=true\n{owner_check}if {pending}~=false then return {failure}(\"LUARIS_VM_INIT\",0) end\n");
        }
    }
    // Consume the builder before any callback and publish only while it still owns the slot.
    let source = format!(
        "local {cache}\nlocal {builders}={{{entries}}}\n{cache}=setmetatable({{}},{{__index=function({table},{index})\n\
         {owner_check}local {builder}={pending}\nif not {builder} then {pending}=nil return {failure}(\"LUARIS_VM_INIT\",0) end\n\
         {pending}=false\nlocal {value}={builder}()\n\
         {owner_check}if {pending}~=false then return {failure}(\"LUARIS_VM_INIT\",0) end\n\
         {register_value}{pending}=nil\n{table}[{index}]={value}\nreturn {value}\nend}})\n{register_cache}"
    );
    (source, builders)
}

/// Parse one factory at a time instead of retaining a whole-program lexer buffer.
pub(super) fn prototype_fields(
    shared: &SharedRuntime,
) -> Result<full_moon::ast::punctuated::Punctuated<Field>, Vec<full_moon::Error>> {
    let sources = {
        let mut program = shared.program.lock().expect("shared VM program");
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            let bytes = program
                .quartz_drivers
                .values()
                .map(|&slot| program.prototypes[slot - 1].len())
                .sum::<usize>();
            eprintln!(
                "[profile] Quartz constructors: {} factories, {bytes} bytes",
                program.quartz_drivers.len()
            );
        }
        // All lowering and driver interning is complete before runtime assembly.
        // Release the duplicate constructor text before accumulating factory CSTs.
        program.quartz_drivers = HashMap::new();
        std::mem::take(&mut program.prototypes)
    };
    let count = sources.len();
    let bytes = sources.iter().map(String::len).sum::<usize>();
    let fields = factory_fields(sources)?;
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        eprintln!("[profile] VM prototypes: {count} factories, {bytes} bytes");
    }
    Ok(fields)
}

/// Keep lexer storage bounded to one packet while retaining every emitted token.
pub(super) fn factory_fields(
    sources: Vec<String>,
) -> Result<full_moon::ast::punctuated::Punctuated<Field>, Vec<full_moon::Error>> {
    use full_moon::ast::punctuated::{Pair, Punctuated};
    use full_moon::tokenizer::TokenReference;
    struct Take(Option<Field>);
    impl VisitorMut for Take {
        fn visit_field(&mut self, field: Field) -> Field {
            assert!(
                self.0.is_none(),
                "factory extraction must stop at its outer field"
            );
            self.0 = Some(field);
            Field::NoKey(Expression::Symbol(
                TokenReference::symbol("nil").expect("nil placeholder"),
            ))
        }
    }
    let count = sources.len();
    let mut fields = Punctuated::new();
    for (index, source) in sources.into_iter().enumerate() {
        let mut take = Take(None);
        take.visit_ast(parse(&format!("return {{{source}}}"))?);
        fields.push(Pair::new(
            take.0.expect("factory field"),
            (index + 1 < count).then(|| TokenReference::symbol(",").expect("factory separator")),
        ));
    }
    Ok(fields)
}

/// Only the direct prologue declaration owns this cache; nested scopes may shadow it.
pub(super) fn graft_prototypes(block:Block,binding:&str,fields:full_moon::ast::punctuated::Punctuated<Field>)->Block {
    use full_moon::ast::punctuated::{Pair,Punctuated};
    let (mut statements,last)=crate::util::take_block_statements(block);
    let mut fields=Some(fields);
    for (statement,_) in &mut statements {
        let Stmt::LocalAssignment(node)=statement else {continue;};
        if !node.names().iter().any(|name|name.token().to_string()==binding) {continue;}
        assert!(node.names().len()==1 && node.expressions().len()==1,"one factory binding");
        let Some(Expression::TableConstructor(table))=node.expressions().iter().next() else {panic!("factory placeholder must be a table");};
        assert!(table.fields().is_empty(),"factory placeholder must be empty");
        let table=table.clone().with_fields(fields.take().expect("unique direct factory binding"));
        let mut expressions=Punctuated::new();
        expressions.push(Pair::End(Expression::TableConstructor(table)));
        *node=node.clone().with_expressions(expressions);
    }
    assert!(fields.is_none(),"factory binding must exist");
    Block::new().with_stmts(statements).with_last_stmt(last)
}

#[cfg(test)]
mod factory_graft_tests {
    use super::*;

    fn fixture_runtime() -> SharedRuntime {
        SharedRuntime {
            dynamic_environment:None,codec:"codec".into(),executor:Some("execute".into()),executor_seed:1,executor_lanes:1,
            prototypes:"prototypes".into(),program:Default::default(),onyx:"onyx".into(),onyx_programs:Default::default(),quiet_onyx_revocation:false,
            cells:"cells".into(),cells_check:"__lg_test_check".into(),cells_expected:"__lg_test_expected".into(),cell_programs:Default::default(),
            revocation_state:None,revocation_current_thread:None,integrity_failure:None,context_value:None,context_expected:0,
            portable_pack:"table.pack".into(),portable_unpack:"table.unpack".into(),portable_floor:"math.floor".into(),portable_create:"table.create".into(),portable_format:"string.format".into(),generated_body_marker:"owned".into(),native_source_errors:Default::default(),
        }
    }

    #[test]
    fn factory_cache_denies_recursive_construction_and_never_republishes_after_purge() {
        use crate::onyx_vm::language::tests::execute;
        let mut shared = fixture_runtime();
        shared.revocation_state = Some("owner".into());
        shared.revocation_current_thread = Some("coroutine.running".into());
        for own_result in [false, true] {
            let mut names = NameGen::new(71, HashSet::new());
            let (cache, builders) = factory_cache(&shared, &mut names, "prototype", "", own_result);
            let result = if own_result { "{}" } else { "function() end" };
            let source = format!(r#"
local owner={{r=false,v={{}}}}
{cache}
assert(owner.v[prototype] and owner.v[{builders}])
local function purge()
 owner.r=true
 for object in pairs(owner.v) do for k in pairs(object) do object[k]=nil end end
 owner.v={{}}
end
local function read(i) return prototype[i] end
local runs=0
{builders}[1]=function()
 runs=runs+1
 if runs==1 then local ok=pcall(read,1) assert(not ok) end
 return {result}
end
local ok,why=pcall(read,1)
assert(not ok and why=="LUARIS_VM_INIT" and runs==1 and rawget(prototype,1)==nil)
local cause={{}}
{builders}[2]=function() error(cause,0) end
local ok,why=pcall(read,2)
assert(not ok and why==cause and not pcall(read,2) and rawget(prototype,2)==nil)
local good={result}
local dependency={result}
{builders}[5]=function() return dependency end
{builders}[3]=function() runs=runs+1 assert(read(5)==dependency) return good end
assert(read(3)==good and read(3)==good and runs==2)
{builders}[4]=function() purge() return {result} end
local ok,why=pcall(read,4)
assert(not ok and why=="LUARIS_VM_INIT" and next(prototype)==nil and next(owner.v)==nil)
return true
"#);
            for lua51 in [false, true] {
                assert_eq!(execute(&source, lua51), execute("return true", lua51));
            }
        }
    }

    #[test]
    fn factory_graft_preserves_source_order_nested_tables_and_nil_holes() {
        for factories in [vec![],vec!["function() return nil,false end"],vec!["function(...) local captured={n=select('#',...),...} return function() return captured end end","function() return 2 end"]] {
            // Use the production runtime fields without constructing any program.
            let shared = fixture_runtime();
            {
                let mut program=shared.program.lock().unwrap();
                program.prototypes=factories.iter().map(|source|(*source).to_owned()).collect();
                program.quartz_drivers.insert("compile-only constructor text".to_owned(),1);
                program.quartz_seed=Some(19);
                program.weights[42]=73;
                program.decoys=5;
                program.sequences.insert(vec![1,2],3);
                program.source_errors=true;
            }
            let source="local before={1}\nlocal builders={}\nlocal after=function() return builders end\n";
            let expected=source.replacen("local builders={}\n",&format!("local builders={{{}}}\n",factories.join(",")),1);
            let mut actual=parse(source).unwrap();
            let fields=prototype_fields(&shared).unwrap();
            {
                let program=shared.program.lock().unwrap();
                assert!(program.quartz_drivers.is_empty());
                assert_eq!(program.quartz_drivers.capacity(),0);
                assert!(program.prototypes.is_empty());
                assert_eq!(program.quartz_seed,Some(19));
                assert_eq!(program.weights[42],73);
                assert_eq!(program.decoys,5);
                assert_eq!(program.sequences.get(&vec![1,2]),Some(&3));
                assert!(program.source_errors);
            }
            let block=graft_prototypes(std::mem::take(actual.nodes_mut()),"builders",fields);
            let actual=actual.with_nodes(block);
            assert_eq!(print(&actual),expected);
            assert!(parse(&print(&actual)).is_ok());
        }
    }

    #[test]
    fn factory_graft_ignores_shadowed_names_in_nested_functions_and_blocks() {
        let source="local before=function() local builders={1} return builders end\ndo local builders={2} end\nlocal builders={}\ndo local builders={3} end\nlocal after=function() local builders={4} return builders end\n";
        let factory="function() return nil,false end";
        let sample=parse(&format!("local builders={{{factory}}}")).unwrap();
        let Some(Stmt::LocalAssignment(binding))=sample.nodes().stmts().next() else {unreachable!()};
        let Some(Expression::TableConstructor(table))=binding.expressions().iter().next() else {unreachable!()};
        let mut actual=parse(source).unwrap();
        let block=graft_prototypes(std::mem::take(actual.nodes_mut()),"builders",table.fields().clone());
        let actual=actual.with_nodes(block);
        assert_eq!(print(&actual),source.replacen("local builders={}\n",&format!("local builders={{{factory}}}\n"),1));
    }
}

/// Retained policy is a capability bound to this prototype's constant and
/// instruction readers. Bootstrap descriptors never remain execution policy.
/// Every prototype calls one shared constructor; each still gets its own
/// closure, `choices` table and reader binding, with the same checks and values.
pub(super) fn policy(c: &Compiler, start: usize, constants: &str, reader: &str, owned: &str) -> String {
    c.shared.program.lock().expect("shared VM program").opal_policy = true;
    format!(
        "{}({constants},{reader},{owned},{start},{},{},{},{},{},{},{},{},{},{})",
        c.shared.policy_factory(),
        c.config.instruction_integrity, c.config.state_chaining,
        c.initial_state_key, c.state_mask, c.state_mul, c.state_add,
        c.witness_mul, c.key_witness_mul, c.witness_add, c.config.poison_decoys,
    )
}

/// Defined once in the runtime prologue, after the integrity failure handler.
pub(super) fn policy_factory(shared: &SharedRuntime) -> String {
    let failure = shared.integrity_failure.as_deref().unwrap_or("error");
    format!(
        "local function {}(constants,reader,owned,start,integrity,chaining,key,mask,mul,add,witness,key_witness,witness_add,poison) local choices={{}} if owned then owned[choices]=true end return function(actual_reader,actual_constants) if actual_reader~=reader or actual_constants~=constants then {failure}(\"LUARIS_VM_POLICY\",0) end return start,integrity,chaining,key,mask,mul,add,witness,key_witness,witness_add,poison,choices end end\n",
        shared.policy_factory()
    )
}

fn engine_map(seed: u64) -> OpcodeMap {
    OpcodeMap::new(&mut Rng::new(seed ^ 0xB17E_C0DE), 64)
}

pub(super) fn descriptor(c: &Compiler, seal: u64, start: usize) -> String {
    let map = engine_map(c.shared.executor_seed);
    let used = c
        .code
        .iter()
        .map(|row| row[0] as u8)
        .collect::<HashSet<_>>();
    let mut pairs = (1..=OPCODE_COUNT as u8)
        .filter(|semantic| used.contains(&c.opcodes.encode(*semantic)))
        .map(|semantic| format!("[{}]={}", c.opcodes.encode(semantic), map.encode(semantic)))
        .collect::<Vec<_>>();
    for (index, wire) in c.opcodes.decoys.iter().enumerate() {
        pairs.push(format!("[{wire}]={}", map.decoys[index]));
    }
    let numbers = |values: &[u64]| {
        values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let context = if c.shared.context_value.is_some() {
        c.shared.context_expected
    } else {
        0
    };
    // Metadata contains only frame-specific encoding state. No closure's
    // registers, varargs, return slot or captured cells are shared with another.
    let metadata = format!(
        "{{{start},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}}}",
        c.config.instruction_integrity,
        c.opcode_slot_mul,
        c.opcode_slot_add,
        c.instruction_index_mul,
        c.instruction_tag_add,
        context * c.instruction_context_mul + seal * c.instruction_layout_mul,
        c.config.state_chaining,
        c.initial_state_key,
        c.state_mul,
        c.state_add,
        c.state_mask,
        c.witness_mul,
        c.key_witness_mul,
        c.witness_add,
        c.config.poison_decoys,
        c.config.dispatch_lanes,
        c.config.intense_structure
    );
    format!(
        "{{{}}},{{{}}},{{{}}},{metadata}",
        c.field_layout
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(","),
        pairs.join(","),
        numbers(&c.instruction_field_mul)
    )
}

pub(super) fn entry(c: &Compiler, _seal: u64, _start: usize) -> String {
    let weights = c.opcode_weights();
    let mut program = c.shared.program.lock().expect("shared VM program");
    program.decoys = program.decoys.max(c.opcodes.decoys.len());
    for semantic in 1..=OPCODE_COUNT as u8 {
        program.weights[semantic as usize] += weights[c.opcodes.encode(semantic) as usize];
    }
    if c.shared.executor_lanes == 4 {
        let semantics = (1..=OPCODE_COUNT as u8)
            .map(|semantic| (c.opcodes.encode(semantic), semantic))
            .collect::<HashMap<_, _>>();
        let mut depth_delta = vec![0i64; c.code.len() + 1];
        for (index, row) in c.code.iter().enumerate() {
            if let Some(field) = c.branch_field(row[0]) {
                if row[field] > 0 && row[field] as usize <= index + 1 {
                    depth_delta[row[field] as usize - 1] += 1;
                    depth_delta[index + 1] -= 1;
                }
            }
        }
        let mut depth = 0;
        let row_weights = depth_delta
            .iter()
            .take(c.code.len())
            .map(|delta| {
                depth += delta;
                1usize << (depth.clamp(0, 2) * 6)
            })
            .collect::<Vec<_>>();
        for width in [4, 8] {
            for (start, rows) in c.code.windows(width).enumerate() {
                // Only straight-line operations may share a dispatch. Every
                // original instruction and tag remains in the sealed program.
                if rows
                    .iter()
                    .any(|row| c.branch_field(row[0]).is_some() || c.is_return_opcode(row[0]))
                {
                    continue;
                }
                let sequence = rows.iter().map(|row| semantics[&(row[0] as u8)]).collect();
                *program.sequences.entry(sequence).or_default() += row_weights[start];
            }
        }
    }
    let p = &c.layout_seal_var;
    if c.source_lines.iter().any(|line| *line > 0) {
        program.source_errors = true;
        let call=format!("{}({},{},{},{},{},{},{p}[3],{p}[4])", c.shared.error_handler(), c.shared.executor.as_ref().unwrap(), c.rvar,c.kvar,c.cvar,c.uvar,c.vararg_var);
        return format!("return {}\n",c.shared.dynamic_environment.as_ref().map(|dynamic|dynamic.preserve_frame(&call)).unwrap_or(call));
    }
    let call=format!(
        "{}({},{},{},{},{},{p}[3])",
        c.shared.executor.as_ref().unwrap(),
        c.rvar,
        c.kvar,
        c.cvar,
        c.uvar,
        c.vararg_var
    );
    format!("return {}\n",c.shared.dynamic_environment.as_ref().map(|dynamic|dynamic.preserve_frame(&call)).unwrap_or(call))
}

/// A terminal native case still opens its sealed instruction on every call.
/// There is no successor to dispatch, so a register file and interpreter frame
/// only shuttle the callback and its sentinel into the same operation.
pub(super) fn terminal_case(c: &Compiler) -> Option<String> {
    // Native cases may call source code. Preserve the registered caller frame
    // through the ordinary shared entry when mutable environments are enabled.
    if c.shared.dynamic_environment.is_some() { return None; }
    let row = c.code.first()?;
    if c.code.len() != 1 || row[0] != i64::from(c.opcodes.encode(HOSTCASE))
        || row[2] != 0 || row[3] != 0 || c.params_snapshot.len() != 2
        || c.source_lines.iter().any(|line| *line > 0) {
        return None;
    }
    let callbacks = &c.params_snapshot[0].0;
    let sentinel = &c.params_snapshot[1].0;
    let reader = &c.cvar;
    let constants = &c.kvar;
    let prototype = &c.layout_seal_var;
    let failure = c.shared.integrity_failure.as_deref().unwrap_or("error");
    let opcode = engine_map(c.shared.executor_seed).encode(HOSTCASE);
    let entry = &c.pcvar;
    let actual = &c.ovar;
    let state = &c.ivar;
    let successor = &c.loop_index_var;
    let continuation = &c.ret_slot_var;
    let results = &c.rvar;
    let arguments = if c.has_vararg { "..." } else { "" };
    let pack = &c.shared.portable_pack;
    let unpack = &c.shared.portable_unpack;
    let gate = c.shared.revoked().map(|revoked| format!("if {revoked} then return end\n")).unwrap_or_default();
    Some(format!("{gate}local {entry}={prototype}[3]({reader},{constants})\nlocal {actual},{state},{successor},{continuation}={reader}({entry})\nif {actual}~={opcode} or {successor}~=0 or {continuation}~=0 then {failure}(\"LUARIS_VM_CASE\",0) end\nlocal {results}={pack}({callbacks}[{state}]({arguments}))\n{gate}if {results}[1]~={sentinel} then return {unpack}({results},1,{results}.n) end\n"))
}

struct ThreadReturns<'a> {
    pack: &'a str,
    unpack: &'a str,
    packed_result: &'a str,
}
impl VisitorMut for ThreadReturns<'_> {
    fn visit_return(&mut self, node: full_moon::ast::Return) -> full_moon::ast::Return {
        let values = node
            .returns()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let packed = self.packed_result;
        let count = node.returns().len();
        let fixed = count <= 3 && node.returns().iter().last().is_none_or(|value| !expands_in_list(value));
        let code = if fixed {
            // Keep common fixed results in call registers. The numeric arity
            // distinguishes nil/false values and a genuinely empty return.
            if count == 0 { "return 0\n".to_owned() }
            else { format!("return {count},{values}\n") }
        } else if values.replace(' ', "") == format!("{}({packed},1,{packed}.n)", self.unpack) {
            // This exact emitter-owned result was already packed after a host
            // call and checked for revocation. Transfer ownership of the table.
            format!("return true,{packed}\n")
        } else {
            format!("return true,{}({values})", self.pack)
        };
        let ast = parse(&code).expect("thread return");
        match ast.nodes().last_stmt().unwrap() {
            LastStmt::Return(value) => value.clone(),
            _ => unreachable!(),
        }
    }
}

pub(super) fn runtime(shared: &SharedRuntime, names: &mut NameGen, lua51: bool) -> String {
    let config = BytecodeVmConfig {
        dispatch_lanes: shared.executor_lanes.min(3),
        decoy_block_count: 64,
        lua51,
        ..Default::default()
    };
    let mut template = Compiler::new(names, shared.executor_seed, &config, shared);
    template.field_layout = [1, 2, 3, 4, 5, 6];
    template
        .opcodes
        .decoys
        .truncate(shared.program.lock().expect("shared VM program").decoys);
    // The common dispatcher contains all real operations; per-frame wire maps
    // stay distinct and contain no shared public semantic opcode numbers.
    let weights = shared.program.lock().expect("shared VM program").weights;
    template.code = (1..=OPCODE_COUNT as u8)
        .filter(|op| weights[*op as usize] > 0)
        .map(|op| [i64::from(template.opcodes.encode(op)), 0, 0, 0, 0])
        .collect();
    let mut dispatch_weights = [0; 256];
    for semantic in 1..=OPCODE_COUNT as u8 {
        dispatch_weights[template.opcodes.encode(semantic) as usize] = weights[semantic as usize];
    }
    template.dispatch_weights = Some(dispatch_weights);
    let r = &template.rvar;
    let k = &template.kvar;
    let code = &template.cvar;
    let u = &template.uvar;
    let varargs = &template.vararg_var;
    let i = &template.ivar;
    let o = &template.ovar;
    let next = &template.next_pc_var;
    let pc = &template.pcvar;
    let dummy = &template.dummy_var;
    let meta = names.fresh();
    let entry = names.fresh();
    let poison = names.fresh();
    let packet_cache = names.fresh();
    let sum = names.fresh();
    let column = names.fresh();
    // Authenticated operands travel in call registers instead of a scratch
    // table. They remain invocation-local across yields and reentrant calls.
    let operands: Vec<_> = (0..6).map(|_| names.fresh()).collect();
    let values = operands.join(",");
    let key = names.fresh();
    let witness = names.fresh();
    let counter = names.fresh();
    let decoded = names.fresh();
    let cursor = names.fresh();
    let source_errors = shared.program.lock().expect("shared VM program").source_errors;
    let track = |position: &str| if source_errors {
        format!("if {cursor} then {cursor}[1]={position} end")
    } else { String::new() };
    let track_decoded = track(&decoded);
    let integrity = names.fresh();
    let chain = names.fresh();
    let mask = names.fresh();
    let state_mul = names.fresh();
    let state_add = names.fresh();
    let witness_mul = names.fresh();
    let witness_key_mul = names.fresh();
    let witness_add = names.fresh();
    let failure = shared.integrity_failure.as_deref().unwrap_or("error");
    let executor = shared.executor.as_ref().unwrap();
    let gate = shared
        .revoked()
        .map(|revoked| format!("if {revoked} then return end\n"))
        .unwrap_or_default();
    let mut dispatch = template.dispatch(r, k, i, next);
    // Poison policy remains a per-frame choice, including shared decoy IDs.
    for (index, wire) in template.opcodes.decoys.iter().enumerate() {
        let body = template.decoy_body(i, index);
        let protected = format!(
            "if {poison} then {failure}(\"LUARIS_VM_DECOY_{}\",0) else {body} end",
            index + 1
        );
        dispatch = dispatch.replace(
            &format!("=={wire} then {body}"),
            &format!("=={wire} then {protected}"),
        );
    }
    let mut thread_prologue = String::new();
    if shared.executor_lanes == 4 {
        let handlers = names.fresh();
        let stop = names.fresh();
        let value = names.fresh();
        let changed = names.fresh();
        let third = names.fresh();
        let mut entries = Vec::new();
        let bodies = template
            .operation_handlers(r, k, i, next)
            .into_iter()
            .collect::<HashMap<_, _>>();
        for (opcode, mut body) in template.operation_handlers(r, k, i, next) {
            if let Some(index) = template
                .opcodes
                .decoys
                .iter()
                .position(|wire| *wire == opcode)
            {
                body = format!(
                    "if {meta} then {failure}(\"LUARIS_VM_DECOY_{}\",0) else {body} end",
                    index + 1
                );
            }
            let ast = parse(&body).expect("opcode handler");
            let ast = ThreadReturns {
                pack: &shared.portable_pack,
                unpack: &shared.portable_unpack,
                packed_result: &template.results_var,
            }
            .visit_ast(ast);
            entries.push(format!("[{opcode}]=function({r},{k},{values},{u},{varargs},{dummy},{meta}) local {next}={i}[6] do {} end return false,{next},{dummy} end",print(&ast)));
        }
        thread_prologue = format!("local {handlers}={{{}}}\n", entries.join(","));
        dispatch=format!("local {stop},{value},{changed},{third}={handlers}[{o}]({r},{k},{values},{u},{varargs},{dummy},{poison}) if {stop} then if {stop}==0 then return elseif {stop}==1 then return {value} elseif {stop}==2 then return {value},{changed} elseif {stop}==3 then return {value},{changed},{third} end return {}({value},1,{value}.n) end {next}={value} {dummy}={changed}",shared.portable_unpack);
        let mut sequences = shared
            .program
            .lock()
            .expect("shared VM program")
            .sequences
            .iter()
            .filter(|(_, weight)| **weight >= 16)
            .map(|(ops, weight)| (ops.clone(), *weight * (ops.len() - 1)))
            .collect::<Vec<_>>();
        sequences.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        sequences.truncate(24);
        if !sequences.is_empty() {
            let packets = names.fresh();
            let patterns = names.fresh();
            let candidates = names.fresh();
            let pattern = names.fresh();
            let matches = names.fresh();
            let packet = names.fresh();
            let lookahead: Vec<_> = (0..6).map(|_| names.fresh()).collect();
            let look_values = lookahead.join(",");
            let look_op = &lookahead[0];
            let look_next = &lookahead[5];
            let physical = names.fresh();
            let mut fused = Vec::new();
            let mut choices = HashMap::<u8, Vec<String>>::new();
            // Packet identities and membership change with the build's actual
            // program. The decoder itself receives the same fusion treatment.
            let mut rng = Rng::new(shared.executor_seed ^ 0x5041_434B_4554);
            let mut ids = (257..=4096).collect::<Vec<_>>();
            rng.shuffle(&mut ids);
            for (index, (sequence, _)) in sequences.iter().enumerate() {
                let id = ids[index];
                let wire = sequence
                    .iter()
                    .map(|op| template.opcodes.encode(*op))
                    .collect::<Vec<_>>();
                choices.entry(wire[0]).or_default().push(format!(
                    "{{{id},{}}}",
                    wire.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
                let mut body = String::new();
                for (position, opcode) in wire.iter().enumerate() {
                    if position > 0 {
                        body.push_str(&format!("{physical}={i}[6] {} {values}={code}({physical},{key})\n",track(&physical)));
                    }
                    body.push_str(&format!("if {i}[1]~={opcode} then {failure}(\"LUARIS_VM_OPCODE\",0) end\n"));
                    body.push_str(&bodies[opcode]);
                    body.push('\n');
                    if !gate.is_empty() {
                        // A metamethod or host call may revoke while a packet
                        // executes. Never defer the latch to the next packet.
                        body.push_str(&gate.replace("then return end", "then return nil end"));
                    }
                }
                fused.push(format!("[{id}]=function({r},{k},{values},{u},{varargs},{dummy},{poison},{code},{physical},{integrity},{cursor},{key}) {body} return {i}[6],{dummy} end"));
            }
            let mut choices = choices.into_iter().collect::<Vec<_>>();
            choices.sort_by_key(|(op, _)| *op);
            thread_prologue.push_str(&format!(
                "local {packets}={{{}}}\nlocal {patterns}={{{}}}\n",
                fused.join(","),
                choices
                    .iter()
                    .map(|(op, items)| format!("[{op}]={{{}}}", items.join(",")))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
            // Cache only the selected packet identity. Operand/opcode rows
            // are opened and resealed on each use, including every packet member.
            let packet_lookup = format!("local {packet}={packet_cache}[{decoded}] if {packet}==nil then local {candidates}={patterns}[{i}[1]] if {candidates} then for {column}=1,#{candidates} do local {pattern}={candidates}[{column}] local {look_values}={values} local {matches}=true for {sum}=2,#{pattern} do if {look_op}~={pattern}[{sum}] then {matches}=false break end if {sum}<#{pattern} then {look_values}={code}({look_next}) end end if {matches} then {packet}={pattern}[1] break end end end {packet_cache}[{decoded}]={packet} or false end");
            dispatch=format!("{packet_lookup} if {packet} then if not {packets}[{packet}] then {failure}(\"LUARIS_VM_POLICY\",0) end {next},{dummy}={packets}[{packet}]({r},{k},{values},{u},{varargs},{dummy},{poison},{code},{decoded},{integrity},{cursor},{key}) if {next}==nil then return end else {dispatch} end");
        }
        if weights[HOSTCASE as usize] > 0 {
            let rounds = names.fresh();
            let target = names.fresh();
            let result = names.fresh();
            let hostcase = template.opcodes.encode(HOSTCASE);
            let unpack = &shared.portable_unpack;
            // Only compiler-proven continuation cases may share dispatch.
            // Every callback and successor row still receives its own checks.
            // Snapshot the authenticated edge before invoking host code.
            dispatch = format!(
                r#"
if {o}=={hostcase} and {i}[4]==1 then
 local {rounds}=0
 repeat
  local {target}={i}[3]
  local {result}={r}[0][{i}[2]]({unpack}({varargs},1,{varargs}.n))
  {gate}
  if {result}~={r}[1] then {failure}("LUARIS_VM_CASE",0) end
  {next}={target}
  if {next}==0 then return end
  {rounds}={rounds}+1
  if {rounds}>=8 then break end
  if {chain} then {key}=({key}*{state_mul}+{state_add}+{decoded}*17+{next}+{o})%16777213 end
  {decoded}={next}
  {track_decoded}
  {values}={code}({decoded},{key})
  if not {i}[1] then {failure}("LUARIS_VM_STATE",0) end
  if {i}[1]~={hostcase} or {i}[4]~=1 then break end
 until false
else
 {dispatch}
end
"#
            );
        }
    }
    let source = format!(
        r#"
{thread_prologue}
local function {executor}({r},{k},{code},{u},{varargs},{meta},{cursor})
{gate}
local {dummy}=0
-- Operands stay in this invocation's locals; no plaintext row cache exists.
local {entry},{integrity},{chain},{key},{mask},{state_mul},{state_add},{witness_mul},{witness_key_mul},{witness_add},{poison},{packet_cache}={meta}({code},{k})
local {pc}={entry}+{key}*{mask}
local {witness}={entry}*{witness_mul}+{key}*{witness_key_mul}+{witness_add}
local {counter}=512
while true do
 {gate}
 local {decoded}={pc}-{key}*{mask}
 {counter}={counter}-1
 if {chain} and {counter}<1 then
  if {witness}~={decoded}*{witness_mul}+{key}*{witness_key_mul}+{witness_add} then {failure}("LUARIS_VM_STATE",0) end
  {counter}=512
 end
 {track_decoded}
 local {values}={code}({decoded},{key})
 if not {i}[1] then {failure}("LUARIS_VM_STATE",0) end
 local {o}={i}[1]
 local {next}={i}[6]
 {dispatch}
 if {chain} then {key}=({key}*{state_mul}+{state_add}+{decoded}*17+{next}+{o})%16777213 end
 {pc}={next}+{key}*{mask}
 {witness}={next}*{witness_mul}+{key}*{witness_key_mul}+{witness_add}
end
end
"#
    );
    let mut source = source;
    for (field, operand) in operands.iter().enumerate() {
        source = source.replace(&format!("{i}[{}]", field + 1), operand);
    }
    // Runtime coefficients are immutable. Bind them once in an owned factory
    // so the retained post-VM number pass does not reconstruct them per opcode.
    let factory = format!("local {executor}=(function()\n{source}\nreturn {executor} end)()\n");
    let ast = vm_codec::bind_runtime_type_literals(
        vm_codec::bind_coefficients(parse(&factory).expect("owned shared VM factory")),
        shared.executor_seed ^ 0x4f50_414c_5459_5045,
    );
    let mut output = print(&ast);
    if shared.program.lock().expect("shared VM program").source_errors {
        let handler = shared.error_handler();
        output.push_str(&format!(r#"
local {handler}=(function(pack,unpack,protect,raise,type_of,sub,match)
 local _,probe=protect(function(value) return value.x end)
 local own=type_of(probe)=="string" and match(probe,"^(.-):%d+: ") or nil
 return function(execute,r,k,reader,u,args,meta,lines)
  local cursor={{}}
  local values=pack(protect(execute,r,k,reader,u,args,meta,cursor))
  if not values[1] then
   local reason=values[2]
   local line=lines[cursor[1]]
   if line and own and type_of(reason)=="string" and sub(reason,1,#own+1)==own..":" then
    local rest=match(sub(reason,#own+2),"^%d+: (.*)$")
    if rest then reason="Luaris source line "..line..": "..rest end
   end
   raise(reason,0)
  end
  return unpack(values,2,values.n)
 end
end)({pack},{unpack},pcall,error,type,string.sub,string.match)
"#, pack=shared.portable_pack, unpack=shared.portable_unpack));
    }
    output
}
