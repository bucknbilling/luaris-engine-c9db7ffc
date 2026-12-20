//! Shared invocation and lexical cells; each target owns its instruction machine.
use super::*;
use crate::{
    cell_vm::Family,
    onyx_vm::language::{self, Body, CaptureRoute, Prototype},
};
use std::collections::BTreeSet;
#[cfg(test)]
mod tests;

#[derive(Debug)]
pub(super) struct Prepared {
    descriptor: Descriptor,
    arities: BTreeSet<usize>,
}
impl Prepared {
    /// Admission constants remain bound to the previous completed slot. The
    /// getter is passed by the caller, outside this runtime's lexical helpers.
    pub(super) fn with_admission_context(mut self, index: usize) -> Self {
        self.descriptor
            .fields
            .push_str(&format!(",context_index={index}"));
        self
    }
}

#[derive(Debug)]
struct Descriptor {
    fields: String,
    children: Vec<Descriptor>,
    target: Option<(Family, language::Graph, u64, BytecodeVmConfig)>,
    external: String,
}
impl Descriptor {
    fn render(self, targets: &mut Vec<(Family, language::Graph, u64, BytecodeVmConfig)>) -> String {
        let children = self
            .children
            .into_iter()
            .map(|child| child.render(targets))
            .collect::<Vec<_>>()
            .join(",");
        let execute = if let Some(target) = self.target {
            targets.push(target);
            format!("targets[{}]", targets.len())
        } else {
            "nil".into()
        };
        format!(
            "{{{},children={{{children}}},execute={execute},external={}}}",
            self.fields, self.external
        )
    }
}

pub(super) fn rewrite(
    body: FunctionBody,
    method: bool,
    family: Family,
    visitor: &mut OnyxVisitor,
) -> FunctionBody {
    let profiling = std::env::var_os("LUARIS_PROFILE").is_some();
    let started = std::time::Instant::now();
    if profiling { eprintln!("[profile] {family:?} frontend begin"); }
    let program =
        language::compile_function(&body, method, visitor.config.lua51).unwrap_or_else(|error| {
            if error.instruction.is_none() {
                std::panic::panic_any(UnsupportedVmInput {
                    family: crate::function_profiles::selected_vm(&body)
                        .expect("selected target")
                        .name(),
                    source_line: luaris_ast::source_map::line(&body),
                });
            }
            panic!("selected VM language verification failed: {error}")
        });
    if profiling { eprintln!("[profile] {family:?} frontend complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0); }
    let literal_usage=program.literal_usage.clone();
    // The compiled program owns its sources; retain only the replacement's signature.
    let body = body.with_block(Block::new());
    let free_names = program.root.free_names.clone();
    let capture_access = program.root.capture_access.clone();
    visitor.n += 1;
    let seed = function_seed(visitor.seed ^ 0x4345_4C4C_564D, visitor.n);
    let mut names = NameGen::new(seed, visitor.reserved.clone());
    let prepared = prepare(
        program,
        family,
        seed,
        &visitor.config,
        visitor.shared.context_expected,
        &mut |ast, free_names, slots, seed| {
            let captures = names.fresh();
            let bindings = free_names
                .iter()
                .enumerate()
                .map(|(i, name)| (name.clone(), format!("{captures}[{}][1]", slots[i])))
                .collect();
            let ast = crate::global_proxy::rewrite_free_bindings(ast, &bindings, seed);
            let mut reserved = visitor.reserved.clone();
            reserved.extend(all_identifier_texts(&ast));
            let ast = OnyxVisitor {
                seed,
                config: visitor.config.clone(),
                shared: visitor.shared.clone(),
                reserved: reserved.clone(),
                n: 0,
                opaque_depth: 0,
                pending_method: false,
            }
            .visit_ast(ast);
            let mut foreign_config = visitor.config.clone();
            foreign_config.implementation = VmImplementation::Opal;
            let ast = FnVisitor {
                seed,
                config: foreign_config.clone(),
                shared: visitor.shared.clone(),
                reserved,
                n: 0,
                opaque_depth: 0,
            }
            .visit_ast(ast);
            let ast = crate::vmify::apply_function_fallback(
                ast,
                seed,
                shared_fallback_config(&foreign_config, &visitor.shared),
            );
            format!("function({captures}) {} end", print(&ast))
        },
    )
    .unwrap_or_else(|error| panic!("selected VM target lowering failed: {error}"));
    if profiling { eprintln!("[profile] {family:?} descriptors complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0); }
    let (slot, write, value) = (names.fresh(), names.fresh(), names.fresh());
    let capture = crate::onyx_vm::capture_bridge(&free_names,&capture_access,&slot,&write,&value,&onyx_owner_expression(&visitor.shared));
    let index = {
        let mut programs = visitor
            .shared
            .cell_programs
            .lock()
            .expect("cell VM programs");
        programs.push(prepared);
        programs.len()
    };
    let mut parameters = body
        .parameters()
        .iter()
        .filter_map(|p| match p {
            full_moon::ast::Parameter::Name(token) => Some(token.token().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let has_vararg = body.parameters().len() != parameters.len();
    if method {
        parameters.insert(0, "self".into());
    }
    let invoke = if parameters.len() > MAX_DIRECT_ONYX_PARAMETERS {
        let values = &parameters[0];
        let mut setup = format!("{values}={{{values}}} ");
        for (i, name) in parameters.iter().enumerate().skip(1) {
            let original = if name == values {
                format!("{values}[1]")
            } else {
                name.clone()
            };
            setup.push_str(&format!("{values}[{}]={original} ", i + 1));
        }
        let count = parameters.len();
        if has_vararg {
            format!(
                "{setup}return {}[-1]({}[{index}],{capture},{values},{count},...)",
                visitor.shared.cells, visitor.shared.cells
            )
        } else {
            format!(
                "{setup}return {}[{index}]({capture},{}({values},1,{count}))",
                visitor.shared.cells, visitor.shared.portable_unpack
            )
        }
    } else {
        if has_vararg {
            parameters.push("...".into());
        }
        let args = parameters.join(",");
        format!(
            "return {}[{index}]({capture}{}{args})",
            visitor.shared.cells,
            if args.is_empty() { "" } else { "," }
        )
    };
    let (prefix, invoke) = visitor
        .shared
        .dynamic_environment
        .as_ref()
        .map(|dynamic| (dynamic.entry_prefix(), dynamic.preserve_return(&invoke)))
        .unwrap_or_else(|| (String::new(), invoke));
    let source = format!(
        "--{}\n{prefix}if not ({}) then return end {invoke}",
        visitor.shared.generated_body_marker,
        onyx_owner_expression(&visitor.shared)
    );
    let mut ast = parse(&source).expect("generated cell invocation must parse");
    literal_usage.commit();
    body.with_block(std::mem::take(ast.nodes_mut()))
}

pub(super) fn prepare(
    program: language::Program,
    family: Family,
    seed: u64,
    config: &BytecodeVmConfig,
    context: u64,
    external: &mut impl FnMut(full_moon::ast::Ast, &[String], &[usize], u64) -> String,
) -> Result<Prepared, String> {
    fn prototype(
        p: Prototype,
        family: Family,
        seed: u64,
        config: &BytecodeVmConfig,
        context: u64,
        parent_slots: &[usize],
        arities: &mut BTreeSet<usize>,
        external: &mut impl FnMut(full_moon::ast::Ast, &[String], &[usize], u64) -> String,
    ) -> Result<Descriptor, String> {
        let config = p
            .language_profile
            .map(|profile| profile.bytecode(config))
            .unwrap_or_else(|| config.clone());
        let family = p
            .requested_vm
            .and_then(crate::function_profiles::FunctionVm::implementation)
            .and_then(VmImplementation::cell_family)
            .unwrap_or(family);
        let slots = capture_slots(p.free_names.len(), config.sparse_upvalues, seed)?;
        let slot_source = slots
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let children = p
            .children
            .into_iter()
            .enumerate()
            .map(|(i, child)| {
                prototype(
                    child,
                    family,
                    function_seed(seed, i as u64 + 1),
                    &config,
                    context,
                    &slots,
                    arities,
                    external,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let cells = p
            .cells
            .iter()
            .map(|slot| format!("[{}]=true", slot.0))
            .collect::<Vec<_>>()
            .join(",");
        let captures = p
            .captures
            .iter()
            .map(|route| match route {
                CaptureRoute::ParentCell(slot) => slot.0.to_string(),
                CaptureRoute::ParentUpvalue(slot) => format!("-{}", parent_slots[slot.0 - 1]),
            })
            .collect::<Vec<_>>()
            .join(",");
        let capture_count = p.free_names.len();
        let capture_access=if p.capture_access.is_empty() {"nil".into()}else {
            format!("{{{}}}",p.capture_access.iter().map(u8::to_string).collect::<Vec<_>>().join(","))
        };
        let mut source_errors = false;
        let mut iteration = false;
        let (target, foreign) = match p.body {
            Body::Graph(mut graph) => {
                iteration = !graph.regions.is_empty();
                for region in &graph.regions {
                    arities.insert(region.arity);
                }
                for block in &mut graph.blocks {
                    for instruction in &mut block.instructions {
                        match &mut instruction.operation {
                            language::Operation::ReadCapture(capture)
                            | language::Operation::WriteCapture { capture, .. } => {
                                capture.0 = slots[capture.0 - 1]
                            }
                            _ => {}
                        }
                        if let language::Operation::BoundCall {callee,leading,..}=&mut instruction.operation {
                            for binding in std::iter::once(callee).chain(leading.iter_mut()) {
                                if let language::CallBinding::Capture(capture)=binding {capture.0=slots[capture.0-1];}
                            }
                        }
                    }
                }
                if !config.error_handling {
                    for block in &mut graph.blocks {
                        block.source_line = 0;
                        for instruction in &mut block.instructions {
                            instruction.source_line = 0;
                        }
                    }
                }
                source_errors = graph.blocks.iter().any(|block| {
                    block.source_line > 0
                        || block
                            .instructions
                            .iter()
                            .any(|instruction| instruction.source_line > 0)
                });
                (
                    Some((family, graph, seed, config.clone())),
                    "nil".to_owned(),
                )
            }
            Body::External(ast) => (None, external(ast, &p.free_names, &slots, seed)),
        };
        let key = seed.rotate_left(13) % STATE_MOD;
        let codec_seed = seed.rotate_left(29) % STATE_MOD;
        let constants =
            vm_codec::seal_constants(&p.constants, (key + context) % STATE_MOD, codec_seed);
        let policy=format!("{{intense_structure={},state_chaining={},decoy_block_count={},poison_decoys={},dispatch_lanes={},sparse_upvalues={}}}",config.intense_structure,config.state_chaining,config.decoy_block_count,config.poison_decoys,config.dispatch_lanes,config.sparse_upvalues);
        Ok(Descriptor {fields:format!("parameters={},vararg={},cells={{{cells}}},captures={{{captures}}},capture_count={capture_count},capture_access={capture_access},slots={{{slot_source}}},constants={{{constants}}},key={key},seed={codec_seed},lines={source_errors},iteration={iteration},policy={policy}",p.parameters,p.has_vararg),children,target,external:foreign})
    }
    let mut arities = BTreeSet::new();
    let descriptor = prototype(
        program.root,
        family,
        seed,
        config,
        context,
        &[],
        &mut arities,
        external,
    )?;
    Ok(Prepared {
        descriptor,
        arities,
    })
}

fn capture_slots(count: usize, sparse: bool, seed: u64) -> Result<Vec<usize>, String> {
    if !sparse {
        return Ok((1..=count).collect());
    }
    let range = count
        .checked_mul(4)
        .ok_or("capture slot range overflow")?
        .max(1024);
    let mut rng = Rng::new(seed ^ 0x4350_5452_534c_4f54);
    let mut used = HashSet::with_capacity(count);
    Ok((0..count)
        .map(|_| loop {
            let slot = 1 + (rng.next() % range as u64) as usize;
            if used.insert(slot) {
                break slot;
            }
        })
        .collect())
}

fn iterators(arities: &BTreeSet<usize>) -> String {
    arities.iter().map(|&arity| {
        assert!((1..=200).contains(&arity),"native iteration must fit the source runtime");
        let names=(1..=arity).map(|i|format!("v{i}")).collect::<Vec<_>>().join(",");
        // A captured carrier avoids a 2N register span for wide native loops.
        let assignments=(1..=arity).map(|i|format!("bindings[{i}]=v{i}")).collect::<Vec<_>>().join(" ");
        let (carrier,invoke,clear)=if arity>32 {
            ("local bindings=own({})",format!("{assignments} local k,a,b,c=callback(unpack(bindings,1,{arity}))"),format!("for i=1,{arity} do bindings[i]=nil end"))
        } else {
            // Match own's pre/post checks without its unused narrow carrier.
            ("if not check() then elseif not check() then end",format!("local k,a,b,c=callback({names})"),String::new())
        };
        // The inner loop captures its three inputs rather than consuming three
        // extra parameter registers alongside a valid wide source signature.
        format!("[{arity}]=function(iterator,line,callback) {carrier} return (function() ctx.line=line for {names} in unpack(iterator,1,iterator.n) do if not check() then return STOP end {invoke} {clear} if not check() then return STOP end if k~=nil then return k,a,b,c end ctx.line=line end end)() end")
    }).collect::<Vec<_>>().join(",")
}

/// Assign the factory cache whose local binding the caller declared before
/// legacy prototype builders. Admission callers declare their own private local.
pub(super) fn runtime(shared: &SharedRuntime, config: &BytecodeVmConfig) -> (String, Vec<String>) {
    runtime_with_context(shared, config, "nil", true)
}

pub(super) fn admission_runtime(
    shared: &SharedRuntime,
    config: &BytecodeVmConfig,
    read_context: &str,
) -> String {
    runtime_with_context(shared, config, read_context, false).0
}

fn runtime_with_context(
    shared: &SharedRuntime,
    config: &BytecodeVmConfig,
    read_context: &str,
    split_targets: bool,
) -> (String, Vec<String>) {
    let programs = std::mem::take(&mut *shared.cell_programs.lock().expect("cell VM programs"));
    if programs.is_empty() {
        return (String::new(), Vec::new());
    }
    let registry = shared
        .revocation_state
        .as_ref()
        .map(|state| format!("{state}.v"))
        .unwrap_or_else(|| "nil".into());
    let owner = onyx_owner_expression(shared);
    let guard = match &shared.context_value {
        Some(context) => format!("{owner} and ({context}=={})", shared.cells_expected),
        None => owner.clone(),
    };
    let expected_binding = shared
        .context_value
        .as_ref()
        .map(|_| {
            format!(
                "local {}={}\n",
                shared.cells_expected, shared.context_expected
            )
        })
        .unwrap_or_default();
    let failure = shared.integrity_failure.as_deref().unwrap_or("error");
    let context = shared.context_value.as_deref().unwrap_or("0");
    let all_arities = programs
        .iter()
        .flat_map(|p| p.arities.iter().copied())
        .collect();
    let mut targets = Vec::new();
    let descriptors = programs
        .into_iter()
        .map(|p| {
            format!(
                "function() return {} end",
                p.descriptor.render(&mut targets)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let (factories, executors) =
        crate::cell_vm::render_programs(targets, shared.executor_seed ^ 0x4345_4c4c_4641_4354)
            .expect("verified target family emission");
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        eprintln!(
            "[profile] VM cell source: {} driver bytes, {} descriptor bytes, {} packet bytes",
            factories.len(),
            descriptors.len(),
            executors.iter().map(String::len).sum::<usize>()
        );
    }
    let check = healthy_check(shared);
    // Data expressions and descriptors are intentionally inserted only after
    // specializing compiler-owned code. Ciphertext/customer text is untouched.
    let factories = specialize_owned_guards(&factories, shared);
    let target_source = format!(
        "local targets=(function()\n{factories}\nreturn {{{}}}\nend)()\n",
        if split_targets {
            String::new()
        } else {
            executors.join(",")
        }
    );
    let environment=shared.dynamic_environment.as_ref().map(|dynamic|format!("setmeta({{}},{{__index=function(_,key) return {}()[key] end,__newindex=function(_,key,value) {}()[key]=value end,__metatable=false}})",dynamic.environment,dynamic.environment))
        .unwrap_or_else(|| if config.static_environment { "{}".into() }
            else if luaris_ast::provenance::uses_lexical_environment() { "_ENV".into() }
            else { "((getfenv and getfenv()) or _ENV or _G)".into() });
    let register=shared.dynamic_environment.as_ref().map(|dynamic|
        format!("function(fn,foreign) if foreign then return {}(fn,false,nil,true) end return {}(fn,true) end",dynamic.register,dynamic.register))
        .unwrap_or_else(||"function(fn) return fn end".into());
    // Dynamic environments identify the source owner by its live host frame.
    // Keep a true child closure on the stack while its machine executes; a
    // tail call into invoke would otherwise expose the parent's environment.
    let child_invoke = shared
        .dynamic_environment
        .as_ref()
        .map(|dynamic| dynamic.preserve_frame("invoke(child,captures,...)"))
        .unwrap_or_else(|| "invoke(child,captures,...)".into());
    let iteration_source = iterators(&all_arities);
    assert_guard_hygiene(&iteration_source, shared);
    let iteration_source =
        super::inline_owned_check_calls(&format!("return{{{iteration_source}}}"), &check);
    let iteration_source = iteration_source
        .strip_prefix("return{")
        .and_then(|source| source.strip_suffix('}'))
        .expect("owned iterator fields");
    let iteration_setup = if all_arities.is_empty() {
        String::new()
    } else {
        format!("if p.iteration then ctx.iterate={{{iteration_source}}} end")
    };
    assert_guard_hygiene(include_str!("cells_runtime.lua"), shared);
    let owner_stop = super::owner_stop_signal(shared, config).unwrap_or_else(|| "nil".into());
    let source = expand(
        include_str!("cells_runtime.lua"),
        &[
            ("$TABLE$", &shared.cells),
            ("$DESCRIPTORS$", &descriptors),
            ("$TARGETS$", &target_source),
            ("$REGISTRY$", &registry),
            ("$GUARD$", &guard),
            ("$OWNER$", &owner),
            ("$FAILURE$", failure),
            ("$CONTEXT$", context),
            ("$CODEC$", &shared.codec),
            ("$PACK$", &shared.portable_pack),
            ("$UNPACK$", &shared.portable_unpack),
            ("$FLOOR$", &shared.portable_floor),
            ("$NEWTABLE$", &if config.lua51 { "nil".to_owned() } else { shared.table_factory() }),
            ("$MOVE$", &if config.lua51 { "nil".to_owned() } else { shared.table_move() }),
            ("$ENVIRONMENT$", &environment),
            ("$NUMERIC_FOR$", if config.lua51 { include_str!("../numeric_for.lua") } else { "nil" }),
            ("$REGISTER$", &register),
            ("$CHILD_INVOKE$", &child_invoke),
            ("$ITERATION_SETUP$", &iteration_setup),
            ("$READ_CONTEXT$", read_context),
            ("$OWNER_STOP$", &owner_stop),
            ("$CHECK$", &check),
            ("$CHECK_NAME$", &shared.cells_check),
            ("$EXPECTED_BINDING$", &expected_binding),
        ],
    );
    (source, if split_targets { executors } else { Vec::new() })
}

/// The compiler-owned cache is located before customer code is grafted into the shell.
pub(super) fn graft_targets(
    ast: full_moon::ast::Ast,
    binding: &str,
    fields: full_moon::ast::punctuated::Punctuated<Field>,
) -> full_moon::ast::Ast {
    use full_moon::{
        ast::{
            Assignment, LocalAssignment, Return,
            punctuated::{Pair, Punctuated},
        },
        visitors::VisitMut,
    };
    type Fields = Punctuated<Field>;
    struct ReturnFields {
        fields: Option<Fields>,
        depth: usize,
    }
    impl VisitorMut for ReturnFields {
        fn visit_function_body(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth += 1;
            node
        }
        fn visit_function_body_end(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth -= 1;
            node
        }
        fn visit_return_end(&mut self, node: Return) -> Return {
            if self.depth != 1 || self.fields.is_none() {
                return node;
            }
            assert_eq!(node.returns().len(), 1, "one packet table");
            let Some(Expression::TableConstructor(table)) = node.returns().iter().next() else {
                panic!("packet table placeholder");
            };
            assert!(table.fields().is_empty(), "packet table must be empty");
            let table = table.clone().with_fields(self.fields.take().unwrap());
            let mut values = Punctuated::new();
            values.push(Pair::End(Expression::TableConstructor(table)));
            node.with_returns(values)
        }
    }
    struct Targets {
        fields: Option<Fields>,
        depth: usize,
    }
    impl VisitorMut for Targets {
        fn visit_function_body(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth += 1;
            node
        }
        fn visit_function_body_end(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth -= 1;
            node
        }
        fn visit_local_assignment_end(&mut self, node: LocalAssignment) -> LocalAssignment {
            if self.depth != 1
                || !node
                    .names()
                    .iter()
                    .any(|name| name.token().to_string() == "targets")
            {
                return node;
            }
            assert_eq!(node.names().len(), 1, "one packet binding");
            let mut replace = ReturnFields {
                fields: Some(self.fields.take().expect("unique packet binding")),
                depth: 0,
            };
            let node = node.visit_mut(&mut replace);
            assert!(replace.fields.is_none(), "packet table must exist");
            node
        }
    }
    struct Owner<'a> {
        binding: &'a str,
        fields: Option<Fields>,
        depth: usize,
    }
    impl VisitorMut for Owner<'_> {
        fn visit_function_body(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth += 1;
            node
        }
        fn visit_function_body_end(&mut self, node: FunctionBody) -> FunctionBody {
            self.depth -= 1;
            node
        }
        fn visit_assignment_end(&mut self, node: Assignment) -> Assignment {
            if self.depth != 1
                || node.variables().len() != 1
                || !matches!(node.variables().iter().next(),Some(Var::Name(name)) if name.token().to_string()==self.binding)
            {
                return node;
            }
            let mut replace = Targets {
                fields: Some(self.fields.take().expect("unique cell runtime")),
                depth: 0,
            };
            let node = node.visit_mut(&mut replace);
            assert!(replace.fields.is_none(), "cell target binding must exist");
            node
        }
    }
    let mut owner = Owner {
        binding,
        fields: Some(fields),
        depth: 0,
    };
    let ast = owner.visit_ast(ast);
    assert!(owner.fields.is_none(), "cell runtime must exist");
    ast
}

fn healthy_check(shared: &SharedRuntime) -> String {
    healthy_check_expression(
        shared.revocation_state.as_deref(),
        shared.context_value.as_deref().map(|name| (name, shared.cells_expected.as_str())),
        &format!("{}()", shared.cells_check),
    )
}

fn healthy_check_expression(state: Option<&str>, context: Option<(&str, &str)>, fallback: &str) -> String {
    let mut terms = Vec::new();
    if let Some(state) = state {
        terms.push(format!("not {state}.r"));
    }
    if let Some((context, expected)) = context {
        terms.push(format!("({context}=={expected})"));
    }
    if terms.is_empty() {
        return "true".into();
    }
    // These live lexical values are compiler-owned plain tables/scalars. There
    // is no call, yield or metamethod on the healthy path. Any revocation/key
    // mismatch delegates to the original check, including cleanup ownership,
    // both owner evaluations and its exact failure/return behavior.
    format!("(({}) or {fallback})", terms.join(" and "))
}

fn assert_guard_hygiene(source: &str, shared: &SharedRuntime) {
    let bindings = [
        shared.revocation_state.as_deref(),
        shared.revocation_current_thread.as_deref(),
        shared.integrity_failure.as_deref(),
        shared.context_value.as_deref(),
        Some(shared.cells_check.as_str()),
        Some(shared.cells_expected.as_str()),
    ];
    assert!(source.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .all(|word| !bindings.contains(&Some(word))),
        "compiler-owned machine scope shadows a live guard binding");
}

fn specialize_owned_guards(source: &str, shared: &SharedRuntime) -> String {
    assert_guard_hygiene(source, shared);
    let check = healthy_check(shared);
    // The paged record reader's `base` is always the invocation context, whose
    // check is the same owned guard; skip its metatable lookup and call layer.
    source.replace("ctx.check()", &check).replace("__cv_G()", &check).replace("base.check()", &check)
}

// Insert owned code once: literal marker text inside a packet/customer string
// must never become another template substitution.
fn expand(mut template: &str, slots: &[(&str, &str)]) -> String {
    let mut result = String::new();
    while let Some(start) = template.find('$') {
        result.push_str(&template[..start]);
        let end = start
            + 1
            + template[start + 1..]
                .find('$')
                .expect("closed runtime marker");
        let marker = &template[start..=end];
        result.push_str(
            slots
                .iter()
                .find(|(key, _)| *key == marker)
                .expect("known runtime marker")
                .1,
        );
        template = &template[end + 1..];
    }
    result.push_str(template);
    result
}
