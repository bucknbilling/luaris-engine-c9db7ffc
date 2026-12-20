//! Compile-time per-function routing, independent of protection intensity.
use crate::{function_profiles::{self, FunctionVm}, onyx_vm, rng::Rng};
use full_moon::{ast::{Ast, FunctionBody}, tokenizer::Token, visitors::{Visitor, VisitorMut}, node::Node};
use std::collections::{HashMap,HashSet};

/// All eight startup slots contribute to the key which opens customer programs.
pub(crate) fn admission_families(seed: u64, count: usize) -> Vec<crate::bytecode_vm::VmImplementation> {
    use crate::bytecode_vm::VmImplementation::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
    assert!(count>=8,"mixed admission requires every family");
    let mut rng=Rng::new(seed ^ 0x524F_4F54_534C_4F54);
    let mut families=vec![Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl];
    rng.shuffle(&mut families);
    while families.len()<count { families.push([Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl][(rng.next()%8) as usize]); }
    families
}

struct Function {
    active: bool,
    pinned: Option<FunctionVm>,
    eligible: bool,
    cell_eligible: bool,
    own_work: Option<u32>,
    cell_work: Option<u32>,
    method: bool,
    has_loop: bool,
    loop_called: bool,
    /// Static evidence of repeated execution: created inside a loop, handed to a
    /// per-frame signal or event, or called by code that repeats.
    repeated: bool,
    loop_ranges: Vec<(usize,usize)>,
}
impl Function {
    fn placement_score(&self) -> Option<u64> {
        if self.has_loop {Some((1u64<<34)+u64::from(self.own_work.unwrap_or(0)))}
        else {self.own_work.map(|work|u64::from(work)+if self.loop_called || self.repeated {1u64<<33}else{0})}
    }
    /// Hot code stays on a register/continuation machine: the cell machines cost
    /// an order of magnitude more per instruction, so they keep the cold code.
    fn hot(&self) -> bool {self.has_loop || self.loop_called || self.repeated}
}

/// Callees whose function arguments run many times: per-frame signals, event
/// connections and the standard higher-order library calls.
const REPEATING_CALLEES:[&str;15]=["Heartbeat","RenderStepped","Stepped","PreRender","PreAnimation","PreSimulation","PostSimulation",
    "BindToRenderStep","Connect","ConnectParallel","connect","sort","gsub","foreach","foreachi"];

#[derive(Clone,PartialEq,Eq,Hash)]
enum Callee {Binding(String),Member(String),Body(usize)}

/// Call edges of the routed source. `true` marks a callee that repeats on its
/// own evidence (a loop call site or a repeating consumer).
#[derive(Default)]
struct Flow {
    edges: Vec<(usize,Callee,bool)>,
    bodies: HashMap<usize,usize>,
    members: HashMap<String,Vec<usize>>,
    pending_member: Option<String>,
    /// `local a = make()`: `a` is one of the closures the local factory creates.
    factories: HashMap<String,String>,
    children: HashMap<usize,Vec<usize>>,
    /// Lexical parent per function, the function declaring each binding, and
    /// every (reader, declaring function) pair of a captured variable.
    parents: Vec<usize>,
    declared: HashMap<String,usize>,
    captures: HashSet<(usize,usize)>,
}

/// Retain work from the existing neutral eligibility compile, not a second
/// lowering. Legacy work and neutral operation counts are conservative proxies;
/// the extra budget pass requires an eightfold gap rather than treating them
/// as an exact byte or latency model.
fn neutral_cell_analysis(program:Result<onyx_vm::language::Program,onyx_vm::language::CompileError>)->(bool,Option<u32>) {
    let Ok(program)=program else {return (false,None);};
    let work=if let onyx_vm::language::Body::Graph(graph)=&program.root.body {
        u32::try_from(graph.blocks.iter().map(|block|block.instructions.len()).sum::<usize>()).ok().filter(|&work|work>0)
    }else{None};
    (true,work)
}

const CELL_PREFERENCES:[(FunctionVm,FunctionVm);5]=[
    (FunctionVm::Garnet,FunctionVm::Spinel),(FunctionVm::Garnet,FunctionVm::Iolite),
    (FunctionVm::Garnet,FunctionVm::Beryl),(FunctionVm::Mica,FunctionVm::Spinel),
    (FunctionVm::Mica,FunctionVm::Beryl),
];

fn placement_scores(functions:&[Function])->Vec<Option<u64>> {
    let callable_loop=functions.iter().skip(1).any(|f|
        f.active && !f.method && f.pinned.is_none() && f.cell_eligible && f.has_loop);
    functions.iter().enumerate().map(|(id,f)| {
        // Reserve repeated callback work and its callees before chunk initialization.
        if id==0 && callable_loop && f.has_loop {Some((1u64<<32)+u64::from(f.own_work.unwrap_or(0)))}
        else {f.placement_score()}
    }).collect()
}

fn group(parents: &mut [usize], mut id: usize) -> usize {
    while parents[id]!=id {
        parents[id]=parents[parents[id]];
        id=parents[id];
    }
    id
}

struct Captures {
    renames: HashMap<usize,String>,
    bindings: HashMap<String,usize>,
    functions: Vec<Function>,
    parents: Vec<usize>,
    stack: Vec<usize>,
    self_owners: Vec<Option<usize>>,
    pending_method: bool,
    pending_local: Option<String>,
    local_functions: HashMap<String,usize>,
    loop_calls: HashSet<String>,
    written_functions: HashSet<String>,
    opaque_depth: usize,
    lua51: bool,
    flow: Flow,
    /// Call-flow evidence only: skip the per-function lowering probes.
    hints_only: bool,
}

impl Captures {
    fn mark_loop_calls(&mut self) {
        // shortcut: direct local-function calls only; add alias tracking if profiling justifies it.
        for binding in &self.loop_calls {
            if self.written_functions.contains(binding) {continue;}
            if let Some(&id)=self.local_functions.get(binding) {self.functions[id].loop_called=true;}
        }
        // Whatever repeating code calls, or hands on as a callback, repeats with it.
        let (written,locals,flow)=(&self.written_functions,&self.local_functions,&self.flow);
        let targets=|callee:&Callee|->Vec<usize> {match callee {
            Callee::Binding(binding)=>if written.contains(binding) {Vec::new()}
                else if let Some(&id)=locals.get(binding) {vec![id]}
                else {flow.factories.get(binding).and_then(|factory|locals.get(factory)).and_then(|id|flow.children.get(id)).cloned().unwrap_or_default()},
            Callee::Member(name)=>flow.members.get(name).cloned().unwrap_or_default(),
            Callee::Body(offset)=>flow.bodies.get(offset).into_iter().copied().collect(),
        }};
        let mut outgoing=vec![Vec::new();self.functions.len()];
        let mut repeated=self.functions.iter().map(|function|function.repeated || function.loop_called).collect::<Vec<_>>();
        for (owner,callee,evidence) in &flow.edges {
            for id in targets(callee) {
                if *evidence {repeated[id]=true;}
                outgoing[*owner].push(id);
            }
        }
        let mut pending=(1..repeated.len()).filter(|&id|repeated[id]).collect::<Vec<_>>();
        while let Some(id)=pending.pop() {
            for &callee in &outgoing[id] {
                if !repeated[callee] {repeated[callee]=true;pending.push(callee);}
            }
        }
        // A hot closure reads its captured variables on every run. The functions
        // that own or relay them stay on the same machine, so those reads never
        // cross a machine bridge; this is what keeps the chunk itself off the
        // cell machines when repeated code uses its locals.
        let mut anchored=vec![false;repeated.len()];
        for &(reader,owner) in &flow.captures {
            if !(repeated[reader] || self.functions[reader].has_loop) {continue;}
            let mut id=reader;
            while id!=owner && id!=0 {
                id=flow.parents.get(id).copied().unwrap_or(0);
                anchored[id]=true;
            }
        }
        // The chunk itself runs once: only its own loops or its captured locals keep it fast.
        for (id,function) in self.functions.iter_mut().enumerate() {
            function.repeated=(id>0 && repeated[id]) || anchored[id];
        }
    }
}

impl Visitor for Captures {
    fn visit_local_function(&mut self,declaration:&full_moon::ast::LocalFunction) {
        self.pending_local=self.renames.get(&declaration.name().token().start_position().bytes()).cloned();
    }
    fn visit_local_assignment(&mut self,assignment:&full_moon::ast::LocalAssignment) {
        // `local step = function() end` is as callable by name as a local function.
        if let (1,1,Some(full_moon::ast::Expression::Function(_)))=(assignment.names().len(),assignment.expressions().len(),assignment.expressions().iter().next()) {
            let name=assignment.names().iter().next().unwrap();
            self.pending_local=self.renames.get(&name.token().start_position().bytes()).cloned();
        }
        let values=assignment.expressions().iter().collect::<Vec<_>>();
        for (index,name) in assignment.names().iter().enumerate() {
            let Some(full_moon::ast::Expression::FunctionCall(call))=values.get(index).or(values.last()).copied() else{continue;};
            let (full_moon::ast::Prefix::Name(factory),1)=(call.prefix(),call.suffixes().count()) else{continue;};
            if !matches!(call.suffixes().next(),Some(full_moon::ast::Suffix::Call(full_moon::ast::Call::AnonymousCall(_)))) {continue;}
            if let (Some(binding),Some(factory))=(self.renames.get(&name.token().start_position().bytes()),self.renames.get(&factory.token().start_position().bytes())) {
                self.flow.factories.insert(binding.clone(),factory.clone());
            }
        }
    }
    fn visit_field(&mut self,field:&full_moon::ast::Field) {
        if let full_moon::ast::Field::NameKey {key,value,..}=field {
            if matches!(**value,full_moon::ast::Expression::Function(_)) {self.flow.pending_member=Some(key.token().to_string());}
        }
    }
    fn visit_function_declaration(&mut self, declaration: &full_moon::ast::FunctionDeclaration) {
        self.pending_method=declaration.name().method_name().is_some();
        self.pending_local=None;
        self.flow.pending_member=declaration.name().method_name().or_else(||declaration.name().names().iter().last().filter(|_|declaration.name().names().len()>1))
            .map(|name|name.token().to_string());
        if declaration.name().method_name().is_none() && declaration.name().names().len()==1 {
            let name=declaration.name().names().iter().next().unwrap();
            if let Some(binding)=self.renames.get(&name.token().start_position().bytes()) {self.written_functions.insert(binding.clone());}
        }
    }
    fn visit_assignment(&mut self,assignment:&full_moon::ast::Assignment) {
        if let (1,1,Some(full_moon::ast::Var::Expression(target)),Some(full_moon::ast::Expression::Function(_)))=(assignment.variables().len(),assignment.expressions().len(),
            assignment.variables().iter().next(),assignment.expressions().iter().next()) {
            if let Some(full_moon::ast::Suffix::Index(full_moon::ast::Index::Dot {name,..}))=target.suffixes().last() {
                self.flow.pending_member=Some(name.token().to_string());
            }
        }
        for variable in assignment.variables().iter() {
            if let full_moon::ast::Var::Name(name)=variable {
                if let Some(binding)=self.renames.get(&name.token().start_position().bytes()) {self.written_functions.insert(binding.clone());}
            }
        }
    }
    fn visit_function_body(&mut self, body: &FunctionBody) {
        let opaque=self.opaque_depth>0 || luaris_ast::provenance::is_generated_kernel(body);
        if opaque { self.opaque_depth+=1; }
        let method=std::mem::take(&mut self.pending_method);
        let pinned=function_profiles::selected_vm(body);
        let active=!opaque && pinned!=Some(FunctionVm::None);
        let analysis=if active && pinned.is_none() && !self.hints_only {onyx_vm::mixed_function_analysis(body,self.lua51)}else{Default::default()};
        let eligible=analysis.eligible;
        let id=self.functions.len();
        if let Some(binding)=self.pending_local.take() {self.local_functions.insert(binding,id);}
        let (cell_eligible,cell_work)=if eligible {(true,analysis.own_work)}
            else if active && pinned.is_none() && !self.hints_only {neutral_cell_analysis(onyx_vm::language::compile_function(body,method,self.lua51))}
            else {(false,None)};
        // The legacy eligibility probe does not add implicit method self.
        // Keep method assignments unchanged rather than trusting its work proxy.
        let own_work=if method {None}else{analysis.own_work};
        // A closure created per iteration, or marked on the original source, repeats.
        let parent=&self.functions[*self.stack.last().expect("function owner")];
        let offset=body.start_position().map(|position|position.bytes());
        let repeated=active && (function_profiles::hot(body)
            || offset.is_some_and(|offset|parent.active && parent.loop_ranges.iter().any(|&(start,end)|offset>=start && offset<end)));
        if let Some(offset)=offset {self.flow.bodies.insert(offset,id);}
        self.flow.children.entry(*self.stack.last().expect("function owner")).or_default().push(id);
        self.flow.parents.resize(id,0);
        self.flow.parents.push(*self.stack.last().expect("function owner"));
        if let Some(member)=self.flow.pending_member.take() {if active {self.flow.members.entry(member).or_default().push(id);}}
        self.functions.push(Function {active,pinned,eligible,cell_eligible,own_work,cell_work,method,has_loop:false,loop_called:false,repeated,loop_ranges:Vec::new()});
        self.parents.push(id);
        self.stack.push(id);
        self.self_owners.push(if method {Some(id)}else{*self.self_owners.last().expect("self owner")});
    }
    fn visit_function_body_end(&mut self, _: &FunctionBody) {
        self.stack.pop();
        self.self_owners.pop();
        if self.opaque_depth>0 { self.opaque_depth-=1; }
    }
    fn visit_numeric_for(&mut self,node:&full_moon::ast::NumericFor) {
        let function=&mut self.functions[*self.stack.last().expect("loop owner")];
        if function.active {function.has_loop=true;}
        if let (Some(start),Some(end))=(node.block().start_position(),node.block().end_position()) {function.loop_ranges.push((start.bytes(),end.bytes()));}
    }
    fn visit_generic_for(&mut self,node:&full_moon::ast::GenericFor) {
        let function=&mut self.functions[*self.stack.last().expect("loop owner")];
        if function.active {function.has_loop=true;}
        if let (Some(start),Some(end))=(node.block().start_position(),node.block().end_position()) {function.loop_ranges.push((start.bytes(),end.bytes()));}
    }
    fn visit_while(&mut self,node:&full_moon::ast::While) {
        let function=&mut self.functions[*self.stack.last().expect("loop owner")];
        if function.active {function.has_loop=true;}
        if let (Some(start),Some(end))=(node.start_position(),node.end_position()) {function.loop_ranges.push((start.bytes(),end.bytes()));}
    }
    fn visit_repeat(&mut self,node:&full_moon::ast::Repeat) {
        let function=&mut self.functions[*self.stack.last().expect("loop owner")];
        if function.active {function.has_loop=true;}
        if let (Some(start),Some(end))=(node.start_position(),node.end_position()) {function.loop_ranges.push((start.bytes(),end.bytes()));}
    }
    fn visit_function_call(&mut self,call:&full_moon::ast::FunctionCall) {
        use full_moon::ast::{Prefix,Suffix,Call,Expression,FunctionArgs,Index,Var};
        let id=*self.stack.last().unwrap();
        let owner=&self.functions[id];
        let Some(position)=call.start_position().map(|position|position.bytes()) else{return;};
        if !owner.active {return;}
        let looped=owner.loop_ranges.iter().any(|&(start,end)|position>=start && position<end);
        // Record who is called and which functions are handed on. A consumer
        // named like a signal or a higher-order library call repeats its callback.
        fn names<'a>(suffixes:impl Iterator<Item=&'a Suffix>,out:&mut Vec<String>) {
            for suffix in suffixes {match suffix {
                Suffix::Index(Index::Dot {name,..})=>out.push(name.token().to_string()),
                Suffix::Call(Call::MethodCall(method))=>out.push(method.name().token().to_string()),
                _=>{}
            }}
        }
        let suffixes=call.suffixes().collect::<Vec<_>>();
        let mut mentioned=Vec::new();
        names(suffixes.iter().copied(),&mut mentioned);
        let mut handed=Vec::new();
        for (index,suffix) in suffixes.iter().enumerate() {
            let Suffix::Call(invocation)=suffix else{continue;};
            let (callee,arguments)=match invocation {
                Call::MethodCall(method)=>(Some(Callee::Member(method.name().token().to_string())),method.args()),
                Call::AnonymousCall(arguments)=>(match (index,call.prefix(),index.checked_sub(1).map(|previous|suffixes[previous])) {
                    (0,Prefix::Name(name),_)=>self.renames.get(&name.token().start_position().bytes()).cloned().map(Callee::Binding),
                    (_,_,Some(Suffix::Index(Index::Dot {name,..})))=>Some(Callee::Member(name.token().to_string())),
                    _=>None,
                },arguments),
                _=>continue,
            };
            if let Some(callee)=callee {self.flow.edges.push((id,callee,looped));}
            let FunctionArgs::Parentheses {arguments,..}=arguments else{continue;};
            for argument in arguments {match argument {
                Expression::Function(function)=>if let Some(offset)=function.body().start_position() {handed.push(Callee::Body(offset.bytes()));},
                Expression::Var(Var::Name(name))=>if let Some(binding)=self.renames.get(&name.token().start_position().bytes()) {handed.push(Callee::Binding(binding.clone()));},
                // A proxied method call passes its receiver (`RunService.Heartbeat`) as an argument.
                Expression::Var(Var::Expression(receiver))=>names(receiver.suffixes(),&mut mentioned),
                _=>{}
            }}
        }
        let repeating=looped || mentioned.iter().any(|name|REPEATING_CALLEES.contains(&name.as_str()));
        for callee in handed {self.flow.edges.push((id,callee,repeating));}
        if !looped {return;}
        let Prefix::Name(name)=call.prefix() else{return;};
        if call.suffixes().count()!=1 || !matches!(call.suffixes().next(),Some(Suffix::Call(Call::AnonymousCall(_)))) {return;}
        if let Some(binding)=self.renames.get(&name.token().start_position().bytes()) {self.loop_calls.insert(binding.clone());}
    }
    fn visit_identifier(&mut self, token: &Token) {
        let owner=*self.stack.last().expect("function owner");
        if !self.functions[owner].active { return; }
        let Some(binding)=self.renames.get(&token.start_position().bytes()) else { return; };
        // The resolver gives implicit self an identity rename; its method supplies the binding ID.
        if binding==&token.to_string() {
            if let Some(method)=*self.self_owners.last().expect("self owner") {
                if self.functions[method].active {
                    let a=group(&mut self.parents,method);
                    let b=group(&mut self.parents,owner);
                    self.parents[a.max(b)]=a.min(b);
                }
            }
            return;
        }
        let declared=*self.flow.declared.entry(binding.clone()).or_insert(owner);
        if declared!=owner {self.flow.captures.insert((owner,declared));}
        if let Some(previous)=self.bindings.insert(binding.clone(),owner) {
            let a=group(&mut self.parents,previous);
            let b=group(&mut self.parents,owner);
            self.parents[a.max(b)]=a.min(b);
        }
    }
}

struct Router {
    choices: Vec<Option<FunctionVm>>,
    next: usize,
}

impl VisitorMut for Router {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let choice=self.choices[self.next];
        self.next+=1;
        match choice {
            Some(vm)=>function_profiles::annotate_vm(body,vm),
            None=>body,
        }
    }
}

fn assignment_counts(choices: &[Option<FunctionVm>]) -> [usize;8] {
    use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
    let families=[Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl];
    let mut counts=[0;8];
    for choice in choices.iter().flatten() {
        if let Some(index)=families.iter().position(|vm|vm==choice) {counts[index]+=1;}
    }
    counts
}

/// Proof from INITIAL actual assignments, not the synthetic legacy draw or a
/// group which happens to change during swaps. Pins are not in choices.
/// The historical empty-group name/diagnostic is retained; fully proven Opal/
/// Quartz groups may also use the existing live-capture bridge for first Onyx.
#[derive(Clone, Copy, Debug, Default)]
struct EmptyLegacyGroup {
    active: usize,
    proven: usize,
    pinned: usize,
    legacy_members: usize,
    legacy_mask: u8,
}

impl EmptyLegacyGroup {
    fn can_open_onyx(self) -> bool {
        // An initial Onyx member already uses its legacy-affinity path. This
        // proof authorizes first entry only; it is never recomputed after swaps.
        self.active>0 && self.proven==self.active && self.pinned==0 && (self.legacy_mask&2)==0
    }
}

fn empty_legacy_groups(
    choices: &[Option<FunctionVm>], functions: &[Function], groups: &[usize], count: usize,
) -> Vec<EmptyLegacyGroup> {
    let mut proofs=vec![EmptyLegacyGroup::default();count];
    for (id,function) in functions.iter().enumerate().filter(|(_,f)|f.active) {
        let proof=&mut proofs[groups[id]];
        let actual=function.pinned.or(choices[id]);
        proof.active+=1;
        proof.pinned+=usize::from(function.pinned.is_some());
        // Known lowered work also rejects methods and external/unknown bodies.
        // A missing active assignment is not proof of an empty legacy group.
        if !function.method && function.eligible && function.cell_eligible && function.own_work.is_some()
            && actual.is_some_and(|vm|vm.implementation().is_some()) {proof.proven+=1;}
        if let Some(index)=[FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::Quartz]
            .iter().position(|vm|Some(*vm)==actual) {
            proof.legacy_members+=1;proof.legacy_mask|=1<<index;
        }
    }
    proofs
}

/// Permute only reliable, unpinned Onyx/new-machine assignments. Preserve the
/// eight counts, existing actual legacy affinity and native-case memberships.
/// A fully proven, unpinned group may accept first Onyx through the existing
/// capture bridge even with Opal/Quartz members. Those actual memberships and
/// the original legacy-choice metadata are never changed.
fn specialize_assignments(
    choices: &mut [Option<FunctionVm>], functions: &[Function], groups: &[usize],
    legacy_choices: &[Option<FunctionVm>], seed: u64,
) -> usize {
    use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
    let families=[Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl];
    // Conservative observed order, not semantic specialty or a latency model.
    // feac matched warm corpus: all28 non-iteration cases on BOTH runtimes
    // agreed on these pairs, each with a minimum margin above10%. Leave
    // uncertain Garnet/Mica, Mica/Iolite and Iolite/Beryl/Spinel pairs unchanged.
    let preferences=[(Onyx,Mica),(Onyx,Garnet),(Onyx,Spinel),(Onyx,Iolite),(Onyx,Beryl)]
        .into_iter().chain(CELL_PREFERENCES).collect::<Vec<_>>();
    let before=assignment_counts(choices);
    let empty_groups=empty_legacy_groups(choices,functions,groups,legacy_choices.len());
    let scores=placement_scores(functions);
    let allows_onyx=|g:usize|legacy_choices[g]==Some(Onyx) || empty_groups[g].can_open_onyx();
    let mut opened=vec![false;legacy_choices.len()];
    let pool=(0..functions.len()).filter(|&id| {
        let f=&functions[id];
        f.active && f.pinned.is_none() && f.eligible && f.cell_eligible && f.own_work.is_some()
            && choices[id].is_some_and(|vm|matches!(vm,Onyx|Mica|Garnet|Spinel|Iolite|Beryl))
            && (choices[id]!=Some(Onyx) || allows_onyx(groups[id]))
    }).collect::<Vec<_>>();
    let mut rng=Rng::new(seed ^ 0x5357_4150_434f_4445);
    let ties=(0..functions.len()).map(|_|rng.next()).collect::<Vec<_>>();
    let better=|old:Option<usize>,id:usize,maximum:bool| {
        old.is_none_or(|old| {
            let a=scores[id].unwrap();let b=scores[old].unwrap();
            (a!=b && if maximum {a>b}else{a<b}) || (a==b && (ties[id],id)<(ties[old],old))
        })
    };
    let mut swaps=0;
    for _ in 0..pool.len().min(64) {
        let mut largest=[None;8];let mut smallest=[None;8];let mut onyx_largest=[None;8];
        for &id in &pool {
            let vm=choices[id].unwrap();
            let slot=families.iter().position(|family|*family==vm).unwrap();
            if better(largest[slot],id,true) {largest[slot]=Some(id);}
            if better(smallest[slot],id,false) {smallest[slot]=Some(id);}
            if allows_onyx(groups[id]) && better(onyx_largest[slot],id,true) {
                onyx_largest[slot]=Some(id);
            }
        }
        let mut best:Option<(u64,u64,usize,usize)>=None;
        for &(faster,slower) in &preferences {
            let fast=families.iter().position(|vm|*vm==faster).unwrap();
            let slow=families.iter().position(|vm|*vm==slower).unwrap();
            let large=if faster==Onyx {onyx_largest[slow]}else{largest[slow]};
            let (Some(large),Some(small))=(large,smallest[fast])else{continue;};
            let a=scores[large].unwrap();let b=scores[small].unwrap();
            if a<=b {continue;}
            let candidate=(a-b,ties[large]^ties[small],large,small);
            if best.is_none_or(|old|candidate.0>old.0 || (candidate.0==old.0 && candidate.1<old.1)) {
                best=Some(candidate);
            }
        }
        let Some((_,_,large,small))=best else{break;};
        if choices[small]==Some(Onyx) && legacy_choices[groups[large]]!=Some(Onyx) {
            assert!(empty_groups[groups[large]].can_open_onyx(),"first Onyx requires initial verified capture-bridge proof");
            opened[groups[large]]=true;
        }
        choices.swap(large,small);
        swaps+=1;
    }
    assert_eq!(assignment_counts(choices),before,"specialization must preserve all eight family counts");
    if std::env::var_os("LUARIS_PROFILE").is_some() {
        for (g,proof) in empty_groups.iter().enumerate().filter(|(_,proof)|proof.active>0) {
            eprintln!("[profile] mixed VM empty-legacy group group={g} legacy={:?} active={} proven={} pins={} actual_legacy={} actual_mask={} can_open={} used={}",
                legacy_choices[g],proof.active,proof.proven,proof.pinned,proof.legacy_members,proof.legacy_mask,proof.can_open_onyx(),opened[g]);
        }
    }
    swaps
}

/// Recover a bounded number of large cold placements after the warm-work
/// quota. These exchanges never enter a legacy VM or change family counts.
fn bound_large_cell_assignments(choices:&mut [Option<FunctionVm>],functions:&[Function],seed:u64)->usize {
    use FunctionVm::{Mica,Garnet,Spinel,Iolite,Beryl};
    const LARGE_WORK:u32=32768;
    let families=[Mica,Garnet,Spinel,Iolite,Beryl];
    let before=assignment_counts(choices);
    let pool=(0..functions.len()).filter(|&id| {
        let function=&functions[id];
        function.active && function.pinned.is_none() && !function.method && function.cell_eligible
            && function.cell_work.is_some() && choices[id].is_some_and(|vm|vm.implementation().and_then(crate::bytecode_vm::VmImplementation::cell_family).is_some())
    }).collect::<Vec<_>>();
    let mut rng=Rng::new(seed ^ 0x434f_4c44_5349_5a45);
    let ties=(0..functions.len()).map(|_|rng.next()).collect::<Vec<_>>();
    let mut swaps=0;
    for _ in 0..8 {
        // One linear scan per round, independent of how many functions are
        // large. Only the five existing measured preference pairs follow it.
        let mut largest=[None;5];let mut smallest=[None;5];
        for &id in &pool {
            let function=&functions[id];
            let slot=families.iter().position(|vm|choices[id]==Some(*vm)).expect("cell family");
            let work=function.cell_work.unwrap();
            if !function.loop_called && work>=LARGE_WORK
                && largest[slot].is_none_or(|old:usize|work>functions[old].cell_work.unwrap()
                    || (work==functions[old].cell_work.unwrap() && (ties[id],id)<(ties[old],old))) {
                largest[slot]=Some(id);
            }
            if !function.has_loop && !function.loop_called
                && smallest[slot].is_none_or(|old:usize|work<functions[old].cell_work.unwrap()
                    || (work==functions[old].cell_work.unwrap() && (ties[id],id)<(ties[old],old))) {
                smallest[slot]=Some(id);
            }
        }
        let mut best:Option<(u64,u64,usize,usize)>=None;
        for (faster,slower) in CELL_PREFERENCES {
            let fast=families.iter().position(|vm|*vm==faster).unwrap();
            let slow=families.iter().position(|vm|*vm==slower).unwrap();
            let (Some(large),Some(small))=(largest[slow],smallest[fast])else{continue;};
            let work=u64::from(functions[large].cell_work.unwrap());
            let smaller=u64::from(functions[small].cell_work.unwrap());
            if work<smaller*8 {continue;}
            let candidate=(work-smaller,ties[large]^ties[small],large,small);
            if best.is_none_or(|old|candidate.0>old.0 || (candidate.0==old.0 && candidate.1<old.1)) {best=Some(candidate);}
        }
        let Some((_,_,large,small))=best else {break;};
        choices.swap(large,small);swaps+=1;
    }
    assert_eq!(assignment_counts(choices),before,"large cell exchanges preserve all eight family counts");
    swaps
}

/// Within a proven group, exchange its existing styles; between groups, exchange
/// only singleton legacy cohorts. Pins, methods and unknown bodies stay frozen.
fn specialize_legacy_cohorts(
    choices:&mut [Option<FunctionVm>],functions:&[Function],groups:&[usize],seed:u64,
) -> usize {
    use FunctionVm::{Opal,Onyx,Quartz};
    let before=assignment_counts(choices);
    let proofs=empty_legacy_groups(choices,functions,groups,functions.len());
    let scores=placement_scores(functions);
    let pool=(0..functions.len()).filter(|&id| {
        let function=&functions[id];let proof=proofs[groups[id]];
        function.active && !function.method && function.pinned.is_none() && function.eligible && function.cell_eligible
            && function.own_work.is_some() && matches!(choices[id],Some(Opal|Onyx|Quartz))
            && proof.active>0 && proof.active==proof.proven && proof.pinned==0
    }).collect::<Vec<_>>();
    let mut rng=Rng::new(seed ^ 0x4c45_4741_4359_5357);
    let ties=(0..functions.len()).map(|_|rng.next()).collect::<Vec<_>>();
    let mut swaps=0;
    for _ in 0..pool.len().min(64) {
        let mut slowest=vec![None;proofs.len()];let mut fastest=vec![None;proofs.len()];
        let mut single_slow=None;let mut single_fast=None;
        let score=|id:usize|(scores[id].unwrap(),ties[id]);
        for &id in &pool {
            let group=groups[id];
            if choices[id]==Some(Onyx) {
                if slowest[group].is_none_or(|old|score(id)>score(old)) {slowest[group]=Some(id);}
                if proofs[group].legacy_members==1 && single_slow.is_none_or(|old|score(id)>score(old)) {single_slow=Some(id);}
            } else {
                if fastest[group].is_none_or(|old|score(id)<score(old)) {fastest[group]=Some(id);}
                if proofs[group].legacy_members==1 && single_fast.is_none_or(|old|score(id)<score(old)) {single_fast=Some(id);}
            }
        }
        let mut best=None;
        for pair in slowest.into_iter().zip(fastest).chain(std::iter::once((single_slow,single_fast))) {
            let (Some(slow),Some(fast))=pair else {continue;};
            let a=scores[slow].unwrap();let b=scores[fast].unwrap();
            if a<=b {continue;}
            let candidate=(a-b,ties[slow]^ties[fast],slow,fast);
            if best.is_none_or(|old:(u64,u64,usize,usize)|candidate.0>old.0 || (candidate.0==old.0 && candidate.1<old.1)) {best=Some(candidate);}
        }
        let Some((_,_,slow,fast))=best else {break;};
        assert!(groups[slow]==groups[fast] || (proofs[groups[slow]].legacy_members==1 && proofs[groups[fast]].legacy_members==1));
        choices.swap(slow,fast);swaps+=1;
    }
    assert_eq!(assignment_counts(choices),before,"legacy cohort swaps preserve every family count");
    swaps
}

/// A small script may draw no Onyx at all. Its proven loop callee can open one
/// through the existing live-capture bridge; every startup family still runs.
fn open_loop_callee_onyx(choices:&mut [Option<FunctionVm>],functions:&[Function],groups:&[usize],seed:u64)->Option<usize> {
    if assignment_counts(choices)[1]!=0 || functions.iter().any(|f|f.active && f.pinned==Some(FunctionVm::Onyx)) {return None;}
    let proofs=empty_legacy_groups(choices,functions,groups,functions.len());
    let mut rng=Rng::new(seed ^ 0x4341_4c4c_4c4f_4f50);
    let selected=(0..functions.len()).filter(|&id| {
        let f=&functions[id];
        f.active && f.loop_called && !f.method && f.pinned.is_none() && f.eligible && f.cell_eligible && f.own_work.is_some()
            && proofs[groups[id]].can_open_onyx()
            && matches!(choices[id],Some(FunctionVm::Mica|FunctionVm::Garnet|FunctionVm::Spinel|FunctionVm::Iolite|FunctionVm::Beryl))
    }).map(|id|(functions[id].placement_score().unwrap(),rng.next(),id)).max().map(|(_,_,id)|id);
    if let Some(id)=selected {choices[id]=Some(FunctionVm::Onyx);}
    selected
}

/// Mark the functions that repeat while member names are still readable.
/// Later passes proxy `object:update()` into keyed calls; routing honours the
/// marker afterwards. The source and its behaviour are unchanged.
pub(crate) fn annotate_hot_paths(ast: Ast) -> Ast {
    let ast=ast.update_positions();
    let mut captures=Captures {
        renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
        functions:vec![Function {active:true,pinned:None,eligible:false,cell_eligible:false,own_work:None,cell_work:None,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
        parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51:false,
        flow:Flow::default(),hints_only:true,
    };
    captures.visit_ast(&ast);
    captures.mark_loop_calls();
    struct Marker {hot:Vec<bool>,next:usize}
    impl VisitorMut for Marker {
        fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
            self.next+=1;
            if self.hot[self.next-1] {function_profiles::annotate_hot(body)}else{body}
        }
    }
    let mut marker=Marker {hot:captures.functions.iter().map(|function|function.active && (function.loop_called || function.repeated)).collect(),next:1};
    let ast=marker.visit_ast(ast);
    assert_eq!(marker.next,captures.functions.len(),"hot-path analysis must preserve function order");
    ast
}

pub(crate) fn route(ast: Ast, seed: u64, lua51: bool) -> (Ast, Option<FunctionVm>) {
    if function_profiles::root_vm(&ast).is_some()
        || function_profiles::root(&ast) == Some(function_profiles::FunctionPreset::Onyx)
    {
        return (ast, None);
    }
    // Refresh grafted token offsets in place; source origins remain in trivia.
    let ast=ast.update_positions();
    let root_analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
    let root_eligible=root_analysis.eligible;
    let (root_cell_eligible,root_cell_work)=if root_eligible {(true,root_analysis.own_work)}
        else {neutral_cell_analysis(onyx_vm::language::compile_block(ast.nodes(),lua51))};
    let mut captures=Captures {
        renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
        functions:vec![Function {active:true,pinned:None,eligible:root_eligible,cell_eligible:root_cell_eligible,own_work:root_analysis.own_work,cell_work:root_cell_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
        parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,
        flow:Flow::default(),hints_only:false,
    };
    captures.visit_ast(&ast);
    captures.mark_loop_calls();
    let size=captures.functions.len();
    let groups=(0..size).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
    let mut weights=vec![0;size];
    let mut eligible=vec![true;size];
    let mut pins=vec![0u8;size];
    let families=[FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::Quartz,FunctionVm::Mica,FunctionVm::Garnet,FunctionVm::Spinel,FunctionVm::Iolite,FunctionVm::Beryl];
    let mut counts=[0usize;8];
    for (id,function) in captures.functions.iter().enumerate().filter(|(_,f)|f.active) {
        let g=groups[id];
        if let Some(pin)=function.pinned {
            let family=families.iter().position(|&vm|vm==pin).expect("active family");
            counts[family]+=1;
            if family<3 { pins[g]|=1<<family; }
        } else {weights[g]+=1;eligible[g]&=function.eligible;}
    }
    // Repeated work takes the fastest machine. Cold code keeps the balanced
    // draw over all eight families; explicit pins always win.
    let mut hot_groups=vec![false;size];
    for (id,function) in captures.functions.iter().enumerate() {
        if function.active && function.pinned.is_none() && function.hot() {hot_groups[groups[id]]=true;}
    }
    let mut rng=Rng::new(seed ^ 0x4D49_5845_4456_4D32);
    let mut order=(0..size).filter(|&g|weights[g]>0).collect::<Vec<_>>();
    rng.shuffle(&mut order);
    // Repeated loop work gets one fast slot before one-time initialization.
    // Static shape and lowered size do not establish runtime call frequency.
    let candidates=(0..size).filter(|&id| {
        let f=&captures.functions[id];
        f.active && !f.method && f.pinned.is_none() && f.cell_eligible
            && (f.own_work.is_some() || f.has_loop) && pins[groups[id]]==0
    }).collect::<Vec<_>>();
    let scores=placement_scores(&captures.functions);
    let rank=|id:usize|scores[id].unwrap();
    let minimum=candidates.iter().map(|&id|rank(id)).min();
    let singleton=candidates.len()==1;
    let favored=candidates.into_iter().max_by_key(|&id|rank(id))
        .filter(|&id|singleton || Some(rank(id))>minimum);
    if let Some(id)=favored {
        let at=order.iter().position(|&g|g==groups[id]).expect("favored active group");
        order.swap(0,at);
    }
    let mut choices=vec![None;size];
    let mut legacy_choices=vec![None;size];
    let mut grouped_members=vec![Vec::new();size];
    for id in 0..size {if captures.functions[id].active && captures.functions[id].pinned.is_none() {grouped_members[groups[id]].push(id);}}
    for g in order {
        // Legacy native-case backends retain capture affinity. New machines
        // share live cells, so a capture group can cross their ISA boundaries.
        let legacy=match pins[g] {
            1=>0,2 if eligible[g]=>1,4=>2,pin if pin.count_ones()>1=>0,
            _ if hot_groups[g]=>2,
            _=>{
                let mut allowed=vec![0,2];
                if eligible[g] && !favored.is_some_and(|id|groups[id]==g) {allowed.push(1);}
                let minimum=allowed.iter().map(|&i|counts[i]).min().unwrap();
                allowed.retain(|&i|counts[i]==minimum);
                allowed[(rng.next()%allowed.len() as u64) as usize]
            }
        };
        legacy_choices[g]=Some(families[legacy]);
        let mut members=std::mem::take(&mut grouped_members[g]);
        rng.shuffle(&mut members);
        if let Some(id)=favored.filter(|&id|groups[id]==g) {
            let at=members.iter().position(|&member|member==id).expect("favored group member");
            members.swap(0,at);
        }
        for id in members {
            let mut allowed=vec![legacy];
            if captures.functions[id].cell_eligible && favored!=Some(id) && !captures.functions[id].hot() {allowed.extend(3..8);}
            let minimum=allowed.iter().map(|&i|counts[i]).min().unwrap();
            allowed.retain(|&i|counts[i]==minimum);
            let family=allowed[(rng.next()%allowed.len() as u64) as usize];
            counts[family]+=1;choices[id]=Some(families[family]);
        }
    }
    let profiling=std::env::var_os("LUARIS_PROFILE").is_some();
    let original_choices=profiling.then(||choices.clone());
    let opened_callee=open_loop_callee_onyx(&mut choices,&captures.functions,&groups,seed);
    let swaps=specialize_assignments(&mut choices,&captures.functions,&groups,&legacy_choices,seed);
    let legacy_swaps=specialize_legacy_cohorts(&mut choices,&captures.functions,&groups,seed);
    let large_swaps=bound_large_cell_assignments(&mut choices,&captures.functions,seed);
    if let Some(original)=original_choices {
        counts=assignment_counts(&choices);
        for pin in captures.functions.iter().filter(|f|f.active).filter_map(|f|f.pinned) {
            counts[families.iter().position(|vm|*vm==pin).unwrap()]+=1;
        }
        for (id,function) in captures.functions.iter().enumerate().filter(|(_,f)|f.active) {
            eprintln!("[profile] mixed VM assignment id={id} group={} legacy={:?} before={:?} after={:?} pinned={:?} eligible={} cells={} own_work={:?} cell_work={:?} has_loop={} loop_called={} repeated={}",
                groups[id],legacy_choices[groups[id]],function.pinned.or(original[id]),function.pinned.or(choices[id]),
                function.pinned,function.eligible,function.cell_eligible,function.own_work,function.cell_work,function.has_loop,function.loop_called,function.repeated);
        }
        eprintln!("[profile] mixed VM loop-callee Onyx slot: {opened_callee:?}");
        eprintln!("[profile] mixed VM lowered-work swaps: {swaps}");
        eprintln!("[profile] mixed VM capture-safe legacy placements: {legacy_swaps}");
        eprintln!("[profile] mixed VM large-cell swaps: {large_swaps}");
    }
    let root=choices[0].expect("chunk routing");
    let mut router=Router {choices,next:1};
    let ast=router.visit_ast(ast);
    assert_eq!(router.next,size,"mixed routing analysis must preserve function order");
    if profiling {
        eprintln!("[profile] mixed VM functions (opal/onyx/quartz/mica/garnet/spinel/iolite/beryl): {counts:?}");
    }
    (ast, Some(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use full_moon::visitors::Visitor;

    fn estimated(work:Option<u32>) -> Function {
        Function {active:true,pinned:None,eligible:true,cell_eligible:true,own_work:work,cell_work:work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}
    }

    #[test]
    fn neutral_iterator_work_survives_legacy_ineligibility() {
        let ast=luaris_ast::parse("local n=0 for _,v in ipairs({1,2}) do n=n+v end return n").unwrap();
        for lua51 in [false,true] {
            assert!(!onyx_vm::mixed_root_analysis(ast.nodes(),lua51).eligible);
            let (eligible,work)=neutral_cell_analysis(onyx_vm::language::compile_block(ast.nodes(),lua51));
            assert!(eligible && work.is_some_and(|work|work>0));
        }
    }

    #[test]
    fn large_cell_budget_keeps_pins_hot_recipients_legacy_slots_and_all_counts() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let baseline=vec![Some(Iolite),Some(Garnet),Some(Garnet),Some(Garnet),Some(Garnet),Some(Mica),Some(Opal),Some(Onyx),Some(Quartz),Some(Spinel),Some(Beryl)];
        let mut functions=(0..baseline.len()).map(|_|estimated(Some(7))).collect::<Vec<_>>();
        functions[0].eligible=false;functions[0].own_work=None;functions[0].cell_work=Some(100000);functions[0].has_loop=true;
        functions[1].loop_called=true;functions[2].has_loop=true;functions[3].pinned=Some(Garnet);
        let mut choices=baseline.clone();let counts=assignment_counts(&choices);
        assert_eq!(bound_large_cell_assignments(&mut choices,&functions,73),1);
        assert_eq!(choices[0],Some(Garnet));assert_eq!(choices[4],Some(Iolite));
        assert_eq!(&choices[1..4],&baseline[1..4]);assert_eq!(&choices[6..9],&baseline[6..9]);
        assert_eq!(assignment_counts(&choices),counts);
        for frozen in [0,1,2] {
            let mut protected=(0..baseline.len()).map(|id|estimated(if id==0 {Some(100000)}else{Some(7)})).collect::<Vec<_>>();
            if frozen==0 {protected[0].pinned=Some(Iolite);}else if frozen==1 {protected[0].method=true;}else{protected[0].loop_called=true;}
            let mut choices=baseline.clone();assert_eq!(bound_large_cell_assignments(&mut choices,&protected,73),0);assert_eq!(choices,baseline);
        }
    }

    #[test]
    fn callable_loops_and_their_callees_rank_before_entry_initialization() {
        let mut functions=vec![estimated(Some(1741)),estimated(Some(363)),estimated(Some(5))];
        functions[0].has_loop=true;functions[1].has_loop=true;functions[2].loop_called=true;
        assert!(functions[0].placement_score()>functions[1].placement_score());
        let scores=placement_scores(&functions);
        assert!(scores[1]>scores[2] && scores[2]>scores[0]);
        for excluded in 0..4 {
            let mut functions=vec![estimated(Some(1741)),estimated(Some(363)),estimated(Some(5))];
            functions[0].has_loop=true;functions[1].has_loop=true;functions[2].loop_called=true;
            match excluded {0=>functions[1].active=false,1=>functions[1].method=true,
                2=>functions[1].pinned=Some(FunctionVm::Mica),_=>functions[1].has_loop=false}
            assert_eq!(placement_scores(&functions)[0],functions[0].placement_score());
        }
    }

    #[test]
    fn large_entry_initialization_does_not_take_the_callback_loop_or_callee_slots() {
        let setup=(1..=32).map(|i|format!("values[i]=values[i]+i*{i}\n")).collect::<String>();
        let leaves=(0..8).map(|i|format!("local function cold{i}(x) return x+{i} end\n")).collect::<String>();
        let source=format!("local values={{}} for i=1,256 do values[i]=i {setup} end {leaves}\nlocal function distance(x)return x*x end\nlocal function update(n) local total=0 for i=1,n do total=total+distance(values[i]) end return total end return update");
        for lua51 in [false,true] {for seed in 1..=16 {
            struct Choices(Vec<FunctionVm>);
            impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
            let (ast,root)=route(luaris_ast::parse(&source).unwrap(),seed,lua51);
            let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
            assert!(matches!(choices.0[8],FunctionVm::Opal|FunctionVm::Onyx|FunctionVm::Quartz),"callee/{seed}/{lua51}: {:?}",choices.0);
            assert!(matches!(choices.0[9],FunctionVm::Opal|FunctionVm::Quartz),"callback/{seed}/{lua51}: {:?}",choices.0);
            choices.0.push(root.unwrap());
            for family in [FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::Quartz,FunctionVm::Mica,FunctionVm::Garnet,FunctionVm::Spinel,FunctionVm::Iolite,FunctionVm::Beryl] {
                assert!(choices.0.contains(&family),"missing {family:?}/{seed}/{lua51}");
            }
        }}
    }

    #[test]
    fn largest_known_body_keeps_a_fast_slot_even_when_there_are_fewer_than_eight_functions() {
        for loops in [
            "for i=1,n do for j=1,4 do total=(total+i*j-i%3+j*7)%100003 end end",
            "local i=1 while i<=n do total=total+i i=i+1 end",
            "local i=1 repeat total=total+i i=i+1 until i>n",
            "for k,v in ipairs({1,2,3}) do total=total+k*v end",
        ] {for count in [1,8] {
            let source=(0..count).map(|i|format!("local function leaf{i}(x) return x+{i} end\n")).collect::<String>()+
                &format!("return function(n) local total=0 {loops} return total end");
            for seed in 1..=32 {
                struct Choices(Vec<FunctionVm>);
                impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
                let (ast,root)=route(luaris_ast::parse(&source).unwrap(),seed,false);
                let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
                assert!(matches!(choices.0[count],FunctionVm::Opal|FunctionVm::Quartz),"{count}/{seed}: {:?}",choices.0);
                if count==8 {
                    choices.0.push(root.unwrap());
                    for family in [FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::Quartz,FunctionVm::Mica,FunctionVm::Garnet,FunctionVm::Spinel,FunctionVm::Iolite,FunctionVm::Beryl] {
                        assert!(choices.0.contains(&family),"missing {family:?}/{seed}");
                    }
                }
            }
        }}
    }

    #[test]
    fn loop_call_tracking_respects_binding_identity_repeated_regions_and_function_boundaries() {
        let cases=[
            ("local function hot() return 1 end for i=hot(),3 do end",vec![false]),
            ("local function hot() return 1 end for i=1,3 do hot() end",vec![true]),
            ("local function hot() return 1 end do local function hot() return 2 end for i=1,3 do hot() end end",vec![false,true]),
            ("local function hot() return 1 end hot=function() return 2 end for i=1,3 do hot() end",vec![false,false]),
            ("local function hot() return 1 end function hot() return 2 end for i=1,3 do hot() end",vec![false,false]),
            ("local function hot() return 1 end for i=1,3 do local function later() hot() end end",vec![false,false]),
            ("local function hot() return ipairs({}) end for k,v in hot() do end",vec![false]),
            ("local function hot() return false end while hot() do break end",vec![true]),
            ("local function hot() return true end repeat until hot()",vec![true]),
            ("local function hot() return function() end end for i=1,3 do hot()() end",vec![false,false]),
        ];
        for (source,expected) in cases {
            let ast=luaris_ast::parse(source).unwrap().update_positions();
            let mut captures=Captures {renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),functions:vec![estimated(Some(0))],
                parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),
                loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51:false,flow:Flow::default(),hints_only:false};
            captures.visit_ast(&ast);captures.mark_loop_calls();
            assert_eq!(captures.functions.iter().skip(1).map(|f|f.loop_called).collect::<Vec<_>>(),expected,"{source}");
        }
    }

    #[test]
    fn repeated_code_stays_on_fast_machines_while_cold_code_and_pins_keep_theirs() {
        use FunctionVm::{Opal,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let cold=(0..12).map(|i|format!("local function cold{i}(x) return x+{i} end\n")).collect::<String>();
        // Bodies in order: cold0..11, leaf, step, make, its closure, looped, the frame callback, pinned.
        let source=format!("{cold}local function leaf(x) return x+1 end\nlocal function step(dt) return leaf(dt) end\nlocal function make(k) return function(v) return v+k end end\nlocal add=make(1)\nlocal function looped(n) local s=0 for i=1,n do s=s+add(i) end return s end\nRunService.Heartbeat:Connect(function(dt) step(dt) end)\nlocal function pinned(--[[!luaris:function:vm:mica]]x) for i=1,3 do x=x+i end return x end\nreturn looped,pinned,cold0");
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
        for lua51 in [false,true] {for seed in 1..=24 {
            let routed=|| {let (ast,_)=route(luaris_ast::parse(&source).unwrap(),seed,lua51);let mut choices=Choices(Vec::new());choices.visit_ast(&ast);choices.0};
            let choices=routed();
            assert_eq!(choices,routed(),"deterministic/{seed}/{lua51}");
            for (name,id) in [("leaf",12),("step",13),("closure",15),("looped",16),("callback",17)] {
                assert!(matches!(choices[id],Opal|Quartz),"{name}/{seed}/{lua51}: {choices:?}");
            }
            assert_eq!(choices[18],Mica,"explicit pin/{seed}/{lua51}");
            assert!(matches!(choices[14],Opal|Quartz),"make owns the closure's captures/{seed}/{lua51}: {choices:?}");
            let cells=choices[..12].iter().filter(|vm|matches!(vm,Mica|Garnet|Spinel|Iolite|Beryl)).map(|vm|vm.name()).collect::<HashSet<_>>();
            assert!(cells.len()>=3,"cold code keeps the cell machines/{seed}/{lua51}: {choices:?}");
        }}
    }

    #[test]
    fn source_hints_mark_methods_called_from_loops_and_routing_honours_the_marker() {
        struct Hot(Vec<bool>);
        impl Visitor for Hot {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::hot(body));}}
        let source="local Entity={} Entity.__index=Entity\nfunction Entity.new(i) return setmetatable({x=i},Entity) end\nfunction Entity:update(dt) self.x=self.x+dt return self.x end\nfunction Entity:describe() return tostring(self.x) end\nlocal list={Entity.new(1)}\nlocal function frame(dt) for i=1,#list do list[i]:update(dt) end end\ngame:GetService('RunService').Heartbeat:Connect(frame)\nreturn list[1]:describe()";
        let hinted=annotate_hot_paths(luaris_ast::parse(source).unwrap());
        let mut hot=Hot(Vec::new());hot.visit_ast(&hinted);
        assert_eq!(hot.0,[false,true,false,true],"new, update, describe, frame");
        assert_eq!(luaris_ast::print(&annotate_hot_paths(hinted.clone())),luaris_ast::print(&hinted),"hints are idempotent");
        // Later passes proxy `object:update()` into a keyed call: only the marker still names the hot method.
        let proxied=luaris_ast::print(&hinted).replace("list[i]:update(dt)","call(list[i],key,dt)");
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
        for seed in 1..=24 {
            let (ast,_)=route(luaris_ast::parse(&proxied).unwrap(),seed,false);
            let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
            assert!(matches!(choices.0[1],FunctionVm::Opal|FunctionVm::Quartz),"update/{seed}: {:?}",choices.0);
        }
    }

    #[test]
    fn direct_local_loop_callees_share_the_fast_machine_of_the_main_loop() {
        for loops in ["for i=1,n do hot(i) end","local i=1 while i<=n do hot(i) i=i+1 end",
            "local i=1 repeat hot(i) i=i+1 until i>n"] {
            let source=format!("local total=0 local function cold() return 1 end local function hot(x) total=total+x end return function(n) {loops} return total end");
            for lua51 in [false,true] {for seed in 1..=32 {
                struct Choices(Vec<FunctionVm>);
                impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
                let (ast,_)=route(luaris_ast::parse(&source).unwrap(),seed,lua51);
                let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
                assert!(matches!(choices.0[1],FunctionVm::Opal|FunctionVm::Quartz),"callee/{seed}/{lua51}/{loops}");
                assert!(matches!(choices.0[2],FunctionVm::Opal|FunctionVm::Quartz),"loop/{seed}/{lua51}/{loops}");
            }}
        }
    }

    #[test]
    fn fast_machine_loop_callee_preserves_customer_captures_tuples_errors_yields_and_revocation() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        let source=r#"local state=0
local function helper(--[[!luaris:function:errors:false]]value,callback,target,...)
 if value<0 then error(callback,0) end
 state=state+value
 if callback then callback(value,state) end
 if target then target.completed=target.completed+1 end
 return state,nil,false,select('#',...),...
end
local function main(--[[!luaris:function:errors:false]]n,callback,target,...)
 local a,b,c,d,e,f
 for i=1,n do a,b,c,d,e,f=helper(i,callback,target,...) end
 return a,b,c,d,e,f
end
return main,helper"#;
        let normal=r#"local main,helper=boot() __loop_callee_active=true
local target={completed=0} local nested=false local seen=0
local callback=function(value,last)
 seen=seen+1
 if not nested then nested=true local a,b,c,d,e,f=main(1,nil,target,nil,9) assert(a==2 and b==nil and c==false and d==2 and e==nil and f==9,'callee reentry tuple') end
 if seen==1 then coroutine.yield('paused',helper(0,nil,nil)) end
end
local co=coroutine.create(function() return main(3,callback,target,nil,7) end)
local ok,pause,value,hole,flag,count=coroutine.resume(co)
assert(ok and pause=='paused' and value==2 and hole==nil and flag==false and count==0,'callee pause tuple')
local mutated=helper(5,nil,target,nil,9) assert(mutated==7,'callee live suspended capture')
local done,last,hole,flag,count,extra,tail=coroutine.resume(co)
assert(done and coroutine.status(co)=='dead' and last==12 and hole==nil and flag==false and count==2 and extra==nil and tail==7,'callee completion tuple')
local identities=true
for _,marker in ipairs({{},function() end}) do local ok,reason=pcall(helper,-1,marker,target) identities=identities and not ok and rawequal(reason,marker) end
local lastread,readhole,readflag,readcount=helper(0,nil,nil)
assert(identities and target.completed==5 and seen==3,'callee effects and error identity')
return pause,value,mutated,last,hole,flag,count,extra,tail,lastread,readhole,readflag,readcount,target.completed,seen,identities"#;
        let revoked=r#"local main,helper=boot() __loop_callee_active=true local target={completed=0}
local co=coroutine.create(function() return main(2,coroutine.yield,target,nil,7) end)
local ok,value,last=coroutine.resume(co) assert(ok and value==1 and last==1 and target.completed==0,'callee revoke pause')
local stop=getfenv().__loop_callee_stop assert(type(stop)=='function' and stop(),'callee owner stop')
local done,value=coroutine.resume(co)
assert((done and value==nil or lua51 and not done and value=='ONYX_REVOKED') and coroutine.status(co)=='dead','callee resumed after revoke: '..tostring(value))
assert(target.completed==0 and select('#',main(1,nil,target))==0 and select('#',helper(1,nil,target))==0 and not stop(),'callee future after revoke')
return true"#;
        for lua51 in [false,true] {for seed in [1,73,334462,(1u64<<50)+73] {
            let text=source.to_owned();
            let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);
                let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
                let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
                let mut root=estimated(analysis.own_work);root.eligible=analysis.eligible;
                root.cell_eligible=analysis.eligible || onyx_vm::language::compile_block(ast.nodes(),lua51).is_ok();
                let mut captures=Captures {renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),functions:vec![root],
                    parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),
                    loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false};
                captures.visit_ast(&ast);captures.mark_loop_calls();
                assert_eq!(captures.functions.len(),3,"fixture must have only root, helper and main");
                assert!(captures.functions[1].loop_called && !captures.functions[1].has_loop && captures.functions[2].has_loop);
                let groups=(0..3).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
                assert_eq!(groups,[groups[0];3],"callee must use the real shared live-capture group");
                assert!(empty_legacy_groups(&[Some(FunctionVm::Mica),Some(FunctionVm::Garnet),Some(FunctionVm::Opal)],&captures.functions,&groups,3)[groups[1]].can_open_onyx());
                struct Choices(Vec<FunctionVm>);
                impl Visitor for Choices {fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());}}
                let (routed,_)=route(ast.clone(),seed,lua51);
                let mut choices=Choices(Vec::new());choices.visit_ast(&routed);
                assert!(matches!(choices.0[0],FunctionVm::Opal|FunctionVm::Quartz),"callee/{seed}/{lua51}");
                assert!(matches!(choices.0[1],FunctionVm::Opal|FunctionVm::Quartz),"main/{seed}/{lua51}");
                let output=luaris_ast::print(&BytecodeVm::with_config(seed,BytecodeVmConfig {
                    implementation:VmImplementation::Mixed,lua51,revocation_key:"__loop_callee_stop".into(),..Default::default()
                }).apply(ast));
                output
            }).unwrap().join().unwrap();
            let actual=format!("local __loop_callee_active=false local __loop_callee_steps=0 local function boot(...) {output} end {normal}");
            let expected=format!("local __loop_callee_active=false local __loop_callee_steps local function boot(...) {source} end {normal}");
            assert_eq!(execute(&actual,lua51),execute(&expected,lua51),"new callee semantic/{seed}/{lua51}");
            let probe=format!("local __loop_callee_active=false local __loop_callee_steps=0 local lua51={lua51} local function boot(...) {output} end {revoked}");
            assert_eq!(execute(&probe,lua51),execute("return true",lua51),"new callee revoke/{seed}/{lua51}");
        }}
    }

    #[test]
    fn first_loop_callee_onyx_requires_proof_and_respects_pins_existing_members_and_native_cases() {
        use FunctionVm::{Opal,Onyx,Mica,Garnet};
        for fault in 0..10 {
            let mut choices=[Some(Opal),Some(Mica),Some(Garnet)];
            let mut functions=[estimated(Some(40)),estimated(Some(8)),estimated(Some(3))];functions[1].loop_called=true;
            match fault {
                0=>functions[2].pinned=Some(Garnet),
                1=>functions[2].own_work=None,
                2=>functions[2].eligible=false,
                3=>functions[2].method=true,
                4=>functions[1].active=false,
                5=>functions[1].loop_called=false,
                6=>choices[1]=Some(Opal),
                7=>choices[2]=Some(Onyx),
                8=>{functions[2].pinned=Some(Onyx);choices[2]=None;},
                _=>{},
            }
            let before=choices;let opened=open_loop_callee_onyx(&mut choices,&functions,&[0,0,0],73);
            if fault==9 {
                assert_eq!(opened,Some(1));assert_eq!(choices,[Some(Opal),Some(Onyx),Some(Garnet)]);
                assert_eq!(open_loop_callee_onyx(&mut choices,&functions,&[0,0,0],73),None);
            } else {assert_eq!(opened,None,"fault {fault}");assert_eq!(choices,before);}
        }
    }

    #[test]
    fn whole_legacy_cohorts_move_large_work_without_splitting_captures_or_changing_counts() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let mut choices=[Some(Garnet),Some(Onyx),Some(Opal),Some(Quartz),Some(Mica),Some(Spinel),Some(Iolite),Some(Beryl)];
        let before=choices;let functions=[38,848,3,4,3,3,3,3].map(|work|estimated(Some(work)));
        let groups=[0,0,2,3,4,5,6,7];
        assert_eq!(specialize_legacy_cohorts(&mut choices,&functions,&groups,73),1);
        assert_eq!(choices[0],before[0]);assert_eq!(choices[1],Some(Opal));assert_eq!(choices[2],Some(Onyx));
        assert_eq!(assignment_counts(&choices),assignment_counts(&before));
        for proof in empty_legacy_groups(&choices,&functions,&groups,8) {assert!(proof.legacy_mask.count_ones()<=1);}
    }

    #[test]
    fn legacy_styles_move_within_a_proven_capture_group_without_changing_its_multiset() {
        use FunctionVm::{Opal,Onyx,Quartz,Garnet};
        let before=[Some(Onyx),Some(Opal),Some(Quartz),Some(Garnet)];
        let functions=[estimated(Some(848)),estimated(Some(3)),estimated(Some(4)),estimated(Some(38))];
        let groups=[0,0,0,0];
        for seed in [1,73,334462] {
            let mut choices=before;
            assert_eq!(specialize_legacy_cohorts(&mut choices,&functions,&groups,seed),1);
            assert_eq!(choices,[Some(Opal),Some(Onyx),Some(Quartz),Some(Garnet)]);
            assert_eq!(assignment_counts(&choices),assignment_counts(&before));
            let old=empty_legacy_groups(&before,&functions,&groups,4)[0];
            let new=empty_legacy_groups(&choices,&functions,&groups,4)[0];
            assert_eq!((old.legacy_members,old.legacy_mask),(new.legacy_members,new.legacy_mask));
        }
    }

    #[test]
    fn legacy_cohort_specialization_freezes_pins_methods_unknowns_multiple_members_and_equal_work() {
        use FunctionVm::{Opal,Onyx,Garnet};
        for fault in 0..8 {
            let mut choices=[Some(Onyx),Some(Garnet),Some(Opal)];let before=choices;
            let mut functions=[estimated(Some(100)),estimated(Some(2)),estimated(Some(1))];
            let groups=[0,0,2];
            match fault {
                0=>functions[1].pinned=Some(Garnet),
                1=>functions[1].own_work=None,
                2=>functions[1].eligible=false,
                3=>functions[1].cell_eligible=false,
                4=>{choices[1]=Some(Onyx);},
                5=>functions[2].own_work=Some(100),
                6=>functions[2].active=false,
                _=>functions[1].method=true,
            }
            let expected=if fault==4 {choices}else{before};
            assert_eq!(specialize_legacy_cohorts(&mut choices,&functions,&groups,73),0,"fault {fault}");
            assert_eq!(choices,expected);
        }
    }

    #[test]
    fn swaps_preserve_all_eight_counts_pins_unknowns_and_native_case_memberships() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let mut choices=vec![Some(Opal),Some(Quartz),Some(Onyx),Some(Mica),Some(Garnet),
            Some(Spinel),Some(Iolite),Some(Beryl),Some(Onyx),Some(Garnet),Some(Mica)];
        let before=choices.clone();
        let mut functions=[Some(1000),Some(1000),Some(4),Some(50),Some(30),Some(100),
            Some(90),Some(60),Some(200),None,Some(500)].into_iter().map(estimated).collect::<Vec<_>>();
        functions[8].pinned=Some(Onyx);
        functions[10].eligible=false; // Cell-only/unsupported legacy work stays frozen.
        let groups=[1,3,0,0,1,1,0,0,2,0,0];
        let swaps=specialize_assignments(&mut choices,&functions,&groups,&[Some(Onyx),Some(Opal),Some(Onyx),Some(Quartz)],73);
        assert!(swaps>0);
        assert_eq!(assignment_counts(&choices),assignment_counts(&before));
        for id in [0,1,8,9,10] {assert_eq!(choices[id],before[id],"frozen assignment {id}");}
        assert_eq!(choices[5],Some(Onyx),"known Opal group can receive the faster existing slot");
        for (id,vm) in choices.iter().enumerate() {
            if *vm==Some(Onyx) && functions[id].pinned.is_none() { assert!(groups[id]==0 || empty_legacy_groups(&before,&functions,&groups,4)[groups[id]].can_open_onyx()); }
        }
        assert!(assignment_counts(&choices).iter().all(|count|*count>0));
    }

    #[test]
    fn uncertain_family_preferences_stay_while_proven_legacy_bridges_can_move() {
        use FunctionVm::{Opal,Onyx,Garnet,Mica,Iolite,Beryl,Spinel};
        for (first,second) in [(Garnet,Mica),(Mica,Iolite),(Iolite,Beryl),(Iolite,Spinel),(Beryl,Spinel)] {
            for work in [[Some(1),Some(1000)],[Some(1000),Some(1)]] {
                let mut choices=[Some(first),Some(second)];let before=choices;
                let functions=work.map(estimated);
                assert_eq!(specialize_assignments(&mut choices,&functions,&[0,0],&[Some(Onyx)],73),0);
                assert_eq!(choices,before);
            }
        }
        let mut choices=[Some(Onyx),Some(Iolite),Some(Opal)];let before=choices;
        let functions=[estimated(Some(1)),estimated(Some(1000)),estimated(Some(2))];
        assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(Opal)],73),1);
        assert_eq!(choices,[Some(Iolite),Some(Onyx),Some(Opal)]);
        assert_eq!(choices[2],before[2]);assert_eq!(assignment_counts(&choices),assignment_counts(&before));
    }

    #[test]
    fn positive_equal_work_gain_ties_are_seeded_but_zero_gain_assignments_stay() {
        use FunctionVm::{Onyx,Iolite,Spinel};
        let collect=|seed| {
            let mut choices=[Some(Onyx),Some(Iolite),Some(Spinel)];
            let functions=[estimated(Some(1)),estimated(Some(100)),estimated(Some(100))];
            assert_eq!(specialize_assignments(&mut choices,&functions,&[0,0,0],&[Some(Onyx)],seed),1);
            choices
        };
        assert_eq!(collect(73),collect(73));
        assert!((1..32).any(|seed|collect(seed)!=collect(73)));
        let mut choices=[Some(Onyx),Some(Iolite)];let before=choices;
        assert_eq!(specialize_assignments(&mut choices,&[estimated(Some(9)),estimated(Some(9))],&[0,0],&[Some(Onyx)],73),0);
        assert_eq!(choices,before);
    }

    #[test]
    fn swap_budget_is_bounded_and_does_not_manufacture_missing_family_coverage() {
        use FunctionVm::{Onyx,Iolite};
        let mut choices=(0..65).map(|_|Some(Onyx)).chain((0..65).map(|_|Some(Iolite))).collect::<Vec<_>>();
        let before=assignment_counts(&choices);
        let functions=(0..65).map(|_|estimated(Some(1))).chain((0..65).map(|_|estimated(Some(100)))).collect::<Vec<_>>();
        assert_eq!(specialize_assignments(&mut choices,&functions,&vec![0;130],&[Some(Onyx)],73),64);
        assert_eq!(assignment_counts(&choices),before);
        assert_eq!(assignment_counts(&choices)[0],0);
        assert_eq!(assignment_counts(&choices)[2],0);
        assert_eq!(admission_families(73,8).len(),8);
    }


    #[test]
    fn empty_legacy_groups_can_take_onyx_without_changing_counts_or_metadata() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let mut choices=[Some(Onyx),Some(Iolite),Some(Garnet),Some(Mica),Some(Spinel),Some(Beryl),Some(Opal),Some(Quartz)];
        let before=choices;
        let functions=[2,1000,20,8,8,8,1,1].map(|work|estimated(Some(work)));
        let groups=[0,1,1,2,2,2,3,4];
        let legacy=[Some(Onyx),Some(Quartz),Some(Onyx),Some(Opal),Some(Quartz)];
        let original_legacy=legacy;
        let proofs=empty_legacy_groups(&choices,&functions,&groups,legacy.len());
        assert_eq!((proofs[1].active,proofs[1].proven,proofs[1].pinned,proofs[1].legacy_members),(2,2,0,0));
        assert!(proofs[1].can_open_onyx());
        assert!(!proofs[0].can_open_onyx());
        assert!(specialize_assignments(&mut choices,&functions,&groups,&legacy,73)>0);
        assert_eq!(choices[1],Some(Onyx));
        assert_eq!(assignment_counts(&choices),assignment_counts(&before));
        assert!(assignment_counts(&choices).iter().all(|count|*count>0));
        for id in [6,7] {assert_eq!(choices[id],before[id]);}
        assert_eq!(legacy,original_legacy);
        assert_eq!(legacy[1],Some(Quartz));
        // The opening proof remains the INITIAL proof, not recomputed state.
        assert!(proofs[1].can_open_onyx());
        assert!(!empty_legacy_groups(&choices,&functions,&groups,legacy.len())[1].can_open_onyx());
    }

    #[test]
    fn initial_bridge_groups_reject_every_pin_and_existing_onyx() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        for pin in [Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl] {
            // Production pins are ABSENT from choices. Looking only at choices
            // would silently miss the old-family pin in this capture group.
            let mut choices=[Some(Onyx),Some(Iolite),None];let before=choices;
            let mut functions=[estimated(Some(1)),estimated(Some(1000)),estimated(Some(2))];
            functions[2].pinned=Some(pin);
            let proof=empty_legacy_groups(&choices,&functions,&[0,1,1],2)[1];
            assert_eq!(proof.pinned,1);
            assert_eq!(proof.legacy_members,usize::from(matches!(pin,Opal|Onyx|Quartz)));
            assert!(!proof.can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(Quartz)],73),0);
            assert_eq!(choices,before);
            assert_eq!(functions[2].pinned,Some(pin));
        }
        for old in [Opal,Onyx,Quartz] {
            let mut choices=[Some(Onyx),Some(Iolite),Some(old)];let before=choices;
            let functions=[estimated(Some(1)),estimated(Some(1000)),estimated(Some(2))];
            let proof=empty_legacy_groups(&choices,&functions,&[0,1,1],2)[1];
            assert_eq!(proof.legacy_members,1);
            assert_ne!(proof.legacy_mask,0);
            if old==Onyx {
                assert!(!proof.can_open_onyx());
                assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(Quartz)],73),0);
                assert_eq!(choices,before);
            } else {
                assert!(proof.can_open_onyx());
                assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(old)],73),1);
                assert_eq!(choices,[Some(Iolite),Some(Onyx),Some(old)]);
                assert_eq!(choices[2],before[2]);assert_eq!(assignment_counts(&choices),assignment_counts(&before));
            }
        }
    }

    #[test]
    fn empty_group_opening_requires_all_active_members_to_have_known_eligibility() {
        use FunctionVm::{Onyx,Quartz,Iolite,Garnet};
        for blocker in 0..4 {
            let mut choices=[Some(Onyx),Some(Iolite),Some(Garnet)];
            let mut functions=[estimated(Some(1)),estimated(Some(1000)),estimated(Some(2))];
            match blocker {
                0=>functions[2].eligible=false,
                1=>functions[2].cell_eligible=false,
                2=>functions[2].own_work=None, // Includes methods/unknown/external bodies.
                3=>choices[2]=None, // Unassigned active members are not evidence.
                _=>unreachable!(),
            }
            let before=choices;
            let proof=empty_legacy_groups(&choices,&functions,&[0,1,1],2)[1];
            assert_eq!(proof.active,2);assert_eq!(proof.proven,1);
            assert!(!proof.can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(Quartz)],73),0);
            assert_eq!(choices,before);
        }
        for pin in [None,Some(FunctionVm::None)] {
            let mut choices=[Some(Onyx),Some(Iolite),None];let before=choices;
            let mut functions=[estimated(Some(1)),estimated(Some(1000)),estimated(None)];
            functions[2].active=false;functions[2].pinned=pin;
            functions[2].eligible=false;functions[2].cell_eligible=false;
            let proof=empty_legacy_groups(&choices,&functions,&[0,1,1],3)[1];
            assert_eq!(proof.active,1);assert!(proof.can_open_onyx());
            assert!(!empty_legacy_groups(&choices,&functions,&[0,1,1],3)[2].can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1,1],&[Some(Onyx),Some(Quartz),None],73),1);
            assert_eq!(choices[2],before[2]);
            assert_eq!(functions[2].pinned,pin);
            assert_eq!(assignment_counts(&choices),assignment_counts(&before));
        }
    }

    #[test]
    fn empty_group_permission_does_not_move_zero_gain_or_create_missing_onyx() {
        use FunctionVm::{Onyx,Quartz,Iolite,Garnet};
        for work in [8,9] {
            let mut choices=[Some(Onyx),Some(Iolite)];let before=choices;
            let functions=[estimated(Some(9)),estimated(Some(work))];
            assert!(empty_legacy_groups(&choices,&functions,&[0,1],2)[1].can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&functions,&[0,1],&[Some(Onyx),Some(Quartz)],73),0);
            assert_eq!(choices,before);
        }
        let mut choices=[Some(Garnet),Some(Iolite)];let before=assignment_counts(&choices);
        assert!(empty_legacy_groups(&choices,&[estimated(Some(1)),estimated(Some(100))],&[0,1],2)[1].can_open_onyx());
        specialize_assignments(&mut choices,&[estimated(Some(1)),estimated(Some(100))],&[0,1],&[Some(Quartz),Some(Quartz)],73);
        assert_eq!(assignment_counts(&choices),before);
        assert_eq!(assignment_counts(&choices)[1],0,"an absent Onyx slot cannot be manufactured");
    }

    #[test]
    fn empty_group_actual_capture_environment_yield_metamethod_and_error_routes_match_native() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        use FunctionVm::{Onyx,Quartz,Garnet,Iolite};
        let cases=[
            ("capture","n=n+x return n","return work(3),sibling(),work(4),oldslot(2)"),
            ("environment","n=n+x local before=value setfenv(work,getfenv().replacement) return before,value,n","local env=setmetatable({value=17},{__index=getfenv()}) env.replacement=setmetatable({value=29},{__index=env}) setfenv(work,env) return work(3),sibling(),oldslot(2)"),
            ("yield","n=n+x local other=coroutine.yield(n) n=n+other return n","local co=coroutine.create(work) local a,b=coroutine.resume(co,3) local c,d=coroutine.resume(co,5) return a,b,c,d,sibling(),oldslot(2)"),
            ("metamethod","n=n+x return operand+x,n","operand=setmetatable({},{__add=function(a,b)n=n+1 return b+7 end}) return work(3),sibling(),oldslot(2)"),
            ("source_error","n=n+x\nerror('EMPTY_GROUP_SOURCE_ERROR')","local ok,reason=pcall(work,3) return ok,type(reason),string.find(reason,'EMPTY_GROUP_SOURCE_ERROR',1,true)~=nil,sibling(),oldslot(2),reason"),
        ];
        for lua51 in [false,true] {for (name,body,tail) in cases {
            // A reliable high-work member and an independent existing Onyx slot.
            // These internal selections model router output, not mutable user pins.
            let source=format!("local n=0\nlocal operand\nlocal function oldslot(x)return x+1 end\nlocal function work(x)\n{}{body}\nend\nlocal function sibling()return n end\n{tail}\n","n=n+1\n".repeat(64));
            let text=source.clone();
            let outputs=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);
                let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
                let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
                let mut captures=Captures {
                    renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
                    functions:vec![Function {active:true,pinned:None,eligible:analysis.eligible,cell_eligible:analysis.eligible,own_work:analysis.own_work,cell_work:analysis.own_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
                    parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false,
                };
                captures.visit_ast(&ast);
                let groups=(0..captures.functions.len()).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
                assert_eq!(groups[0],groups[2],"work shares the live root capture");
                assert_ne!(groups[1],groups[2],"the independent Onyx slot is a different group");
                let mut before=vec![Some(Garnet);captures.functions.len()];
                before[1]=Some(Onyx);before[2]=Some(Iolite);
                let mut legacy=vec![Some(Quartz);captures.functions.len()];
                legacy[groups[1]]=Some(Onyx);
                let original_legacy=legacy.clone();
                let proofs=empty_legacy_groups(&before,&captures.functions,&groups,legacy.len());
                assert!(proofs[groups[2]].can_open_onyx(),"fixture must actually exercise a proven empty group");
                let mut after=before.clone();
                assert!(specialize_assignments(&mut after,&captures.functions,&groups,&legacy,73)>0);
                assert_eq!(after[2],Some(Onyx),"the high-work capture member must really enter Onyx");
                assert_ne!(after[1],Some(Onyx));
                assert_eq!(assignment_counts(&after),assignment_counts(&before));
                assert_eq!(legacy,original_legacy);
                struct Origins(Vec<Option<usize>>);
                impl Visitor for Origins {fn visit_function_body(&mut self,body:&FunctionBody){self.0.push(luaris_ast::source_map::line(body));}}
                let origins=|ast:&Ast| {let mut visitor=Origins(Vec::new());visitor.visit_ast(ast);visitor.0};
                let expected_origins=origins(&ast);
                assert!(expected_origins.iter().all(Option::is_some));
                [before,after].into_iter().map(|selections| {
                    let root=selections[0].unwrap();
                    let mut router=Router {choices:selections,next:1};
                    let annotated=router.visit_ast(ast.clone());
                    assert_eq!(router.next,captures.functions.len());
                    assert_eq!(origins(&annotated),expected_origins);
                    luaris_ast::print(&BytecodeVm::with_config(73,BytecodeVmConfig{implementation:root.implementation().unwrap(),lua51,error_handling:true,..Default::default()}).apply(annotated))
                }).collect::<Vec<_>>()
            }).unwrap().join().unwrap();
            // Native source locations include this oracle's wrapper lines. Keep
            // that host contract separate from the compiler's original-line map.
            let observable=|text:&str|if name=="source_error" {
                format!("local function case(...)\n{text}\nend local a,b,c,d,e=case() return a,b,c,d,e")
            }else{text.to_owned()};
            let native=execute(&observable(&source),lua51);
            for (phase,output) in ["before","after"].into_iter().zip(outputs) {
                assert_eq!(execute(&observable(&output),lua51),native,"{name}/{lua51}/{phase}");
                if name=="source_error" && !lua51 {
                    let line=source.lines().position(|line|line.contains("error('EMPTY_GROUP_SOURCE_ERROR')")).unwrap()+1;
                    let probe=format!("local function case(...)\n{output}\nend local _,_,_,_,_,reason=case() return type(reason),string.find(reason,'Luaris source line {line}:',1,true)~=nil");
                    assert_eq!(execute(&probe,false),"string\tstring\nboolean\ttrue\nN\t2\n","real Luau original error line/{phase}");
                }
            }
        }}
    }

    #[test]
    fn cell_and_quartz_bridges_preserve_native_grandchildren_reentry_yields_environment_and_denial() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        use FunctionVm::{Quartz,Garnet,Mica,Spinel};
        let source=r#"local state=0 local witness={value=0}
for _,value in ipairs({1,2}) do state=state+value end
witness.value=state
local function work(--[[!luaris:function:errors:false]]n,callback,target)
 local environment=getfenv()
 if n<0 then error(callback,0) end
 local total=0
 for i=1,n do state=state+i witness.value=state if callback then callback(i) end total=total+target.value end
 return total,state,environment.__quartz_global
end
local function small() return state end
local function native(--[[!luaris:function:vm:none]])
 return function(--[[!luaris:function:vm:none]]delta) state=state+delta witness.value=state return state end
end
return work,small,native(),witness"#;
        let normal=r#"local work,small,touch,witness=boot()
local environment=setmetatable({__quartz_global=73},{__index=getfenv()}) setfenv(work,environment)
local nested=false local target=setmetatable({},{__index=function(_,key)
 assert(key=='value','Quartz pair property')
 if not nested then nested=true local result=work(1,nil,{value=3}) assert(result==3,'Quartz pair reentry') end
 return touch(1)
end})
local co=coroutine.create(function()return work(3,function(i)if i==1 then coroutine.yield('paused',small()) end end,target)end)
local ok,pause,value=coroutine.resume(co) assert(ok and pause=='paused','Quartz pair pause: '..tostring(pause))
local before=small() touch(7) environment.__quartz_global=97
local done,total,last,global=coroutine.resume(co) assert(done and coroutine.status(co)=='dead','Quartz pair completion: '..tostring(total))
local marker={} local failed,reason=pcall(work,-1,marker,target)
local fn=function()end local fnfailed,fnreason=pcall(work,-1,fn,target)
return pause,value,before,total,last,global,small(),not failed and rawequal(reason,marker),not fnfailed and rawequal(fnreason,fn),touch(0),witness.value"#;
        let revoked=r#"local work,small,touch,witness=boot() local target={value=17}
local co=coroutine.create(function()return work(2,coroutine.yield,target)end)
local ok,value=coroutine.resume(co) assert(ok and value==1,'Quartz pair revoke pause: '..tostring(value))
local before=touch(0) assert(witness.value==before,'Quartz pair live witness') assert(getfenv().__quartz_size_stop(),'Quartz pair revoker')
local done,value=coroutine.resume(co)
assert(done and value==nil and coroutine.status(co)=='dead','Quartz pair resumed after revocation: '..tostring(value))
assert(select('#',work(1,nil,target))==0,'Quartz pair future work')
assert(select('#',small())==0,'Quartz pair future read')
assert(witness.value==before,'Quartz pair mutated a customer witness after denial') return true"#;
        for lua51 in [false,true] {for target in [Garnet,Mica] {
            let text=source.to_owned();
            let outputs=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);
                let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
                let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
                assert!(!analysis.eligible,"iterator root must genuinely block the all-member first-Onyx proof");
                let (root_cells,root_work)=neutral_cell_analysis(onyx_vm::language::compile_block(ast.nodes(),lua51));
                assert!(root_cells);
                let mut captures=Captures {
                    renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
                    functions:vec![Function {active:true,pinned:None,eligible:false,cell_eligible:root_cells,own_work:None,cell_work:root_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
                    parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false,
                };
                captures.visit_ast(&ast);captures.mark_loop_calls();
                assert_eq!(captures.functions.len(),5,"work,small,native parent,native grandchild");
                assert!(captures.functions[1].eligible && captures.functions[1].cell_eligible && captures.functions[1].own_work.is_some());
                assert!(captures.functions[2].eligible && captures.functions[2].cell_eligible && !captures.functions[2].has_loop && !captures.functions[2].loop_called);
                assert!(!captures.functions[3].active && !captures.functions[4].active);
                let groups=(0..captures.functions.len()).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
                assert_eq!(groups[0],groups[1]);assert_eq!(groups[1],groups[2]);
                // Inactive native bodies are outside router affinity groups;
                // the runtime oracle below still checks their actual live cells.
                let before=vec![Some(Spinel),Some(Quartz),Some(target),None,None];
                let mut after=before.clone();
                after.swap(1,2);
                assert_eq!(after[1],Some(target));assert_eq!(after[2],Some(Quartz));
                assert_eq!(assignment_counts(&after),assignment_counts(&before));
                [before,after].into_iter().map(|selections| {
                    let mut router=Router {choices:selections,next:1};let annotated=router.visit_ast(ast.clone());
                    assert_eq!(router.next,captures.functions.len());
                    let rooted=luaris_ast::parse(&(function_profiles::root_vm_marker(Spinel)+&luaris_ast::print(&annotated))).unwrap();
                    luaris_ast::print(&BytecodeVm::with_config(73,BytecodeVmConfig {
                        implementation:VmImplementation::Mixed,lua51,revocation_key:"__quartz_size_stop".into(),..Default::default()
                    }).apply(rooted))
                }).collect::<Vec<_>>()
            }).unwrap().join().unwrap();
            let expected=execute(&format!("local function boot(...) {source} end {normal}"),lua51);
            for (phase,output) in ["before","after"].into_iter().zip(outputs) {
                assert_eq!(execute(&format!("local function boot(...) {output} end {normal}"),lua51),expected,"Quartz pair semantic/{target:?}/{phase}/{lua51}");
                let probe=format!("local function boot(...) {output} end {revoked}");
                assert_eq!(execute(&probe,lua51),execute("return true",lua51),"Quartz pair denial/{target:?}/{phase}/{lua51}");
            }
        }}
    }

    #[test]
    fn cohort_placement_preserves_live_captures_reentry_environment_yields_errors_and_revocation() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        let source=r#"local state=0
local function touch(--[[!luaris:function:vm:none]]delta) state=state+delta return state end
local function hot(--[[!luaris:function:errors:false]]n,callback,target)
 local environment=getfenv()
 if n<0 then error(callback,0) end
 local total=0
 for i=1,n do state=state+i if callback then callback(i) end total=(total+i*7-i%11+target.value)%100003 end
 return total,state,environment.__cohort_global
end
local function read() return state end
local function a(x) return x+1 end local function b(x) return x+2 end
local function c(x) return x+3 end local function d(x) return x+4 end
local function e(x) return x+5 end local function f(x) return x+6 end
local function g(x) return x+7 end local function h(x) return x+8 end
return hot,touch,read,a,b,c,d,e,f,g,h"#;
        let normal=r#"local hot,touch,read,a,b,c,d,e,f,g,h=boot()
local environment=setmetatable({__cohort_global=73},{__index=getfenv()}) setfenv(hot,environment)
local nested=false local target=setmetatable({},{__index=function(_,key)
 assert(key=='value','cohort property') if not nested then nested=true local result=hot(1,nil,{value=3}) assert(type(result)=='number','cohort reentry') end
 return touch(1)
end})
local co=coroutine.create(function() return hot(3,function(i) if i==1 then coroutine.yield('paused',read()) end end,target) end)
local ok,pause,value=coroutine.resume(co) assert(ok and pause=='paused','cohort pause: '..tostring(pause)) local before=read() touch(7)
local done,total,last,global=coroutine.resume(co) assert(done and coroutine.status(co)=='dead','cohort completion: '..tostring(total))
local marker={} local failed,reason=pcall(hot,-1,marker,target)
local fn=function() end local fnfailed,fnreason=pcall(hot,-1,fn,target)
return pause,value,before,total,last,global,read(),not failed and rawequal(reason,marker),not fnfailed and rawequal(fnreason,fn),a(1),b(1),c(1),d(1),e(1),f(1),g(1),h(1)"#;
        let revoked=r#"local hot,touch,read=boot() local target={value=17}
local co=coroutine.create(function() return hot(2,coroutine.yield,target) end)
local ok,value=coroutine.resume(co) assert(ok and value==1,'cohort revoke pause: '..tostring(value))
assert(getfenv().__cohort_stop(),'cohort revoke callback') local done,value=coroutine.resume(co)
assert((done and value==nil or lua51 and not done and value=='ONYX_REVOKED') and coroutine.status(co)=='dead','cohort resumed after revoke: '..tostring(value))
assert(select('#',hot(1,nil,target))==0 and select('#',read())==0 and target.value==17,'cohort future after revoke') return true"#;
        for lua51 in [false,true] {for seed in [1,7,31,73,991,1234,334462,(1<<50)+73] {
            let text=source.to_owned();
            let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);
                let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap());
                luaris_ast::print(&BytecodeVm::with_config(seed,BytecodeVmConfig {
                    implementation:VmImplementation::Mixed,lua51,revocation_key:"__cohort_stop".into(),..Default::default()
                }).apply(ast))
            }).unwrap().join().unwrap();
            let actual=format!("local function boot(...) {output} end {normal}");
            let expected=format!("local function boot(...) {source} end {normal}");
            assert_eq!(execute(&actual,lua51),execute(&expected,lua51),"cohort semantic/{seed}/{lua51}");
            let probe=format!("local function boot(...) {output} end local lua51={lua51} {revoked}");
            let observed=execute(&probe,lua51);
            assert_eq!(observed,execute("return true",lua51),"cohort revoke/{seed}/{lua51}");
        }}
    }

    #[test]
    fn mixed_source_errors_environments_captures_yields_and_pins_match_native() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig,VmImplementation};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        let cases=[
            "local n=0 local function add(x)n=n+x return n end local function read()return n end return add(3),read(),add(4),read()",
            "local function f() return value end local env=setmetatable({value=17},{__index=getfenv()}) setfenv(f,env) return f()",
            "local function f()\n local value=3\n error('ROUTER_SOURCE_ERROR',0)\nend local ok,reason=pcall(f) return ok,type(reason),string.find(reason,'ROUTER_SOURCE_ERROR',1,true)~=nil",
            "local log='' local mt={__add=function(a,b)log=log..'A' return 7 end} local t=setmetatable({},mt) local function f(x)return t+x end return f(3),log",
            "local function f(v)local other=coroutine.yield(v+1) return v+other end local co=coroutine.create(f) local ok,a=coroutine.resume(co,3) local yes,b=coroutine.resume(co,5) return ok,a,yes,b",
            "local function a(--[[!luaris:function:vm:onyx]]x)return x+1 end local function b(--[[!luaris:function:vm:opal]]x)return x+2 end local function c(--[[!luaris:function:vm:quartz]]x)return x+3 end local function d(--[[!luaris:function:vm:none]]x)return x+4 end local t={value=7} function t:read()return self.value end return a(1),b(1),c(1),d(1),t:read()",
        ];
        for lua51 in [false,true] {for source in cases {
            let text=source.to_owned();
            let output=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);
                let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap());
                luaris_ast::print(&BytecodeVm::with_config(73,BytecodeVmConfig{implementation:VmImplementation::Mixed,lua51,..Default::default()}).apply(ast))
            }).unwrap().join().unwrap();
            assert_eq!(execute(&output,lua51),execute(source,lua51),"{lua51}/{source}");
        }}
    }

    #[test]
    fn routing_refreshes_grafted_offsets_without_losing_original_lines() {
        let source="\nlocal function outer(value)\n local function inner()\n  return value\n end\n return inner\nend\nlocal t={}\nfunction t:read()\n return function() return self.x end\nend\n";
        let _scope=luaris_ast::source_map::Scope::enter(source);
        let original=luaris_ast::source_map::mark_original(luaris_ast::parse(source).unwrap());
        struct Origins(Vec<Option<usize>>);
        impl Visitor for Origins {
            fn visit_function_body(&mut self, body:&FunctionBody) {
                self.0.push(luaris_ast::source_map::line(body));
            }
        }
        let origins=|ast:&Ast| {let mut visitor=Origins(Vec::new());visitor.visit_ast(ast);visitor.0};
        let expected=origins(&original);
        assert_eq!(expected,vec![Some(2),Some(3),Some(9),Some(10)]);
        // Independently parsed fragments arrive with overlapping token offsets.
        struct Grafted;
        impl VisitorMut for Grafted {
            fn visit_token_reference(&mut self, token:full_moon::tokenizer::TokenReference)->full_moon::tokenizer::TokenReference {
                full_moon::tokenizer::TokenReference::new(token.leading_trivia().cloned().collect(),Token::new(token.token_type().clone()),token.trailing_trivia().cloned().collect())
            }
        }
        let expected_routing=route(original.clone(),73,false);
        let actual=route(Grafted.visit_ast(original),73,false);
        assert_eq!(actual.1,expected_routing.1);
        assert_eq!(actual.0.to_string(),expected_routing.0.to_string());
        assert_eq!(origins(&actual.0),expected);
    }

    #[test]
    fn admission_always_covers_eight_families_and_varies_order_and_repeats() {
        use crate::bytecode_vm::VmImplementation::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        let first=admission_families(1,11);
        assert_eq!(first,admission_families(1,11));
        for seed in 0..128 {
            let choices=admission_families(seed,8+(seed%4) as usize);
            for family in [Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl] { assert!(choices[..8].contains(&family)); }
        }
        assert!((2..32).any(|seed|admission_families(seed,11)!=first));
    }

    #[test]
    fn routing_is_balanced_reproducible_and_build_dependent() {
        let source=(0..15).map(|i|format!("local function f{i}(x) return x+{i} end\n")).collect::<String>();
        let collect=|seed| {
            struct Choices(Vec<FunctionVm>);
            impl Visitor for Choices { fn visit_function_body(&mut self, body:&FunctionBody) { self.0.push(function_profiles::selected_vm(body).unwrap()); } }
            let (ast,root)=route(luaris_ast::parse(&source).unwrap(),seed,false);
            let mut choices=Choices(Vec::new()); choices.visit_ast(&ast); choices.0.push(root.unwrap()); choices.0
        };
        let first=collect(1); assert_eq!(first,collect(1));
        let counts=[FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::Quartz,FunctionVm::Mica,FunctionVm::Garnet,FunctionVm::Spinel,FunctionVm::Iolite,FunctionVm::Beryl].map(|family|first.iter().filter(|&&vm|vm==family).count());
        assert!(counts.iter().all(|&count|(1..=3).contains(&count)),"{counts:?}");
        assert!((2..20).any(|seed|collect(seed)!=first));
    }

    #[test]
    fn explicit_choices_and_iteration_keep_their_required_family() {
        let source="local function a(--[[!luaris:function:vm:opal]]x) return x end\nlocal function b(--[[!luaris:function:vm:onyx]]x) return x end\nlocal function c(--[[!luaris:function:vm:none]]x) return x end\nlocal function d(t) for _,v in ipairs(t) do print(v) end end";
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices { fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());} }
        let (ast,_)=route(luaris_ast::parse(source).unwrap(),7,false);
        let mut choices=Choices(Vec::new()); choices.visit_ast(&ast);
        assert_eq!(&choices.0[..3],&[FunctionVm::Opal,FunctionVm::Onyx,FunctionVm::None]);
        assert_ne!(choices.0[3],FunctionVm::Onyx,"automatic iterator routing avoids the slower stack iterator path");
    }

    #[test]
    fn shared_captures_stay_together_without_merging_shadowed_bindings() {
        let source="local value=1 local function outer() local value=2 local function inner() value=value+1 return value end return inner end local function other() return value end";
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices { fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(function_profiles::selected_vm(body).unwrap());} }
        for seed in [1,73,991] {
            let (ast,root)=route(luaris_ast::parse(source).unwrap(),seed,false);
            let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
            let legacy=|vm:FunctionVm|vm.implementation().unwrap().cell_family().is_none();
            if legacy(choices.0[0]) && legacy(choices.0[1]) {assert_eq!(choices.0[0],choices.0[1]);}
            if legacy(root.unwrap()) && legacy(choices.0[2]) {assert_eq!(root,Some(choices.0[2]));}
        }
    }

    #[test]
    fn capture_affinity_preserves_explicit_pins_and_iterator_cost_policy() {
        for (pin,expected) in [("onyx",FunctionVm::Onyx),("opal",FunctionVm::Opal),("quartz",FunctionVm::Quartz)] {
            let source=format!("work=function() local value=0 local function add(--[[!luaris:function:vm:{pin}]]x) value=value+x end add(7) return value end");
            let (ast,_)=route(luaris_ast::parse(&source).unwrap(),73,false);
            struct Choices(Vec<FunctionVm>);
            impl Visitor for Choices {fn visit_function_body(&mut self,b:&FunctionBody){self.0.push(function_profiles::selected_vm(b).unwrap());}}
            let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
            assert_eq!(choices.0[1],expected);
            if choices.0[0].implementation().unwrap().cell_family().is_none() {assert_eq!(choices.0[0],expected);}
        }
        let source="work=function(t) local value=0 local function add(x) value=value+x end for _,x in ipairs(t) do add(x) end return value end";
        let (ast,_)=route(luaris_ast::parse(source).unwrap(),73,false);
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices {fn visit_function_body(&mut self,b:&FunctionBody){self.0.push(function_profiles::selected_vm(b).unwrap());}}
        let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
        if choices.0[0].implementation().unwrap().cell_family().is_none() && choices.0[1].implementation().unwrap().cell_family().is_none() {assert_eq!(choices.0[0],choices.0[1]);}
        assert_ne!(choices.0[0],FunctionVm::Onyx);
    }

    #[test]
    fn implicit_self_captures_do_not_merge_unrelated_methods() {
        let source="local t={} function t:a() return function() return self.x end end function t:b() return function() return self.y end end";
        struct Choices(Vec<FunctionVm>);
        impl Visitor for Choices {fn visit_function_body(&mut self,b:&FunctionBody){self.0.push(function_profiles::selected_vm(b).unwrap());}}
        for seed in [1,73] {
            let (ast,_)=route(luaris_ast::parse(source).unwrap(),seed,false);
            let mut choices=Choices(Vec::new());choices.visit_ast(&ast);
            for pair in [&choices.0[..2],&choices.0[2..]] {
                if pair.iter().all(|vm|vm.implementation().unwrap().cell_family().is_none()) {assert_eq!(pair[0],pair[1]);}
            }
        }
    }
    #[test]
    fn occupied_legacy_bridge_preserves_all_eight_counts_and_every_legacy_assignment() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        for root in [Opal,Quartz] {for seed in [0,73,334462,u64::MAX] {
            let mut choices=[Some(root),Some(Onyx),Some(Mica),Some(Garnet),Some(Spinel),Some(Iolite),Some(Beryl),Some(if root==Opal {Quartz}else{Opal})];
            let functions=[38,3,786,3,3,3,3,3].map(|work|estimated(Some(work)));
            let groups=[0,1,0,3,4,5,6,7];let mut legacy=[Some(root);8];legacy[1]=Some(Onyx);legacy[7]=choices[7];
            let before=choices;let metadata=legacy;
            let initial=empty_legacy_groups(&choices,&functions,&groups,legacy.len());
            assert_eq!((initial[0].active,initial[0].proven,initial[0].pinned,initial[0].legacy_members),(2,2,0,1));
            assert_eq!(initial[0].legacy_mask,if root==Opal {1}else{4});
            assert!(initial[0].can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&functions,&groups,&legacy,seed),1);
            assert_eq!(choices[2],Some(Onyx));assert_eq!(choices[1],Some(Mica));
            assert_eq!(assignment_counts(&choices),assignment_counts(&before));
            assert!(assignment_counts(&choices).iter().all(|&count|count>0));
            for id in [0,7] {assert_eq!(choices[id],before[id]);}
            assert_eq!(legacy,metadata);
            // The retained initial proof is authoritative; the opening is not
            // licensed by recomputing a group after a slot has moved out.
            assert!(initial[0].can_open_onyx());
            assert!(!empty_legacy_groups(&choices,&functions,&groups,legacy.len())[0].can_open_onyx());
        }}
    }

    #[test]
    fn occupied_legacy_bridge_rejects_pins_unknown_methods_unsupported_and_missing_members() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl};
        for root in [Opal,Quartz] {
            for pin in [Opal,Onyx,Quartz,Mica,Garnet,Spinel,Iolite,Beryl] {
                let mut functions=[estimated(Some(38)),estimated(Some(3)),estimated(Some(786)),estimated(Some(2))];
                let mut choices=[Some(root),Some(Onyx),Some(Mica),None];let before=choices;
                functions[3].pinned=Some(pin);
                let groups=[0,1,0,0];let legacy=[Some(root),Some(Onyx)];
                let proof=empty_legacy_groups(&choices,&functions,&groups,legacy.len())[0];
                assert_eq!(proof.pinned,1);assert!(!proof.can_open_onyx());
                assert_eq!(specialize_assignments(&mut choices,&functions,&groups,&legacy,73),0);
                assert_eq!(choices,before);assert_eq!(functions[3].pinned,Some(pin));
            }
            for blocker in 0..4 {
                let mut functions=[estimated(Some(38)),estimated(Some(3)),estimated(Some(786)),estimated(Some(2))];
                let mut choices=[Some(root),Some(Onyx),Some(Mica),Some(Mica)];
                match blocker {0=>functions[3].eligible=false,1=>functions[3].cell_eligible=false,
                    2=>functions[3].own_work=None,3=>choices[3]=None,_=>unreachable!()}
                let before=choices;let groups=[0,1,0,0];let legacy=[Some(root),Some(Onyx)];
                let proof=empty_legacy_groups(&choices,&functions,&groups,legacy.len())[0];
                assert_eq!((proof.active,proof.proven),(3,2));assert!(!proof.can_open_onyx());
                assert_eq!(specialize_assignments(&mut choices,&functions,&groups,&legacy,73),0);
                assert_eq!(choices,before);
            }
        }
    }

    // Select the effective root AFTER the initial proof/manual assignments.
    // Keep the original request Mixed so its quiet owner-denial contract and
    // admission path remain real; the marker prevents a second routing pass.
    fn occupied_bridge_root_marker(ast: Ast, root: FunctionVm) -> Ast {
        let marker=luaris_ast::parse(&function_profiles::root_vm_marker(root)).unwrap();
        let leading=marker.eof().leading_trivia().chain(marker.eof().trailing_trivia()).cloned().collect();
        struct Mark {leading:Option<Vec<Token>>}
        impl VisitorMut for Mark {
            fn visit_token_reference(&mut self, token:full_moon::tokenizer::TokenReference) -> full_moon::tokenizer::TokenReference {
                if let Some(mut leading)=self.leading.take() {
                    leading.extend(token.leading_trivia().cloned());
                    full_moon::tokenizer::TokenReference::new(
                        leading, token.token().clone(), token.trailing_trivia().cloned().collect(),
                    )
                } else {token}
            }
        }
        let mut mark=Mark {leading:Some(leading)};
        let annotated=mark.visit_ast(ast);
        assert!(mark.leading.is_none());
        assert_eq!(function_profiles::root_vm(&annotated),Some(root));
        annotated
    }

    // Compile the existing before/after live-binding paths, with real occupied
    // Opal/Quartz roots. This test helper never adds a runtime bridge or swaps
    // the root. It also probes the actual selected work compiler and dispatcher.
    fn occupied_bridge_outputs(source: &str, root: FunctionVm, lua51: bool, seed: u64) -> Vec<String> {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig};
        use luaris_ast::Transform;
        use FunctionVm::{Onyx,Mica};
        let text=source.to_owned();
        std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
            let _origins=luaris_ast::source_map::Scope::enter(&text);
            let _provenance=luaris_ast::provenance::build_scope(&text);
            let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
            let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
            let root_cells=analysis.eligible || onyx_vm::language::compile_block(ast.nodes(),lua51).is_ok();
            let mut captures=Captures {
                renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
                functions:vec![Function {active:true,pinned:None,eligible:analysis.eligible,cell_eligible:root_cells,own_work:analysis.own_work,cell_work:analysis.own_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
                parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false,
            };
            captures.visit_ast(&ast);
            assert!(captures.functions.len()>=4);
            let groups=(0..captures.functions.len()).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
            assert_eq!(groups[0],groups[2],"work must share a real root binding");
            assert_ne!(groups[1],groups[2],"Onyx donor must be independent");
            assert!(captures.functions[2].own_work.unwrap()>64,"work must own substantial compiled operations");
            let mut before=vec![Some(Mica);captures.functions.len()];before[0]=Some(root);before[1]=Some(Onyx);
            let mut legacy=vec![Some(root);captures.functions.len()];legacy[groups[1]]=Some(Onyx);
            let metadata=legacy.clone();
            let proofs=empty_legacy_groups(&before,&captures.functions,&groups,legacy.len());
            let proof=proofs[groups[2]];
            assert_eq!(proof.pinned,0);assert_eq!(proof.active,proof.proven);assert_eq!(proof.legacy_members,1);
            assert_eq!(proof.legacy_mask,if root==FunctionVm::Opal {1}else{4});assert!(proof.can_open_onyx());
            let mut after=before.clone();
            assert_eq!(specialize_assignments(&mut after,&captures.functions,&groups,&legacy,seed),1);
            assert_eq!(after[2],Some(Onyx));assert_eq!(after[1],Some(Mica));assert_eq!(after[0],Some(root));
            assert_eq!(assignment_counts(&after),assignment_counts(&before));assert_eq!(legacy,metadata);
            for (id,choice) in before.iter().enumerate() {
                if matches!(choice,Some(FunctionVm::Opal|FunctionVm::Quartz)) {assert_eq!(after[id],*choice);}
            }
            struct Probe {next:usize,expected:FunctionVm,lua51:bool,seen:bool}
            impl Visitor for Probe {
                fn visit_function_body(&mut self,body:&FunctionBody) {
                    let id=self.next;self.next+=1;
                    if id!=2 {return;}
                    assert_eq!(function_profiles::selected_vm(body),Some(self.expected));
                    if self.expected==FunctionVm::Onyx {
                        let program=onyx_vm::compile_function_target(body,self.lua51).expect("existing Onyx compiler must support selected work");
                        assert!(program.code.len()>64 && program.free_names.iter().any(|name|name=="n"));
                        assert!(onyx_vm::mixed_function_analysis(body,self.lua51).own_work.is_some(),"work must not become an external/native whole-body factory");
                    }
                    self.seen=true;
                }
            }
            [before,after].into_iter().map(|selections| {
                let expected=selections[2].unwrap();let mut router=Router {choices:selections,next:1};
                let annotated=router.visit_ast(ast.clone());assert_eq!(router.next,captures.functions.len());
                let mut probe=Probe {next:1,expected,lua51,seen:false};probe.visit_ast(&annotated);assert!(probe.seen);
                let annotated=occupied_bridge_root_marker(annotated,root);
                let config=BytecodeVmConfig {implementation:crate::bytecode_vm::VmImplementation::Mixed,lua51,
                    error_handling:!lua51,intense_structure:true,anti_emulation:true,instruction_integrity:true,
                    dispatch_lanes:4,decoy_block_count:2,poison_decoys:true,state_chaining:true,sparse_upvalues:true,
                    revocation_key:"__occupied_bridge_stop".into(),..Default::default()};
                let output=luaris_ast::print(&BytecodeVm::with_config(seed,config).apply(annotated));
                let marker="local oldsp=sp";assert!(output.contains(marker),"actual Onyx dispatcher must exist");
                output.replace(marker,"if __occupied_active then __occupied_steps=__occupied_steps+1 end local oldsp=sp")
            }).collect()
        }).unwrap().join().unwrap()
    }

    fn occupied_bridge_source(body: &str) -> String {
        format!("local n=0\nlocal operand\nlocal function oldslot(x) return x+1 end\nlocal function work(x)\n{}{body}\nend\nlocal function sibling() return n end\nlocal function setOperand(value) operand=value end\nreturn {{work=work,sibling=sibling,oldslot=oldslot,setOperand=setOperand}}\n","n=n+1\n".repeat(64))
    }

    #[test]
    fn occupied_legacy_bridge_real_method_and_unsupported_members_block_the_whole_group() {
        use FunctionVm::{Opal,Onyx,Quartz,Mica};
        for root in [Opal,Quartz] {for lua51 in [false,true] {for member in [
            "local object={} function object:read() return n end",
            "local function unsupported() for k,v in ipairs({1,2}) do n=n+v end return n end",
        ] {
            let source=format!("local n=0 local function oldslot(x) return x+1 end local function work(x) {} return n+x end {member} return work","n=n+1\n".repeat(64));
            let _origins=luaris_ast::source_map::Scope::enter(&source);
            let _provenance=luaris_ast::provenance::build_scope(&source);
            let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&source).unwrap()).update_positions();
            let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);
            let root_cells=analysis.eligible || onyx_vm::language::compile_block(ast.nodes(),lua51).is_ok();
            let mut captures=Captures {renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
                functions:vec![Function {active:true,pinned:None,eligible:analysis.eligible,cell_eligible:root_cells,own_work:analysis.own_work,cell_work:analysis.own_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
                parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false};
            captures.visit_ast(&ast);
            let groups=(0..captures.functions.len()).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();
            assert_eq!(groups[0],groups[2]);assert_ne!(groups[1],groups[2]);
            let mut choices=vec![Some(Mica);captures.functions.len()];choices[0]=Some(root);choices[1]=Some(Onyx);
            let before=choices.clone();let mut legacy=vec![Some(root);captures.functions.len()];legacy[groups[1]]=Some(Onyx);
            let proof=empty_legacy_groups(&choices,&captures.functions,&groups,legacy.len())[groups[2]];
            assert!(proof.proven<proof.active && !proof.can_open_onyx());
            assert_eq!(specialize_assignments(&mut choices,&captures.functions,&groups,&legacy,73),0);
            assert_eq!(choices,before);
        }}}
    }
    fn occupied_bridge_harness(output: &str, driver: &str, expected_steps: Option<bool>) -> String {
        let check=expected_steps.map(|positive|if positive {"assert(__occupied_steps>64,'selected customer Onyx work did not execute')"}else{"assert(__occupied_steps==0,'the unused Onyx donor cannot satisfy customer coverage')"}).unwrap_or("");
        format!("local __occupied_active=false local __occupied_steps=0\nlocal function boot(...)\n{output}\nend\nlocal t=boot()\nlocal function customer()\n{driver}\nend\nlocal function pack(...) return {{n=select('#',...),...}} end\n__occupied_active=true local values=pack(customer())\n{check}\nreturn (unpack or table.unpack)(values,1,values.n)\n")
    }

    #[test]
    fn occupied_legacy_bridge_executes_real_onyx_work_with_live_recursive_inherited_and_reentrant_cells() {
        use crate::onyx_vm::language::tests::execute;
        use FunctionVm::{Opal,Quartz};
        let cases=[
            ("capture","n=n+x return n,nil,false","local a,b,c=t.work(3) local before=t.sibling() local d,e,f=t.work(4) return a,b,c,before,d,e,f,t.sibling()"),
            ("recursive","if x>0 then return work(x-1) end return n,nil,false","local a,b,c=t.work(3) return a,b,c,t.sibling()"),
            ("inherited","local function middle() return function(delta) n=n+delta return n,nil,false end end return middle()","local fn=t.work(0) local a,b,c=fn(3) local d,e,f=fn(4) return a,b,c,d,e,f,t.sibling()"),
            ("environment","n=n+x local before=value setfenv(work,getfenv().replacement) return before,value,n","local env=setmetatable({value=17},{__index=getfenv(t.work)}) env.replacement=setmetatable({value=29},{__index=env}) setfenv(t.work,env) local a,b,c=t.work(3) return a,b,c,t.sibling()"),
            ("yield","n=n+x local other=coroutine.yield(n,nil,false) n=n+other return n,nil,false","local co=coroutine.create(t.work) local a,b,c,d=coroutine.resume(co,3) local e,f,g,h=coroutine.resume(co,5) return a,b,c,d,e,f,g,h,t.sibling()"),
            ("metamethod","n=n+x return operand+x,n","local calls=0 t.setOperand(setmetatable({},{__add=function(_,x) calls=calls+1 return x+7 end})) local a,b=t.work(3) return a,b,calls,t.sibling()"),
            ("error_identity","error(x,0)","local marker={} local ok,reason=pcall(t.work,marker) return ok,rawequal(reason,marker),t.sibling()"),
            ("reentry","return x()","local callback callback=function() return t.work(function() return 9,nil,false end) end local a,b,c=t.work(callback) return a,b,c,t.sibling()"),
            ("source_error","error('OCCUPIED_BRIDGE_SOURCE',0)","local ok,reason=pcall(t.work,3) return ok,type(reason),string.find(reason,'OCCUPIED_BRIDGE_SOURCE',1,true)~=nil,t.sibling()"),
        ];
        for root in [Opal,Quartz] {for lua51 in [false,true] {for (name,body,driver) in cases {
            let source=occupied_bridge_source(body);
            let native=execute(&occupied_bridge_harness(&source,driver,None),lua51);
            let outputs=occupied_bridge_outputs(&source,root,lua51,73);
            for (phase,output) in outputs.iter().enumerate() {
                assert_eq!(execute(&occupied_bridge_harness(output,driver,Some(phase==1)),lua51),native,"{root:?}/{lua51}/{name}/{phase}");
                if name=="source_error" && !lua51 {
                    // Level-0 errors keep their exact text, like the plain script.
                    let probe="local ok,reason=pcall(t.work,3) return not ok and reason=='OCCUPIED_BRIDGE_SOURCE'";
                    assert_eq!(execute(&occupied_bridge_harness(output,probe,Some(phase==1)),false),execute("return true",false));
                }
            }
        }}}
    }

    #[test]
    fn occupied_legacy_bridge_honors_runtime_owner_denial_contract() {
        use crate::onyx_vm::language::tests::execute;
        use FunctionVm::{Opal,Quartz};
        for root in [Opal,Quartz] {for lua51 in [false,true] {for mode in ["suspend","callback","metamethod"] {
            let body=match mode {"suspend"=>"x('paused') operand.after=true return 7","callback"=>"return x()",_=>"return x+1"};
            let source=occupied_bridge_source(body);let outputs=occupied_bridge_outputs(&source,root,lua51,334462);
            for (phase,output) in outputs.iter().enumerate() {
                let label=format!("{root:?}/{}/{mode}/{}",if lua51 {"lua51"}else{"luau"},if phase==0 {"before-mica"}else{"after-onyx"});
                let driver=match mode {
                    "suspend"=>"local state={} t.setOperand(state) local co=coroutine.create(function() return t.work(coroutine.yield) end) local ok,value=coroutine.resume(co) assert(ok and value=='paused',label..': first resume '..tostring(ok)..'/'..tostring(value)) local stopped=stop() assert(stopped,label..': first stop '..tostring(stopped)) local ok,value=coroutine.resume(co) assert((strict and not ok and value=='ONYX_REVOKED' or not strict and ok and value==nil) and not state.after and coroutine.status(co)=='dead',label..': resumed '..tostring(ok)..'/'..tostring(value)..' after='..tostring(state.after)..' status='..coroutine.status(co))",
                    "callback"=>"local calls=0 local result=pack(pcall(t.work,function() calls=calls+1 local stopped=stop() assert(stopped,label..': callback stop '..tostring(stopped)) return 7 end)) assert((strict and result.n==2 and result[1]==false and result[2]=='ONYX_REVOKED' or not strict and result.n==1 and result[1]==true) and calls==1,label..': callback result n='..result.n..' value='..tostring(result[2])..' calls='..calls)",
                    _=>"local calls=0 local object=setmetatable({},{__add=function() calls=calls+1 local stopped=stop() assert(stopped,label..': metamethod stop '..tostring(stopped)) return 7 end}) local result=pack(pcall(t.work,object)) assert((strict and result.n==2 and result[1]==false and result[2]=='ONYX_REVOKED' or not strict and result.n==1 and result[1]==true) and calls==1,label..': metamethod result n='..result.n..' value='..tostring(result[2])..' calls='..calls)",
                };
                // Lua 5.1 keeps yielding calls on the caller's coroutine, so in-flight Onyx denial must throw.
                let strict=lua51 && phase==1;
                let driver=format!("local label='{label}' local strict={strict} local function pack(...) return {{n=select('#',...),...}} end local stop=getfenv().__occupied_bridge_stop assert(type(stop)=='function',label..': revoker type '..type(stop)) {driver} local after=pack(t.work(1)) assert(after.n==0,label..': retained work n='..after.n..' value='..tostring(after[1])) local sibling=pack(t.sibling()) assert(sibling.n==0,label..': retained sibling n='..sibling.n..' value='..tostring(sibling[1])) local repeated=stop() assert(not repeated,label..': repeated stop '..tostring(repeated)) return true");
                let harness=occupied_bridge_harness(output,&driver,Some(phase==1));
                assert_eq!(execute(&harness,lua51),execute("return true",lua51),"{label}");
            }
        }}}
    }

    #[test]
    fn occupied_legacy_bridge_can_promote_a_cell_root_without_moving_its_legacy_child() {
        use crate::bytecode_vm::{BytecodeVm,BytecodeVmConfig};
        use crate::onyx_vm::language::tests::execute;
        use luaris_ast::Transform;
        use FunctionVm::{Opal,Onyx,Quartz,Mica};
        for child in [Opal,Quartz] {for lua51 in [false,true] {
            let source=format!("local n=0 local function oldslot(x) return x+1 end local function read() return n+7 end\n{}return read(),n\n","n=n+1\n".repeat(64));
            let text=source.clone();
            let outputs=std::thread::Builder::new().stack_size(256*1024*1024).spawn(move|| {
                let _origins=luaris_ast::source_map::Scope::enter(&text);let _provenance=luaris_ast::provenance::build_scope(&text);
                let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&text).unwrap()).update_positions();
                let analysis=onyx_vm::mixed_root_analysis(ast.nodes(),lua51);assert!(analysis.own_work.unwrap()>64);
                let mut captures=Captures {renames:crate::scope::resolve(&ast,0),bindings:HashMap::new(),
                    functions:vec![Function {active:true,pinned:None,eligible:analysis.eligible,cell_eligible:analysis.eligible,own_work:analysis.own_work,cell_work:analysis.own_work,method:false,has_loop:false,loop_called:false,repeated:false,loop_ranges:Vec::new()}],
                    parents:vec![0],stack:vec![0],self_owners:vec![None],pending_method:false,pending_local:None,local_functions:HashMap::new(),loop_calls:HashSet::new(),written_functions:HashSet::new(),opaque_depth:0,lua51,flow:Flow::default(),hints_only:false};
                captures.visit_ast(&ast);assert_eq!(captures.functions.len(),3);
                let groups=(0..3).map(|id|group(&mut captures.parents,id)).collect::<Vec<_>>();assert_eq!(groups[0],groups[2]);assert_ne!(groups[0],groups[1]);
                let before=vec![Some(Mica),Some(Onyx),Some(child)];let mut after=before.clone();
                let mut legacy=vec![Some(child);3];legacy[groups[1]]=Some(Onyx);
                let initial=empty_legacy_groups(&before,&captures.functions,&groups,legacy.len());
                assert_eq!(initial[groups[0]].legacy_members,1);assert!(initial[groups[0]].can_open_onyx());
                assert_eq!(specialize_assignments(&mut after,&captures.functions,&groups,&legacy,73),1);
                assert_eq!(after,[Some(Onyx),Some(Mica),Some(child)]);assert_eq!(assignment_counts(&before),assignment_counts(&after));
                [before,after].into_iter().map(|choices| {
                    let root=choices[0].unwrap();let mut router=Router {choices,next:1};let annotated=router.visit_ast(ast.clone());assert_eq!(router.next,3);
                    assert!(onyx_vm::mixed_root_analysis(annotated.nodes(),lua51).own_work.unwrap()>64);
                    let annotated=occupied_bridge_root_marker(annotated,root);
                    let config=BytecodeVmConfig {implementation:crate::bytecode_vm::VmImplementation::Mixed,lua51,error_handling:!lua51,
                        anti_emulation:true,instruction_integrity:true,intense_structure:true,..Default::default()};
                    let output=luaris_ast::print(&BytecodeVm::with_config(73,config).apply(annotated));
                    assert!(output.contains("local oldsp=sp"));
                    // Root chunks are vararg/zero-parameter; boot admission has
                    // two fixed parameters and the unused donor has one.
                    output.replace("local oldsp=sp","if __occupied_active and policy.parameters==0 and policy.vararg then __occupied_steps=__occupied_steps+1 end local oldsp=sp")
                }).collect::<Vec<_>>()
            }).unwrap().join().unwrap();
            let expected=execute(&source,lua51);
            for (phase,output) in outputs.iter().enumerate() {
                let check=if phase==0 {"assert(__occupied_steps==0)"}else{"assert(__occupied_steps>64)"};
                let harness=format!("local __occupied_active=true local __occupied_steps=0 local function boot(...)\n{output}\nend local a,b=boot() {check} return a,b");
                assert_eq!(execute(&harness,lua51),expected,"{child:?}/{lua51}/{phase}");
            }
        }}
    }

}
