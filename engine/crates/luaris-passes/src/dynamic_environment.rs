//! Selective preservation of Lua 5.1/Luau function environments.
//!
//! The host function remains the owner. We never replace getfenv/setfenv values
//! with proxies, nor pretend interpreter stack levels are source stack levels.
use std::collections::{HashMap, HashSet};
use full_moon::ast::{Ast, Assignment, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, Index, LocalAssignment, Prefix, Stmt, Suffix, Var, VarExpression};
use full_moon::node::Node;
use full_moon::tokenizer::{TokenReference, TokenType};
use full_moon::visitors::{Visit, VisitMut, Visitor, VisitorMut};
use luaris_ast::{parse, print};
use crate::namegen::NameGen;

fn source_requests(source: &str) -> bool {
    if !source.contains("getfenv") && !source.contains("setfenv") && !source.contains('\\') { return false; }
    let Ok(ast)=parse(source) else { return false; };
    let info=crate::scope::analyze(&ast, 0x454e_5641);
    if info.global_reads.values().chain(info.global_writes.values()).any(|name| matches!(name.as_str(),"getfenv"|"setfenv")) { return true; }
    has_environment_lookup_alias_scoped(&ast,&info)
}

/// Recognized literal lookup aliases must follow the same admission rules as
/// direct environment APIs, including escaped and parenthesized keys.
pub fn has_environment_lookup_alias_scoped(ast:&Ast,scope:&crate::scope::ScopeInfo)->bool {
    fn environment_key(expression: &Expression) -> bool {
        if let Expression::Parentheses {expression,..}=expression { return environment_key(expression); }
        crate::string_encrypt::expression_string_bytes(expression)
            .is_some_and(|bytes| matches!(bytes.as_slice(),b"getfenv"|b"setfenv"))
    }
    let (ordinary_indexes,ordinary_rawgets)=ordinary_table_lookups(ast,scope);
    let globals = GlobalBindings::collect(ast, scope, &["_G"], None);
    struct Literal<'a> {
        requested: bool,
        indexes: &'a HashSet<usize>,
        rawgets: &'a HashSet<usize>,
        globals: GlobalBindings<'a>,
    }
    impl Literal<'_> {
        fn dot(&mut self, prefix: &Prefix, suffix: Option<&Suffix>) {
            self.requested |= matches!(suffix, Some(Suffix::Index(Index::Dot { name, .. }))
                if matches!(name.token_type(), TokenType::Identifier { identifier }
                    if matches!(identifier.as_str(), "getfenv" | "setfenv"))
                    && self.globals.prefix(prefix));
        }
    }
    impl Visitor for Literal<'_> {
        fn visit_index(&mut self,index:&Index) {
            let Index::Brackets{expression,..}=index else{return;};
            self.requested |= environment_key(expression) && !index.start_position().is_some_and(|pos|self.indexes.contains(&pos.bytes()));
        }
        fn visit_var_expression(&mut self, variable: &VarExpression) {
            self.dot(variable.prefix(), variable.suffixes().next());
        }
        fn visit_function_call(&mut self,call:&FunctionCall) {
            self.dot(call.prefix(), call.suffixes().next());
            if !matches!(call.prefix(),Prefix::Name(name) if name.token().to_string()=="rawget") {return;}
            if let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses{arguments,..})))=call.suffixes().next() {
                self.requested |= arguments.iter().nth(1).is_some_and(environment_key)
                    && !call.start_position().is_some_and(|pos|self.rawgets.contains(&pos.bytes()));
            }
        }
    }
    let mut literal=Literal{requested:false,indexes:&ordinary_indexes,rawgets:&ordinary_rawgets,globals}; literal.visit_ast(ast); literal.requested
}

fn unparen(expression:&Expression)->&Expression {
    if let Expression::Parentheses{expression,..}=expression {unparen(expression)} else {expression}
}

/// Track local bindings that may hold a named global or global table member.
pub struct GlobalBindings<'a> {
    scope: &'a crate::scope::ScopeInfo,
    names: &'static [&'static str],
    aliases: HashSet<&'a str>,
}

impl<'a> GlobalBindings<'a> {
    pub fn collect(
        ast: &Ast,
        scope: &'a crate::scope::ScopeInfo,
        names: &'static [&'static str],
        table: Option<&Self>,
    ) -> Self {
        let mut globals = Self { scope, names, aliases: HashSet::new() };
        if !scope.global_reads.values().any(|name| names.contains(&name.as_str())
            || table.is_some_and(|table| table.names.contains(&name.as_str()))) {
            return globals;
        }
        let mut assignments = GlobalAssignments {
            scope,
            names,
            table,
            direct: Vec::new(),
            edges: HashMap::new(),
        };
        assignments.visit_ast(ast);
        // Following links after collecting all writes also covers closures
        // declared before the assignment that gives their capture its value.
        while let Some(binding) = assignments.direct.pop() {
            if globals.aliases.insert(binding) {
                assignments.direct.extend(assignments.edges.remove(binding).into_iter().flatten());
            }
        }
        globals
    }

    pub fn name(&self, token: &TokenReference) -> bool {
        let offset = token.token().start_position().bytes();
        self.scope.global_reads.get(&offset).is_some_and(|name| self.names.contains(&name.as_str()))
            || self.scope.renames.get(&offset).is_some_and(|binding| self.aliases.contains(binding.as_str()))
    }

    pub fn expression(&self, expression: &Expression) -> bool {
        matches!(reference_expression(expression), Expression::Var(Var::Name(name)) if self.name(name))
    }

    pub fn prefix(&self, prefix: &Prefix) -> bool {
        match prefix {
            Prefix::Name(name) => self.name(name),
            Prefix::Expression(expression) => self.expression(expression),
            _ => false,
        }
    }

    pub fn field(&self, prefix: &Prefix, suffix: Option<&Suffix>, names: &[&str]) -> bool {
        if !self.prefix(prefix) { return false; }
        match suffix {
            Some(Suffix::Index(Index::Dot { name, .. })) =>
                matches!(name.token_type(), TokenType::Identifier { identifier } if names.contains(&identifier.as_str())),
            Some(Suffix::Index(Index::Brackets { expression, .. })) =>
                crate::string_encrypt::expression_string_bytes(reference_expression(expression))
                    .is_some_and(|bytes| names.iter().any(|name| name.as_bytes() == bytes)),
            _ => false,
        }
    }

    pub fn field_expression(&self, expression: &Expression, names: &[&str]) -> bool {
        matches!(reference_expression(expression), Expression::Var(Var::Expression(value))
            if value.suffixes().count() == 1 && self.field(value.prefix(), value.suffixes().next(), names))
    }
}

fn reference_expression(expression: &Expression) -> &Expression {
    match unparen(expression) {
        Expression::TypeAssertion { expression, .. } => reference_expression(expression),
        value => value,
    }
}

struct GlobalAssignments<'a, 't> {
    scope: &'a crate::scope::ScopeInfo,
    names: &'static [&'static str],
    table: Option<&'t GlobalBindings<'a>>,
    direct: Vec<&'a str>,
    edges: HashMap<&'a str, Vec<&'a str>>,
}

impl GlobalAssignments<'_, '_> {
    fn bind(&mut self, token: &TokenReference, expression: &Expression) {
        let Some(binding) = self.scope.renames.get(&token.token().start_position().bytes()) else { return; };
        if self.table.is_some_and(|table| table.field_expression(expression, self.names)) {
            self.direct.push(binding);
            return;
        }
        let Expression::Var(Var::Name(value)) = reference_expression(expression) else { return; };
        let offset = value.token().start_position().bytes();
        if self.scope.global_reads.get(&offset).is_some_and(|name| self.names.contains(&name.as_str())) {
            self.direct.push(binding);
        } else if let Some(source) = self.scope.renames.get(&offset) {
            self.edges.entry(source).or_default().push(binding);
        }
    }
}

impl Visitor for GlobalAssignments<'_, '_> {
    fn visit_local_assignment(&mut self, assignment: &LocalAssignment) {
        for (name, expression) in assignment.names().iter().zip(assignment.expressions().iter()) {
            self.bind(name, expression);
        }
    }

    fn visit_stmt(&mut self, statement: &Stmt) {
        if let Stmt::ConstAssignment(assignment) = statement {
            for (name, expression) in assignment.names().iter().zip(assignment.expressions().iter()) {
                self.bind(name, expression);
            }
        }
    }

    fn visit_assignment(&mut self, assignment: &Assignment) {
        for (variable, expression) in assignment.variables().iter().zip(assignment.expressions().iter()) {
            if let Var::Name(name) = variable { self.bind(name, expression); }
        }
    }
}

/// A bounded proof for private, unchanged table literals, not alias dataflow.
/// Every reference must be an own literal-key read (or standard rawget); any
/// escape, rebinding, metatable operation, or field write abandons the proof.
fn ordinary_table_lookups(ast:&Ast,scope:&crate::scope::ScopeInfo)->(HashSet<usize>,HashSet<usize>) {
    struct Tables<'a> {scope:&'a crate::scope::ScopeInfo,keys:HashMap<String,HashSet<Vec<u8>>>,declarations:HashSet<usize>}
    impl Visitor for Tables<'_> {
        fn visit_local_assignment(&mut self,assignment:&LocalAssignment) {
            for (name,value) in assignment.names().iter().zip(assignment.expressions().iter()) {
                let Expression::TableConstructor(table)=unparen(value) else {continue;};
                let offset=name.token().start_position().bytes();
                let Some(binding)=self.scope.renames.get(&offset) else {continue;};
                let mut keys=HashSet::new(); let mut seen=HashSet::new(); let mut uncertain=false;
                for field in table.fields().iter() {
                    let (key,value)=match field {
                        Field::NameKey{key,value,..}=>(key.token().to_string().into_bytes(),value),
                        Field::ExpressionKey{key,value,..}=>match crate::string_encrypt::expression_string_bytes(unparen(key)) {
                            Some(key)=>(key,value),
                            None if matches!(unparen(key),Expression::Number(_))=>continue,
                            None=>{uncertain=true;break;}
                        },
                        Field::NoKey(_)=>continue,
                        _=>{uncertain=true;break;}
                    };
                    if !matches!(key.as_slice(),b"getfenv"|b"setfenv") {continue;}
                    if !seen.insert(key.clone()) {uncertain=true;break;}
                    let ordinary=matches!(unparen(value),Expression::Function(_)|Expression::String(_)|Expression::Number(_))
                        || matches!(unparen(value),Expression::Symbol(token) if matches!(token.token().to_string().as_str(),"nil"|"true"|"false"));
                    if ordinary {keys.insert(key);}
                }
                if !uncertain && !keys.is_empty() {self.keys.insert(binding.clone(),keys);self.declarations.insert(offset);}
            }
        }
    }
    let mut tables=Tables{scope,keys:HashMap::new(),declarations:HashSet::new()}; tables.visit_ast(ast);
    if tables.keys.is_empty() {return (HashSet::new(),HashSet::new());}
    struct Reads<'a> {scope:&'a crate::scope::ScopeInfo,keys:&'a HashMap<String,HashSet<Vec<u8>>>,allowed:HashSet<usize>,indexes:Vec<(usize,String)>,rawgets:Vec<(usize,String)>,written:HashSet<String>}
    impl Reads<'_> {
        fn write(&mut self,variable:&Var) {
            let token=match variable {Var::Name(name)=>Some(name),Var::Expression(var)=>match var.prefix(){Prefix::Name(name)=>Some(name),_=>None},_=>None};
            if let Some(binding)=token.and_then(|name|self.scope.renames.get(&name.token().start_position().bytes())) {self.written.insert(binding.clone());}
        }
        fn index(&mut self,prefix:&Prefix,first:Option<&Suffix>) {
            let (Prefix::Name(name),Some(Suffix::Index(index@Index::Brackets{expression,..})))=(prefix,first) else {return;};
            let offset=name.token().start_position().bytes();
            let Some(binding)=self.scope.renames.get(&offset) else {return;};
            let Some(keys)=self.keys.get(binding) else {return;};
            if crate::string_encrypt::expression_string_bytes(unparen(expression)).is_some_and(|key|keys.contains(&key)) {
                self.allowed.insert(offset);
                if let Some(pos)=index.start_position() {self.indexes.push((pos.bytes(),binding.clone()));}
            }
        }
    }
    impl Visitor for Reads<'_> {
        fn visit_var_expression(&mut self,var:&VarExpression) {self.index(var.prefix(),var.suffixes().next());}
        fn visit_function_call(&mut self,call:&FunctionCall) {
            self.index(call.prefix(),call.suffixes().next());
            let Prefix::Name(name)=call.prefix() else{return;};
            if name.token().to_string()!="rawget" || self.scope.globals_written.contains("rawget")
                || !self.scope.global_reads.contains_key(&name.token().start_position().bytes()) {return;}
            let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses{arguments,..})))=call.suffixes().next() else{return;};
            let Some(Expression::Var(Var::Name(table)))=arguments.iter().next().map(unparen) else{return;};
            let offset=table.token().start_position().bytes();
            let Some(binding)=self.scope.renames.get(&offset) else{return;};
            let Some(keys)=self.keys.get(binding) else{return;};
            if arguments.iter().nth(1).and_then(|key|crate::string_encrypt::expression_string_bytes(unparen(key))).is_some_and(|key|keys.contains(&key)) {
                self.allowed.insert(offset);
                if let Some(pos)=call.start_position(){self.rawgets.push((pos.bytes(),binding.clone()));}
            }
        }
        fn visit_assignment(&mut self,assignment:&Assignment) {
            for variable in assignment.variables().iter() {self.write(variable);}
        }
        fn visit_stmt(&mut self,statement:&Stmt) {
            if let Stmt::CompoundAssignment(assignment)=statement {self.write(assignment.lhs());}
        }
    }
    let mut reads=Reads{scope,keys:&tables.keys,allowed:tables.declarations,indexes:Vec::new(),rawgets:Vec::new(),written:HashSet::new()};reads.visit_ast(ast);
    let mut eligible=tables.keys.keys().cloned().collect::<HashSet<_>>();
    for (offset,binding) in &scope.renames {if !reads.allowed.contains(offset) {eligible.remove(binding);}}
    for binding in reads.written {eligible.remove(&binding);}
    let select=|entries:Vec<(usize,String)>|entries.into_iter().filter_map(|(offset,binding)|eligible.contains(&binding).then_some(offset)).collect();
    (select(reads.indexes),select(reads.rawgets))
}

pub(crate) fn requested(ast:&Ast)->bool {
    luaris_ast::provenance::inspect_input(source_requests)
        .unwrap_or_else(||source_requests(&print(ast)))
}

#[derive(Clone, Debug)]
pub(crate) struct DynamicEnvironment {
    pub call:String,
    pub environment:String,
    pub register:String,
    pub keep:String,
}

impl DynamicEnvironment {
    pub(crate) fn new(seed:u64, reserved:HashSet<String>)->Self {
        let mut names=NameGen::new(seed ^ 0x454e_5643_4150, reserved);
        Self{call:names.fresh(),environment:names.fresh(),register:names.fresh(),keep:names.fresh()}
    }
    pub(crate) fn reserve_names(&self,names:&mut HashSet<String>) {
        names.extend([self.call.clone(),self.environment.clone(),self.register.clone(),self.keep.clone()]);
    }
    pub(crate) fn entry_prefix(&self)->String { format!("{}()\n",self.register) }
    pub(crate) fn preserve_frame(&self,call:&str)->String { format!("{}({call})",self.keep) }
    pub(crate) fn preserve_return(&self,source:&str)->String {
        let Some(index)=source.find("return ") else { return source.to_owned(); };
        format!("{}return {}",&source[..index],self.preserve_frame(source[index+7..].trim()))
    }
    pub(crate) fn rewrite(&self,ast:Ast,seed:u64)->Ast {
        let started=std::time::Instant::now();
        let profiling=std::env::var_os("LUARIS_PROFILE").is_some();
        let ast=CallNormalizer{helper:self.call.clone(),opaque_depth:0}.visit_ast(ast);
        if profiling {eprintln!("[profile] VM environment calls complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0);}
        let mut reserved=crate::scope::all_identifier_texts(&ast); self.reserve_names(&mut reserved);
        let mut names=NameGen::new(seed ^ 0x454e_5646_4143,reserved);
        let ast=ClosureEnvironments{dynamic:self,temporary:names.fresh(),opaque_depth:0}.visit_ast(ast);
        if profiling {eprintln!("[profile] VM environment closures complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0);}
        let ast=ast.update_positions();
        if profiling {eprintln!("[profile] VM environment positions complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0);}
        let info=crate::scope::analyze(&ast,seed);
        if profiling {eprintln!("[profile] VM environment scope complete: {:.1}ms",started.elapsed().as_secs_f64()*1000.0);}
        let private=HashSet::from([self.call.as_str(),self.environment.as_str(),self.register.as_str(),self.keep.as_str()]);
        let bindings:HashMap<String,String>=info.global_reads.values().chain(info.global_writes.values())
            .filter(|name|!private.contains(name.as_str()))
            .map(|name|(name.clone(),format!("{}()[\"{}\"]",self.environment,name)))
            .collect();
        crate::global_proxy::rewrite_free_bindings_except_kernels(ast,&bindings,seed)
    }
    pub(crate) fn render(&self,seed:u64,owned:&str)->String {
        // Internal local names are independently mangled; exported bindings are
        // minted against the entire customer/runtime identifier set.
        let factory=r#"return function(owned)
local native_get=getfenv
local native_set=setfenv
local native_type=type
local native_error=error
local native_debug=debug
local get_info=native_debug and native_debug.getinfo
local get_luau_info=native_debug and native_debug.info
local fallback=_ENV or _G
local owners=setmetatable({},{__mode="kv"})
if owned then owned[owners]=true end
if (native_type(native_get)=="function" or native_type(native_set)=="function") and native_type(get_info)~="function" and native_type(get_luau_info)~="function" then native_error("LUARIS_DYNAMIC_ENVIRONMENT_REQUIRES_STACK_IDENTITY",0) end
local function identity(level)
 if get_luau_info then return get_luau_info(level+1,"f") end
 if get_info then local info=get_info(level+1,"f") if info then return info.func or false end end
end
local function owner()
 for level=2,256 do local value=identity(level) if value==nil then break end local registered=owners[value] if registered then if registered==true then return value end return registered end end
 native_error("LUARIS_DYNAMIC_ENVIRONMENT_OWNER_UNAVAILABLE",0)
end
local function environment()
 if native_get then return native_get(owner()) end
 return fallback
end
local function register(value,inherit,inherited,alias)
 if not native_get and not native_set then return value end
 if value==nil then value=identity(2) end
 if native_type(value)~="function" then native_error("LUARIS_DYNAMIC_ENVIRONMENT_OWNER_UNAVAILABLE",0) end
 if inherit and native_set and native_get then native_set(value,inherited or native_get(owner())) end
 if alias then owners[value]=owner() else owners[value]=owners[value] or true end
 return value
end
local function keep(...) return ... end
local function call(callee,...)
 if native_get and callee==native_get then
  local selector=...
  if selector==nil or selector==1 then return native_get(owner()) end
  if native_type(selector)=="function" or selector==0 then return native_get(...) end
  native_error("LUARIS_GETFENV_STACK_SELECTOR_UNSUPPORTED: use getfenv(), getfenv(1), getfenv(0), or getfenv(function)",0)
 end
 if native_set and callee==native_set and native_type((...))~="function" then
  native_error("LUARIS_SETFENV_STACK_SELECTOR_UNSUPPORTED: use setfenv(function, environment)",0)
 end
 return callee(...)
end
return call,environment,register,keep
end"#;
        let factory=crate::bootstrap_mangle::mangle_bootstrap_locals(seed ^ 0x454e_5652_554e,factory);
        format!("local {},{},{},{}=(function() {} end)()({owned})\n",self.call,self.environment,self.register,self.keep,factory)
    }
}

/// Native cases create source closures inside an interpreter helper. Bind each
/// new source function to its actual parent's environment at creation time,
/// before it escapes or is called. Identity and local-function recursion stay
/// native; only the environment inheritance is repaired.
struct ClosureEnvironments<'a> {dynamic:&'a DynamicEnvironment,temporary:String,opaque_depth:usize}
fn preserve_trivia<T:Node+Visit+VisitMut+Clone+crate::util::FinalToken>(original:T,replacement:impl FnOnce()->T)->T {
    let leading=original.tokens().next().map(|token|token.leading_trivia().cloned().collect()).unwrap_or_default();
    let trailing=crate::util::last_trailing(&original);
    drop(original);
    crate::util::graft_trivia(replacement(),leading,trailing)
}
impl ClosureEnvironments<'_> {
    fn bind(&self,value:&str)->String {format!("{}({value},true,{}())",self.dynamic.register,self.dynamic.environment)}
}
impl VisitorMut for ClosureEnvironments<'_> {
    fn visit_function_body(&mut self,body:FunctionBody)->FunctionBody {
        if self.opaque_depth>0 || luaris_ast::provenance::is_generated_kernel(&body) {self.opaque_depth+=1;} body
    }
    fn visit_function_body_end(&mut self,body:FunctionBody)->FunctionBody {if self.opaque_depth>0 {self.opaque_depth-=1;} body}
    fn visit_expression_end(&mut self,expression:Expression)->Expression {
        let Expression::Function(function)=&expression else{return expression;};
        if self.opaque_depth>0 || luaris_ast::provenance::is_generated_kernel(function.body()) {return expression;}
        let source=self.bind(&format!("function{}",function.body()));
        preserve_trivia(expression,||crate::util::parse_expr(&source).expect("owned closure environment binding"))
    }
    fn visit_stmt_end(&mut self,statement:Stmt)->Stmt {
        let Stmt::FunctionDeclaration(function)=&statement else{return statement;};
        if self.opaque_depth>0 || luaris_ast::provenance::is_generated_kernel(function.body()) {return statement;}
        let mut target=function.name().names().iter().map(|name|name.token().to_string()).collect::<Vec<_>>().join(".");
        let body=if let Some(method)=function.name().method_name() {
            target.push('.'); target.push_str(&method.token().to_string());
            crate::method_proxy::explicit_self(function.body()).to_string()
        } else {function.body().to_string()};
        let attributes=function.attributes().map(ToString::to_string).collect::<String>();
        let source=if attributes.is_empty() {format!("{target}={}\n",self.bind(&format!("function{body}")))}
            else {format!("do {attributes}local function {}{body} {target}={} end\n",self.temporary,self.bind(&self.temporary))};
        preserve_trivia(statement,||crate::util::parse_stmt(&source).expect("owned declared-function environment binding"))
    }
    fn visit_block_end(&mut self,block:Block)->Block {
        if self.opaque_depth>0 {return block;}
        let (original,last)=crate::util::take_block_statements(block);
        let mut statements=Vec::new();
        for (statement,semicolon) in original {
            let binding=if let Stmt::LocalFunction(function)=&statement {
                if !luaris_ast::provenance::is_generated_kernel(function.body()) {
                    let name=function.name().token().to_string();
                    Some(crate::util::parse_stmt(&format!("\n{name}={}\n",self.bind(&name))).expect("owned local-function environment binding"))
                } else {None}
            } else {None};
            statements.push((statement,semicolon));
            if let Some(binding)=binding {statements.push((binding,None));}
        }
        Block::new().with_stmts(statements).with_last_stmt(last)
    }
}

struct CallNormalizer {helper:String,opaque_depth:usize}
impl CallNormalizer {
    fn build<'a>(&self,prefix:&Prefix,suffixes:impl Iterator<Item=&'a Suffix>)->Option<String> {
        if self.opaque_depth>0 { return None; }
        let mut source=prefix.to_string().trim().to_owned(); let mut changed=false;
        for suffix in suffixes {
            match suffix {
                Suffix::Call(Call::AnonymousCall(args))=>{
                    let values=match args {
                        FunctionArgs::Parentheses{arguments,..}=>arguments.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        FunctionArgs::String(value)=>vec![value.to_string()],
                        FunctionArgs::TableConstructor(value)=>vec![value.to_string()],
                        _=>return None,
                    };
                    source=format!("{}(\n({source})\n{}\n)",self.helper,values.iter().map(|value|format!(",{value}\n")).collect::<String>());
                    changed=true;
                }
                other=>source.push_str(&other.to_string()),
            }
        }
        changed.then_some(source)
    }
}
impl VisitorMut for CallNormalizer {
    fn visit_function_body(&mut self,body:FunctionBody)->FunctionBody {
        if self.opaque_depth>0 || luaris_ast::provenance::is_generated_kernel(&body)
            || crate::function_profiles::selected_vm(&body)==Some(crate::function_profiles::FunctionVm::None) { self.opaque_depth+=1; } body
    }
    fn visit_function_body_end(&mut self,body:FunctionBody)->FunctionBody { if self.opaque_depth>0 {self.opaque_depth-=1;} body }
    fn visit_function_call_end(&mut self,call:FunctionCall)->FunctionCall {
        let Some(source)=self.build(call.prefix(),call.suffixes()) else{return call;};
        drop(call);
        let mut ast=parse(&source).expect("environment call must parse");
        let (mut statements,last)=crate::util::take_block_statements(std::mem::take(ast.nodes_mut()));
        assert!(statements.len()==1 && last.is_none(),"normalized call must be one statement");
        let (Stmt::FunctionCall(replacement),_)=statements.pop().unwrap() else{unreachable!()};
        replacement
    }
    fn visit_var_expression_end(&mut self,var:VarExpression)->VarExpression {
        let Some(source)=self.build(var.prefix(),var.suffixes()) else{return var;};
        drop(var);
        let ast=parse(&format!("{source}=nil")).expect("environment variable must parse");
        struct Take(Option<Box<VarExpression>>);
        impl VisitorMut for Take {
            fn visit_var(&mut self,var:Var)->Var {
                if let Var::Expression(value)=var {
                    assert!(self.0.is_none(),"one normalized variable");
                    self.0=Some(value);
                    Var::Name(full_moon::tokenizer::TokenReference::symbol("nil").expect("discarded variable placeholder"))
                } else {var}
            }
        }
        let mut take=Take(None);
        take.visit_ast(ast);
        *take.0.expect("normalized variable expression")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reparse_oracle(dynamic:&DynamicEnvironment,ast:Ast,seed:u64)->Ast {
        let ast=CallNormalizer{helper:dynamic.call.clone(),opaque_depth:0}.visit_ast(ast);
        let mut reserved=crate::scope::all_identifier_texts(&ast);dynamic.reserve_names(&mut reserved);
        let mut names=NameGen::new(seed ^ 0x454e_5646_4143,reserved);
        let ast=ClosureEnvironments{dynamic,temporary:names.fresh(),opaque_depth:0}.visit_ast(ast);
        let ast=parse(&print(&ast)).unwrap();
        let info=crate::scope::analyze(&ast,seed);
        let private=HashSet::from([dynamic.call.as_str(),dynamic.environment.as_str(),dynamic.register.as_str(),dynamic.keep.as_str()]);
        let bindings=info.global_reads.values().chain(info.global_writes.values()).filter(|name|!private.contains(name.as_str()))
            .map(|name|(name.clone(),format!("{}()[\"{}\"]",dynamic.environment,name))).collect();
        crate::global_proxy::rewrite_free_bindings_except_kernels(ast,&bindings,seed)
    }

    #[test]
    fn owned_environment_positions_match_reparse_with_typed_grafted_captures_and_origins() {
        struct Grafted;
        impl VisitorMut for Grafted {
            fn visit_token_reference(&mut self,node:full_moon::tokenizer::TokenReference)->full_moon::tokenizer::TokenReference {
                full_moon::tokenizer::TokenReference::new(node.leading_trivia().cloned().collect(),full_moon::tokenizer::Token::new(node.token_type().clone()),node.trailing_trivia().cloned().collect())
            }
        }
        for source in [
            "local read=getfenv\nlocal function outer(value:number) local captured=value return function() return captured,read(1).value end end\nsetfenv(outer,{value=7}) return outer(3)() -- eof",
            "local object={}\nfunction object:read(value:number): number local self=self return self.value+value end\nlocal current=getfenv(object.read) setfenv(object.read,current) return object:read(4)\n",
            "type Env={value:number}\nlocal read=_G[(\"getfenv\")]\nlocal function outer() local value=read(1) local function inner() return value end return inner end return outer()()\n",
        ] {
            let _origin=luaris_ast::source_map::Scope::enter(source);
            let original=luaris_ast::source_map::mark_original(parse(source).unwrap());
            for ast in [original.clone(),Grafted.visit_ast(original)] {
                let dynamic=DynamicEnvironment::new(73,crate::scope::all_identifier_texts(&ast));
                let expected=reparse_oracle(&dynamic,ast.clone(),73);
                let actual=dynamic.rewrite(ast,73);
                assert_eq!(print(&actual),print(&expected));
                struct Origins(Vec<Option<usize>>);
                impl Visitor for Origins {fn visit_function_body(&mut self,body:&FunctionBody){self.0.push(luaris_ast::source_map::line(body));}}
                let origins=|ast:&Ast|{let mut visitor=Origins(Vec::new());visitor.visit_ast(ast);visitor.0};
                assert_eq!(origins(&actual),origins(&expected));
            }
        }
    }

    #[test]
    fn closure_statement_moves_and_right_boundary_preserve_the_old_ast() {
        let source="-- lead\nlocal captured=7;\nlocal function read(value:number) return captured+value end; -- function tail\nreturn read; -- eof\n";
        let ast=parse(source).unwrap();
        let dynamic=DynamicEnvironment::new(9,crate::scope::all_identifier_texts(&ast));
        let mut visitor=ClosureEnvironments{dynamic:&dynamic,temporary:"temporary".into(),opaque_depth:0};
        let mut expected=Vec::new();
        for (statement,semicolon) in ast.nodes().stmts_with_semicolon() {
            expected.push((statement.clone(),semicolon.clone()));
            if let Stmt::LocalFunction(function)=statement {
                let name=function.name().token().to_string();
                expected.push((crate::util::parse_stmt(&format!("\n{name}={}\n",visitor.bind(&name))).unwrap(),None));
            }
            assert_eq!(crate::util::last_trailing(statement),statement.tokens().last().unwrap().trailing_trivia().cloned().collect::<Vec<_>>());
        }
        let expected=ast.nodes().clone().with_stmts(expected);
        assert_eq!(visitor.visit_block_end(ast.nodes().clone()),expected);
    }
    #[test] fn only_customer_environment_apis_request_capabilities() {
        let original="local function f() return 9 end return f()";
        let _scope=luaris_ast::provenance::build_scope(original);
        assert!(!requested(&parse("local e=getfenv() return e").unwrap()));
    }
    #[test] fn aliases_calls_and_live_global_access_are_rewritten() {
        let ast=parse("local read=getfenv local function f() return read(1).value end setfenv(f,{value=9}) return f()").unwrap();
        let dynamic=DynamicEnvironment::new(9,crate::scope::all_identifier_texts(&ast));
        let output=print(&dynamic.rewrite(ast,9));
        assert!(output.contains(&dynamic.call)); assert!(output.contains(&dynamic.environment));
        assert!(parse(&dynamic.render(9,"nil")).is_ok());
        assert!(parse(&output).is_ok());
    }
    #[test] fn only_proven_private_ordinary_table_keys_skip_environment_capabilities() {
        for source in [
            "local object={getfenv=function()return 7 end} return object['getfenv']()",
            "local object={setfenv='ordinary'} return rawget(object,'setfenv')",
            r#"local object={["\103etfenv"]=function()return 8 end} return object[("getfenv")]()"#,
            "local object={getfenv=false} do local object=_G end return object['getfenv']",
            "local _G={getfenv=function()return 7 end}; return _G.getfenv()",
            "local object={getfenv=function()return 7 end}; return object.getfenv()",
        ] {assert!(!source_requests(source),"{source}");}
        for source in [
            "local object=_G;return object['getfenv']()",
            "local object={getfenv=function()end};object=_G;return object['getfenv']()",
            "local object={getfenv=function()end};install(object);return object['getfenv']()",
            "local object={getfenv=function()end};object.getfenv=host;return object['getfenv']()",
            "local object={getfenv=1};object['getfenv'] += 1;return object['getfenv']",
            "local object={getfenv=function()end};function object.getfenv()end;return object['getfenv']()",
            "local object={getfenv=function()end};function object()end;return object['getfenv']()",
            "local object={getfenv=function()end};setmetatable(object,meta);return rawget(object,'getfenv')",
            "local object={getfenv=function()end,[key]=host};return object['getfenv']()",
            "local object={getfenv=function()end};local alias=object;return alias['getfenv']()",
            "local object={getfenv=function()end};rawget=install;rawget(object,'getfenv');return object['getfenv']()",
            "local object={getfenv=function()end} do local object=_G return object['getfenv']() end",
            "local object=_ENV;return rawget(object,'getfenv')()",
            "return _G.getfenv()",
            "local root; local function f() local alias=root; return alias.setfenv end; root=_G; return f()",
        ] {assert!(source_requests(source),"{source}");}
    }
}
