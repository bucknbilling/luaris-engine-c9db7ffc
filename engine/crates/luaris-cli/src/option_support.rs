//! Explicit host-dependent options; unsupported semantics fail before emission.
use full_moon::ast::{Assignment, Call, Expression, Field, FunctionArgs, FunctionCall, FunctionDeclaration, Index, Prefix, Stmt, Suffix, Var, VarExpression};
use full_moon::node::Node;
use full_moon::tokenizer::{TokenReference, TokenType};
use full_moon::visitors::Visitor;
use luaris_passes::{scope::ScopeInfo, GlobalBindings};

const ENVIRONMENT_APIS: &[&str] = &["getfenv", "setfenv", "getgenv", "getrenv", "_ENV"];
const GLOBAL_MUTATORS: &[&str] = &["rawset", "setmetatable"];

pub fn validate_static(source: &str) -> Result<(), String> {
    let ast = luaris_ast::parse(source).map_err(|_| "Static Environment requires valid source".to_owned())?;
    let scope = luaris_passes::scope::analyze_with_generator(&ast, 0, luaris_passes::namegen::NameGenerator::Number);
    if scope.global_reads.values().any(|name| ENVIRONMENT_APIS.contains(&name.as_str()))
        || scope.globals_written.contains("_ENV")
        || luaris_passes::has_environment_lookup_alias_scoped(&ast, &scope) {
        return Err("Static Environment conflicts with environment APIs or recognized aliases; disable it for mutable environments".to_owned());
    }
    let mut mutates = scope.globals_written.contains("_G");
    if scope.global_reads.values().any(|name| name == "_G") {
        let globals = GlobalBindings::collect(&ast, &scope, &["_G"], None);
        let mut uses = GlobalTableUsage {
            scope: &scope,
            mutators: GlobalBindings::collect(&ast, &scope, GLOBAL_MUTATORS, Some(&globals)),
            globals,
            mutates: false,
            environment_api: false,
        };
        uses.visit_ast(&ast);
        if uses.environment_api {
            return Err("Static Environment conflicts with environment APIs accessed through _G; disable it for mutable environments".to_owned());
        }
        mutates |= uses.mutates;
    }
    if mutates {
        return Err("Static Environment requires fixed global bindings; disable it for writes to the global table".to_owned());
    }
    if scope.global_reads.values().any(|name| scope.globals_written.contains(name)) {
        return Err("Static Environment requires fixed global bindings; disable it or use a local binding for globals the script both reads and reassigns".to_owned());
    }
    Ok(())
}

fn unparen(mut expression: &Expression) -> &Expression {
    while let Expression::Parentheses { expression: inner, .. } = expression {
        expression = inner;
    }
    expression
}

struct GlobalTableUsage<'a> {
    scope: &'a ScopeInfo,
    globals: GlobalBindings<'a>,
    mutators: GlobalBindings<'a>,
    mutates: bool,
    environment_api: bool,
}

impl GlobalTableUsage<'_> {
    fn global_read(&self, token: &TokenReference) -> Option<&str> {
        self.scope.global_reads.get(&token.token().start_position().bytes()).map(String::as_str)
    }

    fn write(&mut self, variable: &Var) {
        self.mutates |= matches!(variable, Var::Expression(var) if self.globals.prefix(var.prefix())
            && var.suffixes().count() == 1 && matches!(var.suffixes().next(), Some(Suffix::Index(_))));
    }

    fn lookup(&mut self, prefix: &Prefix, suffix: Option<&Suffix>) {
        self.environment_api |= self.globals.field(prefix, suffix, ENVIRONMENT_APIS);
    }
}

fn environment_key(expression: &Expression) -> bool {
    luaris_passes::string_encrypt::expression_string_bytes(unparen(expression))
        .is_some_and(|bytes| ENVIRONMENT_APIS.iter().any(|name| name.as_bytes() == bytes))
}

impl Visitor for GlobalTableUsage<'_> {
    fn visit_assignment(&mut self, assignment: &Assignment) {
        assignment.variables().iter().for_each(|variable| self.write(variable));
    }

    fn visit_stmt(&mut self, statement: &Stmt) {
        if let Stmt::CompoundAssignment(assignment) = statement {
            self.write(assignment.lhs());
        }
    }

    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        let name = function.name();
        let path_len = name.names().len() + usize::from(name.method_name().is_some());
        self.mutates |= path_len == 2
            && name.names().iter().next().is_some_and(|part| self.globals.name(part));
    }

    fn visit_var_expression(&mut self, variable: &VarExpression) {
        self.lookup(variable.prefix(), variable.suffixes().next());
    }

    fn visit_function_call(&mut self, call: &FunctionCall) {
        let prefix = call.prefix();
        let mut suffixes = call.suffixes();
        let first = suffixes.next();
        self.lookup(prefix, first);
        if let Some(Suffix::Call(Call::MethodCall(method))) = first {
            if self.globals.prefix(prefix) {
                self.mutates |= matches!(method.name().token_type(), TokenType::Identifier { identifier } if GLOBAL_MUTATORS.contains(&identifier.as_str()));
            }
            return;
        }
        let (callee, mutates, rawget) = if matches!(first, Some(Suffix::Index(_))) {
            (suffixes.next(), self.globals.field(prefix, first, GLOBAL_MUTATORS), self.globals.field(prefix, first, &["rawget"]))
        } else {
            let member = |names: &[&str]| matches!(prefix, Prefix::Expression(expression) if self.globals.field_expression(expression, names));
            (first, self.mutators.prefix(prefix) || member(GLOBAL_MUTATORS),
             matches!(prefix, Prefix::Name(name) if self.global_read(name) == Some("rawget")) || member(&["rawget"]))
        };
        let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))) = callee else { return; };
        let mut arguments = arguments.iter();
        if !arguments.next().is_some_and(|argument| self.globals.expression(argument)) { return; }
        self.mutates |= mutates;
        self.environment_api |= rawget && arguments.next().is_some_and(environment_key);
    }
}

fn gc_key(expression: &Expression) -> bool {
    luaris_passes::string_encrypt::expression_string_bytes(unparen(expression)).is_some_and(|bytes|bytes==b"__gc")
}

struct Finalizers<'a> {
    scope: &'a luaris_passes::scope::ScopeInfo,
    spans: Vec<(usize, usize)>,
    unsupported: bool,
}
impl Finalizers<'_> {
    fn callback(&mut self, value: &Expression) {
        if let Expression::Parentheses{expression,..}=value { self.callback(expression); return; }
        if matches!(value, Expression::Symbol(token) if token.token().to_string()=="nil") { return; }
        if !matches!(value, Expression::Function(_)) { self.unsupported=true; return; }
        if let (Some(start), Some(end)) = (value.start_position(), value.end_position()) {
            self.spans.push((start.bytes(), end.bytes()));
        } else { self.unsupported=true; }
    }
}
impl Visitor for Finalizers<'_> {
    fn visit_function_call(&mut self, call: &FunctionCall) {
        let Prefix::Name(name) = call.prefix() else { return; };
        if self.scope.global_reads.get(&name.token().start_position().bytes()).map(String::as_str) != Some("rawset") {
            return;
        }
        if let Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {arguments,..})))=call.suffixes().next() {
            if arguments.iter().nth(1).is_some_and(gc_key) {
                match arguments.iter().nth(2) {
                    Some(value) => self.callback(value),
                    None => self.unsupported = true,
                }
            }
        }
    }
    fn visit_field(&mut self, field: &Field) {
        match field {
            Field::NameKey {key,value,..} if key.token().to_string()=="__gc" => self.callback(value),
            Field::ExpressionKey {key,value,..} if gc_key(key) => self.callback(value),
            _=>{}
        }
    }
    fn visit_assignment(&mut self, assignment: &Assignment) {
        for (index, var) in assignment.variables().iter().enumerate() {
            let is_gc = matches!(var, Var::Expression(var) if matches!(var.suffixes().last(), Some(Suffix::Index(Index::Dot {name,..})) if name.token().to_string()=="__gc") || matches!(var.suffixes().last(), Some(Suffix::Index(Index::Brackets {expression,..})) if gc_key(expression)));
            if is_gc {
                if let Some(value)=assignment.expressions().iter().nth(index) { self.callback(value); }
                else { self.unsupported=true; }
            }
        }
    }
    fn visit_function_declaration(&mut self, function: &FunctionDeclaration) {
        if function.name().names().iter().last().is_some_and(|name| name.token().to_string()=="__gc")
            || function.name().method_name().is_some_and(|name| name.token().to_string()=="__gc") {
            self.unsupported=true;
        }
    }
}

/// Reuse closure conversion so finalizers never execute through yielding VM frames.
pub fn prepare_gc_finalizers(source: &str) -> Result<(String, usize), String> {
    let ast=luaris_ast::parse(source).map_err(|_| "GC Fixes requires valid source".to_owned())?;
    let scope = luaris_passes::scope::analyze_with_generator(&ast, 0, luaris_passes::namegen::NameGenerator::Number);
    let mut scan = Finalizers { scope: &scope, spans: Vec::new(), unsupported: false };
    scan.visit_ast(&ast);
    if scan.unsupported { return Err("GC Fixes requires literal __gc callbacks. Use an inline anonymous function in a table, assignment, or rawset call.".to_owned()); }
    scan.spans.sort_unstable();
    if scan.spans.windows(2).any(|pair| pair[1].0 < pair[0].1) {
        return Err("GC Fixes does not support nested finalizer definitions".to_owned());
    }
    if scan.spans.is_empty() {
        return Ok((source.to_owned(), 0));
    }
    let annotation = luaris_ast::provenance::gc_finalizer_annotation()
        .ok_or_else(|| "GC Fixes could not register its finalizers".to_owned())?;
    let wrapper = format!("NO_VM--[[{annotation}]](");
    let mut output = String::with_capacity(source.len() + scan.spans.len() * (wrapper.len() + 1));
    let mut cursor = 0;
    for &(start, end) in &scan.spans {
        output.push_str(&source[cursor..start]);
        output.push_str(&wrapper);
        output.push_str(&source[start..end]);
        output.push(')');
        cursor = end;
    }
    output.push_str(&source[cursor..]);
    Ok((output, scan.spans.len()))
}

pub fn debug_guard(seed: u64) -> String {
    let canary=1_000 + seed % 100_000;
    let code=format!(r#"do
local d=debug
if type(d)~="table" then error("LUARIS_DEBUG_LIBRARY_UNAVAILABLE",0) end
local required={{"debug","getinfo","getlocal","setlocal","getupvalue","setupvalue","getregistry","getmetatable","setmetatable","gethook","sethook","traceback"}}
if _VERSION=="Lua 5.1" then required[#required+1]="getfenv" required[#required+1]="setfenv"
else required[#required+1]="getuservalue" required[#required+1]="setuservalue" required[#required+1]="upvalueid" required[#required+1]="upvaluejoin" end
for i=1,#required do if type(d[required[i]])~="function" then error("LUARIS_DEBUG_LIBRARY_UNAVAILABLE",0) end end
local value={canary}
local function probe() return value end
local ok,valid=pcall(function()
 local name,observed=d.getupvalue(probe,1)
 if type(name)~="string" or observed~={canary} then return false end
 local info=d.getinfo(d.getinfo,"S")
 if type(info)~="table" or info.what~="C" or type(d.getregistry())~="table" then return false end
 return d.setupvalue(probe,1,{canary}+1)==name and probe()=={canary}+1
end)
if not ok or not valid then error("LUARIS_DEBUG_LIBRARY_INTEGRITY",0) end
end"#);
    luaris_passes::bootstrap_mangle::mangle_bootstrap_locals(seed ^ 0x4442_474c, &code)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gc_callbacks_are_preserved_but_dynamic_installation_fails() {
        for source in ["return {__gc=function(x) return x end}", "m.__gc=function(x) return x end", "m['__gc']=function(x) return x end",r#"return {["\095\095gc"]=function(x) return x end}"#,r#"m[("\095\095gc")]=function(x) return x end"#, "return {__gc=((function(x) return x end))}", "rawset(m,'__gc',function(x) return x end)"] {
            let _scope = luaris_ast::provenance::build_scope(source);
            let (output,count)=prepare_gc_finalizers(source).unwrap();
            assert_eq!(count,1); assert!(output.contains("NO_VM--[[!luaris:finalizer:0]](function"));
            assert!(luaris_ast::parse(&output).is_ok());
        }
        for source in ["return {__gc=callback}", "m.__gc=callback", "function m:__gc() end", "rawset(m,'__gc',callback)", "m.__gc=function() return {__gc=function()end} end"] {
            assert!(prepare_gc_finalizers(source).is_err(),"{source}");
        }
        assert_eq!(prepare_gc_finalizers("m.__gc=nil").unwrap(),("m.__gc=nil".to_owned(),0));
        let shadowed = "local function rawset(...) return ... end; return rawset(m,'__gc',callback)";
        assert_eq!(prepare_gc_finalizers(shadowed).unwrap(), (shadowed.to_owned(), 0));
    }
    #[test]
    fn static_contract_and_debug_guard_are_explicit() {
        assert!(validate_static("local getfenv=function()end; getfenv()").is_ok());
        assert!(validate_static("local setfenv=function(value) return value end local assign=setfenv return assign(7)").is_ok());
        assert!(validate_static("local getfenv=function() return 9 end local read=getfenv return read()").is_ok());
        for source in ["local object={getfenv=function() return 7 end} return object['getfenv']()", "local object={setfenv='ordinary'} return rawget(object,'setfenv')", "local object={getfenv=false} do local object=_G end return object['getfenv']"] {
            assert!(validate_static(source).is_ok(),"{source}");
        }
        for source in ["return getfenv()", "setfenv(f,{})", "return _ENV", "_ENV={}", "return getgenv()", "hostValue=2; return hostValue"] { assert!(validate_static(source).is_err()); }
        for source in ["local read=_G['getfenv'];return read()", "local assign=_G['setfenv'];return assign(f,{})", r#"return _G[("\103etfenv")]()"#, "return rawget(_G,'getfenv')()"] {
            assert!(validate_static(source).is_err(), "{source}");
        }
        for source in ["local object={getfenv=function()end}; object=_G;return object['getfenv']()", "local object={getfenv=function()end}; install(object);return object['getfenv']()", "local object={getfenv=function()end}; object.getfenv=host;return object['getfenv']()", "local object={getfenv=function()end};setmetatable(object,meta);return rawget(object,'getfenv')", "local object={getfenv=function()end,[key]=host};return object['getfenv']()", "local object=_ENV;return object['getfenv']()"] {
            assert!(validate_static(source).is_err(),"{source}");
        }
        assert!(validate_static("local object={getfenv=1};object['getfenv'] += 1;return object['getfenv']").is_err());
        for source in [
            "local before=tostring(17); _G.tostring=function() return 'changed' end; return before,tostring(42)",
            "(_G)[key]=value",
            "_G.counter += 1",
            "function _G:entry() end",
            "rawset((_G), key, value)",
            "setmetatable(_G, {})",
            "_G.rawset(_G, key, value)",
            "(_G['rawset'])(_G, key, value)",
            "_G:rawset(key, value)",
            "local put=rawset; put(_G, key, value)",
            "local globals=_G; local put=globals['rawset']; local alias=put; alias(globals, key, value)",
            "const put=_G.rawset; put(_G, key, value)",
            "local set; local function change() set(_G, {}) end; set=setmetatable; change()",
            "local globals=_G; local x=globals; x.tostring=value",
            "local globals; globals=_G; rawset(globals, key, value)",
            "return _G.getfenv()",
            "return (_G)['getgenv']()",
            "return rawget(_G,'getrenv')()",
        ] {
            assert!(validate_static(source).is_err(), "{source}");
        }
        for source in [
            "local _G={} _G.value=1 return _G.value",
            "return _G.tostring(19)",
            "function _G.app:entry() end",
            "local rawset=function()end; rawset(_G, 'value', 1)",
        ] {
            assert!(validate_static(source).is_ok(), "{source}");
        }
        let first=debug_guard(1); let second=debug_guard(2);
        assert_ne!(first,second); assert!(luaris_ast::parse(&first).is_ok());
        assert!(first.contains("LUARIS_DEBUG_LIBRARY_UNAVAILABLE"));
    }
}
