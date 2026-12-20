//! Lower non-escaping stack arrays to lexical slots, including captured slots.
//! Dynamic selectors allocate no array table. Only the explicit pack method
//! creates a result table. Indexed assignments save addresses before values.
use full_moon::ast::{
    Ast, Block, Call, Expression, FunctionArgs, FunctionCall, Index, Prefix, Stmt, Suffix, UnOp,
    Var, VarExpression,
};
use full_moon::node::Node;
use full_moon::tokenizer::TokenReference;
use full_moon::visitors::{Visitor, VisitorMut};
use std::collections::{BTreeMap, HashMap, HashSet};
const SALT: u64 = 0x5354_4143_4B41;
const MAX_SCALARS: usize = 128;
fn offset(n: &TokenReference) -> usize {
    n.token().start_position().bytes()
}
fn integer(e: &Expression) -> Option<usize> {
    let Expression::Number(t) = e else {
        return None;
    };
    t.token().to_string().trim().parse().ok()
}
fn allocation(e: &Expression) -> Option<(usize, usize)> {
    let Expression::FunctionCall(c) = e else {
        return None;
    };
    let Prefix::Name(n) = c.prefix() else {
        return None;
    };
    if !matches!(
        n.token().to_string().as_str(),
        "LUARIS_STACKALLOC" | "LPH_STACKALLOC"
    ) {
        return None;
    }
    let s = c.suffixes().collect::<Vec<_>>();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        s.as_slice()
    else {
        return None;
    };
    let a = arguments.iter().collect::<Vec<_>>();
    if !(1..=2).contains(&a.len()) {
        return None;
    }
    let size = integer(a[0])?;
    let base = if a.len() == 2 { integer(a[1])? } else { 1 };
    (size > 0 && size <= MAX_SCALARS && base <= 1).then_some((size, base))
}
fn declaration(s: &Stmt) -> Option<(usize, usize, usize)> {
    let Stmt::LocalAssignment(l) = s else {
        return None;
    };
    if l.names().len() != 1 || l.expressions().len() != 1 {
        return None;
    }
    let (n, b) = allocation(l.expressions().iter().next()?)?;
    Some((offset(l.names().iter().next()?), n, b))
}
fn binding<'a>(p: &Prefix, b: &'a HashMap<usize, String>) -> Option<&'a String> {
    let name = match p {
        Prefix::Name(n) => Some(n),
        Prefix::Expression(e) => bare_name(e),
        _ => None,
    }?;
    b.get(&offset(name))
}
fn bare_name(e: &Expression) -> Option<&TokenReference> {
    match e {
        Expression::Var(Var::Name(n)) => Some(n),
        Expression::Parentheses { expression, .. } => bare_name(expression),
        _ => None,
    }
}

// Inlining introduces parameter bindings such as `local p, n = a, 3`.
// Immutable aliases share the allocation's slots; an alias never becomes a
// runtime table. Keep the other initializers in place to preserve adjustment
// and side effects. Mutated aliases remain escapes and are rejected below.
fn aliases(
    ast: Ast,
    bindings: &mut HashMap<usize, String>,
    roots: &BTreeMap<String, (usize, usize)>,
) -> Ast {
    let mutable = super::inline::mutable_bindings(&ast, bindings);
    struct Collect<'a> {
        bindings: &'a HashMap<usize, String>,
        mutable: &'a HashSet<String>,
        found: BTreeMap<String, (String, usize, usize, usize)>,
    }
    impl Visitor for Collect<'_> {
        fn visit_local_assignment(&mut self, a: &full_moon::ast::LocalAssignment) {
            for (name, expression) in a.names().iter().zip(a.expressions().iter()) {
                let Some(source) = bare_name(expression) else {
                    continue;
                };
                let Some(id) = self.bindings.get(&offset(name)) else {
                    continue;
                };
                let Some(from) = self.bindings.get(&offset(source)) else {
                    continue;
                };
                if !self.mutable.contains(id) {
                    self.found.insert(
                        id.clone(),
                        (
                            from.clone(),
                            offset(name),
                            offset(source),
                            expression.start_position().unwrap().bytes(),
                        ),
                    );
                }
            }
        }
    }
    let mut collect = Collect {
        bindings,
        mutable: &mutable,
        found: BTreeMap::new(),
    };
    collect.visit_ast(&ast);
    let found = collect.found;
    let mut replacements = HashMap::new();
    let mut ignored = HashSet::new();
    let mut initializers = HashSet::new();
    for (id, (from, definition, read, expression)) in &found {
        let mut current = from;
        let mut seen = HashSet::new();
        while !roots.contains_key(current) && seen.insert(current) {
            let Some((next, _, _, _)) = found.get(current) else {
                break;
            };
            current = next;
        }
        if roots.contains_key(current) {
            replacements.insert(id.clone(), current.clone());
            ignored.extend([*definition, *read]);
            initializers.insert(*expression);
        }
    }
    bindings.retain(|position, id| {
        if ignored.contains(position) {
            return false;
        }
        if let Some(root) = replacements.get(id) {
            *id = root.clone();
        }
        true
    });
    struct Clear {
        initializers: HashSet<usize>,
    }
    impl VisitorMut for Clear {
        fn visit_expression(&mut self, e: Expression) -> Expression {
            if e.start_position()
                .is_some_and(|p| self.initializers.contains(&p.bytes()))
            {
                let (l, t) = crate::util::source_trivia(&e);
                crate::util::graft_parsed_trivia(crate::util::parse_expr("nil").unwrap(), l, t)
            } else {
                e
            }
        }
    }
    Clear { initializers }.visit_ast(ast)
}
fn index(v: &VarExpression) -> Option<&Expression> {
    let s = v.suffixes().collect::<Vec<_>>();
    match s.as_slice() {
        [Suffix::Index(Index::Brackets { expression, .. })] => Some(expression),
        _ => None,
    }
}
fn method(c: &FunctionCall) -> Option<(String, Vec<&Expression>)> {
    let s = c.suffixes().collect::<Vec<_>>();
    let (n, a) = match s.as_slice() {
        [Suffix::Call(Call::MethodCall(c))] => (c.name(), c.args()),
        [Suffix::Index(Index::Dot { name, .. }), Suffix::Call(Call::AnonymousCall(a))] => (name, a),
        _ => return None,
    };
    let n = n.token().to_string();
    if !matches!(n.as_str(), "pack" | "unpack" | "clear") {
        return None;
    }
    let FunctionArgs::Parentheses { arguments, .. } = a else {
        return None;
    };
    (arguments.len() <= 2).then(|| (n, arguments.iter().collect()))
}
/// `a:pack().n` uses one value of the method result, so parenthesizing the
/// method call keeps its meaning and leaves a plain call for the analysis.
struct SplitMethodResults;
impl VisitorMut for SplitMethodResults {
    fn visit_expression(&mut self, e: Expression) -> Expression {
        let (prefix, suffixes) = match &e {
            Expression::FunctionCall(c) => (c.prefix(), c.suffixes().collect::<Vec<_>>()),
            Expression::Var(Var::Expression(v)) => (v.prefix(), v.suffixes().collect()),
            _ => return e,
        };
        let head = match suffixes.as_slice() {
            [Suffix::Call(Call::MethodCall(_)), _, ..] => 1,
            [Suffix::Index(Index::Dot { .. }), Suffix::Call(Call::AnonymousCall(_)), _, ..] => 2,
            _ => return e,
        };
        let call = FunctionCall::new(prefix.clone())
            .with_suffixes(suffixes[..head].iter().map(|s| (*s).clone()).collect());
        if method(&call).is_none() {
            return e;
        }
        let rest = suffixes[head..].iter().map(ToString::to_string).collect::<String>();
        let (l, t) = crate::util::source_trivia(&e);
        crate::util::graft_parsed_trivia(
            crate::util::parse_expr(&format!("({call}){rest}")).expect("method result split must parse"),
            l,
            t,
        )
    }
}
struct Candidate {
    size: usize,
    base: usize,
    slots: Vec<String>,
    get: String,
    set: String,
    methods: BTreeMap<String, String>,
    dynamic: bool,
    partitions: Vec<(String, String)>,
    indirect_static: bool,
}
impl Candidate {
    fn slot(&self, e: &Expression) -> Option<&str> {
        if self.indirect_static {
            return None;
        }
        integer(e)
            .filter(|i| *i >= self.base && *i - self.base < self.size)
            .map(|i| self.slots[i - self.base].as_str())
    }
    fn declarations(&self, error: &str, type_: &str, select: &str) -> String {
        let mut out = format!("local {}\n", self.slots.join(","));
        if !self.dynamic && self.methods.is_empty() {
            return out;
        }
        // Each selector captures at most 32 scalar slots. In particular, Lua
        // 5.1's 60-upvalue limit must not reject a valid 128-slot allocation.
        let mut read = String::new();
        let mut write = String::new();
        for (partition, slots) in self.slots.chunks(32).enumerate() {
            let (getter, setter) = &self.partitions[partition];
            let start = self.base + partition * 32;
            let last = start + slots.len() - 1;
            let reads = slots
                .iter()
                .enumerate()
                .map(|(i, s)| format!("if k=={} then return {s} end ", start + i))
                .collect::<String>();
            let writes = slots
                .iter()
                .enumerate()
                .map(|(i, s)| format!("if k=={} then {s}=v return end ", start + i))
                .collect::<String>();
            if self.slots.len() <= 32 {
                read = reads;
                write = writes;
                break;
            }
            out.push_str(&format!("local {getter}=function(k) {reads} {error}(\"LUARIS_STACKALLOC_INDEX\",0) end\nlocal {setter}=function(k,v) {writes} {error}(\"LUARIS_STACKALLOC_INDEX\",0) end\n"));
            read.push_str(&format!(
                "if k>={start} and k<={last} then return {getter}(k) end "
            ));
            write.push_str(&format!(
                "if k>={start} and k<={last} then return {setter}(k,v) end "
            ));
        }
        let validate =
            format!("if {type_}(k)~=\"number\" then {error}(\"LUARIS_STACKALLOC_INDEX\",0) end ");
        read.insert_str(0, &validate);
        write.insert_str(0, &validate);
        // Local assignments, like the macro prelude, so NO_VM regions can capture them.
        out.push_str(&format!("local {}=function(k) {read} {error}(\"LUARIS_STACKALLOC_INDEX\",0) end\nlocal {}=function(k,v) {write} {error}(\"LUARIS_STACKALLOC_INDEX\",0) end\n",self.get,self.set));
        for (method, name) in &self.methods {
            let last = self.base + self.size - 1;
            let range=format!("if i==nil then i={} end if j==nil then j={last} end if {type_}(i)~=\"number\" or {type_}(j)~=\"number\" or i%1~=0 or j%1~=0 or i<{} or i>{} or j<{} or j>{last} then {error}(\"LUARIS_STACKALLOC_RANGE\",0) end ",self.base,self.base,last+1,self.base as i64-1);
            match method.as_str(){
                "clear"=>out.push_str(&format!("local {name}=function(i,j) {range} for k=i,j do {}(k,nil) end end\n",self.set)),
                "pack"=>out.push_str(&format!("local {name}=function(i,j) {range} local t={{n=0}} for k=i,j do t.n=t.n+1 t[t.n]={}(k) end return t end\n",self.get)),
                "unpack"=>{
                    // Select a prefix by the end bound, then a suffix by start.
                    // This preserves nil holes without a temporary table.
                    out.push_str(&format!("local {name}=function(i,j) {range} if i>j then return end "));
                    for end in 0..self.size{
                        let values = if self.size <= 32 { self.slots[..=end].join(",") } else {
                            (0..=end).map(|slot| format!("{}({})", self.get, self.base + slot)).collect::<Vec<_>>().join(",")
                        };
                        out.push_str(&format!("if j=={} then return {select}(i-{}+1,{values}) end ",self.base+end,self.base));
                    }
                    out.push_str("end\n");
                },_=>unreachable!()
            }
        }
        out
    }
}
struct Discover<'a> {
    bindings: &'a HashMap<usize, String>,
    dims: BTreeMap<String, (usize, usize)>,
}
impl Visitor for Discover<'_> {
    fn visit_stmt(&mut self, s: &Stmt) {
        if let Some((p, n, b)) = declaration(s) {
            if let Some(id) = self.bindings.get(&p) {
                self.dims.insert(id.clone(), (n, b));
            }
        }
    }
}
struct Uses<'a> {
    bindings: &'a HashMap<usize, String>,
    dims: &'a BTreeMap<String, (usize, usize)>,
    safe: HashMap<String, usize>,
    dynamic: HashSet<String>,
    methods: HashMap<String, HashSet<String>>,
}
impl Visitor for Uses<'_> {
    fn visit_var_expression(&mut self, v: &VarExpression) {
        if let Some(id) = binding(v.prefix(), self.bindings) {
            if let Some(&(n, b)) = self.dims.get(id) {
                if let Some(e) = index(v) {
                    *self.safe.entry(id.clone()).or_default() += 1;
                    if !integer(e).is_some_and(|i| i >= b && i - b < n) {
                        self.dynamic.insert(id.clone());
                    }
                }
            }
        }
    }
    fn visit_expression(&mut self, e: &Expression) {
        if let Expression::UnaryOperator {
            unop: UnOp::Hash(_),
            expression,
        } = e
        {
            if let Some(n) = bare_name(expression) {
                if let Some(id) = self
                    .bindings
                    .get(&offset(n))
                    .filter(|id| self.dims.contains_key(*id))
                {
                    *self.safe.entry(id.clone()).or_default() += 1;
                }
            }
        }
    }
    fn visit_function_call(&mut self, c: &FunctionCall) {
        if let Some(id) =
            binding(c.prefix(), self.bindings).filter(|id| self.dims.contains_key(*id))
        {
            if let Some((n, _)) = method(c) {
                *self.safe.entry(id.clone()).or_default() += 1;
                self.methods.entry(id.clone()).or_default().insert(n);
            }
        }
    }
}
struct Lower<'a> {
    bindings: &'a HashMap<usize, String>,
    candidates: &'a BTreeMap<String, Candidate>,
    names: &'a mut crate::namegen::NameGen,
    error: String,
    type_: String,
    select: String,
    lua51: bool,
}
impl Lower<'_> {
    fn access<'s, 'v>(&'s self, v: &'v Var) -> Option<(&'s Candidate, &'v Expression)> {
        let Var::Expression(v) = v else { return None };
        Some((
            self.candidates.get(binding(v.prefix(), self.bindings)?)?,
            index(v)?,
        ))
    }
    fn call(&self, c: &FunctionCall) -> Option<String> {
        let candidate = self.candidates.get(binding(c.prefix(), self.bindings)?)?;
        let (m, a) = method(c)?;
        Some(format!(
            "{}({})",
            candidate.methods.get(&m)?,
            a.iter()
                .map(|e| e.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ))
    }
    fn assignment(&mut self, s: &Stmt) -> Option<String> {
        let Stmt::Assignment(a) = s else { return None };
        if !a.variables().iter().any(|v| self.access(v).is_some()) {
            return None;
        }
        let mut out = String::from("do\n");
        let mut writes = Vec::new();
        for v in a.variables().iter() {
            if let Some((c, e)) = self.access(v) {
                let slot = c.slot(e).map(str::to_owned);
                let setter = c.set.clone();
                let e = e.to_string();
                if let Some(slot) = slot {
                    writes.push((slot, false));
                } else {
                    let k = self.names.fresh();
                    out.push_str(&format!("local {k}=({e})\n"));
                    writes.push((format!("{setter}({k},"), true));
                }
            } else if let Var::Expression(v) = v {
                let mut suffixes = v.suffixes().cloned().collect::<Vec<_>>();
                let last = suffixes.pop()?;
                let receiver = VarExpression::new(v.prefix().clone())
                    .with_suffixes(suffixes)
                    .to_string();
                let object = self.names.fresh();
                out.push_str(&format!("local {object}=({receiver})\n"));
                let key = match last {
                    Suffix::Index(Index::Brackets { expression, .. }) => {
                        let k = self.names.fresh();
                        out.push_str(&format!("local {k}=({expression})\n"));
                        k
                    }
                    Suffix::Index(Index::Dot { name, .. }) => format!("\"{}\"", name.token()),
                    _ => return None,
                };
                writes.push((format!("{object}[{key}]"), false));
            } else {
                writes.push((v.to_string(), false));
            }
        }
        let values = writes
            .iter()
            .map(|_| self.names.fresh())
            .collect::<Vec<_>>();
        out.push_str(&format!("local {}={}\n", values.join(","), a.expressions()));
        // Lua 5.1 and Luau commit aliased indexed writes in opposite orders.
        let mut writes = writes.into_iter().zip(values).collect::<Vec<_>>();
        if self.lua51 {
            writes.reverse();
        }
        for ((write, call), value) in writes {
            out.push_str(&if call {
                format!("{write}{value})\n")
            } else {
                format!("{write}={value}\n")
            });
        }
        out.push_str("end\n");
        Some(out)
    }
}
impl VisitorMut for Lower<'_> {
    fn visit_block_end(&mut self, b: Block) -> Block {
        let mut stmts = Vec::new();
        for (s, semi) in b.stmts_with_semicolon() {
            let replacement = if let Some((p, _, _)) = declaration(s) {
                self.bindings
                    .get(&p)
                    .and_then(|id| self.candidates.get(id))
                    .map(|c| c.declarations(&self.error, &self.type_, &self.select))
            } else {
                self.assignment(s)
            };
            if let Some(source) = replacement {
                let a = luaris_ast::parse(&source).expect("stack allocation statements must parse");
                stmts.extend(a.nodes().stmts_with_semicolon().cloned());
            } else {
                stmts.push((s.clone(), semi.clone()));
            }
        }
        b.with_stmts(stmts)
    }
    fn visit_stmt_end(&mut self, s: Stmt) -> Stmt {
        if let Stmt::FunctionCall(c) = &s {
            if let Some(source) = self.call(c) {
                return crate::util::parse_stmt(&format!("{source}\n")).unwrap();
            }
        }
        if let Stmt::CompoundAssignment(a) = &s {
            if let Some((c, e)) = self.access(a.lhs()) {
                let (get, set, index) = (c.get.clone(), c.set.clone(), e.to_string());
                let slot = c.slot(e).map(str::to_owned);
                let key = self.names.fresh();
                let old = self.names.fresh();
                let op = a
                    .compound_operator()
                    .tokens().next().unwrap().token().to_string()
                    .trim()
                    .trim_end_matches('=')
                    .to_owned();
                let source = if let Some(slot) = slot {
                    format!("do local {old}={slot} {slot}={old}{op}({}) end\n", a.rhs())
                } else {
                    format!("do local {key}=({index}) local {old}={get}({key}) {set}({key},{old}{op}({})) end\n",a.rhs())
                };
                return crate::util::parse_stmt(&source).unwrap();
            }
        }
        s
    }
    fn visit_expression_end(&mut self, e: Expression) -> Expression {
        // `#a..x` becomes `4..x`, a malformed number without the space.
        let e = super::separate_concat(e);
        let source = match &e {
            Expression::Var(v) => self.access(v).map(|(c, e)| {
                c.slot(e)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("{}(({e}))", c.get))
            }),
            Expression::FunctionCall(c) => self.call(c),
            Expression::UnaryOperator {
                unop: UnOp::Hash(_),
                expression,
            } => match bare_name(expression) {
                Some(n) => self
                    .bindings
                    .get(&offset(n))
                    .and_then(|id| self.candidates.get(id))
                    .map(|c| c.size.to_string()),
                _ => None,
            },
            _ => None,
        };
        if let Some(source) = source {
            let (l, t) = crate::util::source_trivia(&e);
            return crate::util::graft_parsed_trivia(
                crate::util::parse_expr(&source).unwrap(),
                l,
                t,
            );
        }
        e
    }
}
pub(super) fn rewrite(ast: Ast, lua51: bool) -> Ast {
    let mut reserved = crate::scope::all_identifier_texts(&ast);
    if !reserved.contains("LUARIS_STACKALLOC") && !reserved.contains("LPH_STACKALLOC") {
        return ast;
    }
    reserved.extend(["k", "v", "i", "j", "t"].map(str::to_owned));
    let ast = luaris_ast::parse(&luaris_ast::print(&SplitMethodResults.visit_ast(ast)))
        .expect("stack allocation input must parse");
    let mut bindings =
        crate::scope::resolve_with_generator(&ast, SALT, crate::namegen::NameGenerator::Number);
    let mut discover = Discover {
        bindings: &bindings,
        dims: BTreeMap::new(),
    };
    discover.visit_ast(&ast);
    let dims = discover.dims;
    let ast = aliases(ast, &mut bindings, &dims);
    let mut uses = Uses {
        bindings: &bindings,
        dims: &dims,
        safe: HashMap::new(),
        dynamic: HashSet::new(),
        methods: HashMap::new(),
    };
    uses.visit_ast(&ast);
    let mut names = crate::namegen::NameGen::new(SALT ^ 0x5343, reserved);
    let (error, type_, select) = (names.fresh(), names.fresh(), names.fresh());
    let mut candidates = BTreeMap::new();
    for (id, (n, b)) in &dims {
        let total = bindings.values().filter(|v| *v == id).count();
        if total.saturating_sub(1) != uses.safe.get(id).copied().unwrap_or(0) {
            super::reject_macro("LUARIS_STACKALLOC must not escape; inline its consumers before allocating registers");
        }
        let mut methods = uses
            .methods
            .get(id)
            .into_iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        methods.sort();
        candidates.insert(
            id.clone(),
            Candidate {
                size: *n,
                base: *b,
                slots: (0..*n).map(|_| names.fresh()).collect(),
                get: names.fresh(),
                set: names.fresh(),
                methods: methods.into_iter().map(|m| (m, names.fresh())).collect(),
                dynamic: uses.dynamic.contains(id) || (lua51 && *n > 32),
                partitions: (0..n.div_ceil(32))
                    .map(|_| (names.fresh(), names.fresh()))
                    .collect(),
                indirect_static: lua51 && *n > 32,
            },
        );
    }
    let helpers = candidates
        .values()
        .any(|c| c.dynamic || !c.methods.is_empty());
    let lowered = Lower {
        bindings: &bindings,
        candidates: &candidates,
        names: &mut names,
        error: error.clone(),
        type_: type_.clone(),
        select: select.clone(),
        lua51,
    }
    .visit_ast(ast);
    let identifiers = crate::scope::all_identifier_texts(&lowered);
    if identifiers.contains("LUARIS_STACKALLOC") || identifiers.contains("LPH_STACKALLOC") {
        super::reject_macro("LUARIS_STACKALLOC requires one local, a literal size from 1 to 128 and a base of 0 or 1");
    }
    if !helpers {
        return lowered;
    }
    let mut statements = lowered
        .nodes()
        .stmts_with_semicolon()
        .cloned()
        .collect::<Vec<_>>();
    let at = usize::from(
        statements
            .first()
            .is_some_and(|(s, _)| super::is_attributes_call(s)),
    );
    statements.insert(
        at,
        (
            crate::util::parse_stmt(&format!(
                "local {error},{type_},{select}=error,type,select\n"
            ))
            .unwrap(),
            None,
        ),
    );
    let block = lowered.nodes().clone().with_stmts(statements);
    let source = luaris_ast::print(&lowered.with_nodes(block));
    luaris_ast::parse(&source).expect("stack allocation output must parse")
}
#[cfg(test)]
mod tests {
    use super::*;
    fn apply(s: &str) -> String {
        luaris_ast::print(&rewrite(luaris_ast::parse(s).unwrap(), false))
    }
    fn run(source: &str) -> String {
        static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-stackalloc-{}-{id}.luau",
            std::process::id()
        ));
        std::fs::write(
            &path,
            format!("local function result() {source}\nend print(result())"),
        )
        .unwrap();
        let output = std::process::Command::new("luau.exe")
            .arg(&path)
            .output()
            .expect("Luau is required for semantic validation");
        let _ = std::fs::remove_file(path);
        assert!(
            output.status.success(),
            "{}\n{source}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
    fn check(s: &str, wanted: &str) {
        let out = apply(s);
        assert_eq!(run(&out), wanted, "{out}");
    }
    #[test]
    fn static_zero_based_slots_have_no_allocation() {
        let out = apply("local a=LUARIS_STACKALLOC(3,0) a[0]=9 return a[0]+#a");
        assert!(
            !out.contains('{') && !out.contains("function") && !out.contains("STACKALLOC"),
            "{out}"
        );
        assert_eq!(run(&out), "12");
    }
    #[test]
    fn dynamic_capture_and_ranges_preserve_nil_values() {
        check("local a=LUARIS_STACKALLOC(4,0) for i=0,3 do a[i]=i*2 end local function f(i) a[i]+=3 return a[i] end f(2) a:clear(1,1) local t=a:pack(0,3) local x,y,z,w=a:unpack() return tostring(#a)..':'..t.n..':'..x..':'..tostring(y)..':'..z..':'..w","4:4:0:nil:7:6");
    }
    #[test]
    fn assignment_addresses_multiple_returns_and_aliases() {
        check("local a=LUARIS_STACKALLOC(3) local i=1 local log='' local function index() log=log..'i' return i end local function values() log=log..'v' i=3 return 8,9,10 end local t={} a[index()],a[index()],t[i]=values() return log..':'..a[1]..':'..t[1]..':'..i","iiv:9:10:3");
    }
    #[test]
    fn rejects_escaping_arrays_and_invalid_indexes() {
        check("local a=LUARIS_STACKALLOC(2) local ok,e=pcall(function() a[3]=1 end) return tostring(ok)..':'..e","false:LUARIS_STACKALLOC_INDEX");
        assert!(
            std::panic::catch_unwind(|| apply("local a=LUARIS_STACKALLOC(2) return a")).is_err()
        );
    }
    #[test]
    fn zero_trip_loops_and_empty_ranges_leave_slots_untouched() {
        check("local a=LUARIS_STACKALLOC(3) for i=1,0 do a[i]=i end for i=3,1 do a[i]=i end for _=1,0 do local d=LUARIS_STACKALLOC(2) d[1]=1 d:clear() end a:clear(4,3) local n=0 for i=1,#a do if a[i]==nil then n=n+1 end end return n..':'..a:pack(2,1).n..':'..select('#',a:unpack(3,2))","3:0:0");
    }
    #[test]
    fn nested_scopes_iterations_and_recursion_keep_separate_slots() {
        check("local a=LUARIS_STACKALLOC(2) a[1]='o' do local a=LUARIS_STACKALLOC(2) a[1]='i' local function f() return a[1] end assert(f()=='i') end local fs={} for i=1,3 do local s=LUARIS_STACKALLOC(1) s[1]=i fs[i]=function() return s[1] end end local function g(k) local s=LUARIS_STACKALLOC(2) s[k]=k if k<2 then return g(k+1)+s[k] end return s[k] end local r=0 repeat local q=LUARIS_STACKALLOC(2,0) q[r%2]=r r=r+1 until q[1]==1 return a[1]..fs[1]()..fs[3]()..g(1)..r","o1332");
    }
    #[test]
    fn methods_after_clear_and_indexed_method_results() {
        // `a:pack().n` and `a:pack()[i]` were rejected as escapes.
        check("local a=LUARIS_STACKALLOC(3) a[1],a[2],a[3]=1,2,3 a:clear() local p=a:pack() a[2]='x' local partial=a:pack(2,2) a:clear(2,2) return p.n..':'..tostring(p[1])..':'..select('#',a:unpack())..':'..partial[1]..':'..a:pack().n..':'..tostring(a:pack()[2])..':'..a:pack(1,1).n","3:nil:3:x:3:nil:1");
    }
    #[test]
    fn zero_based_methods_ranges_and_bounds() {
        check("local z=LUARIS_STACKALLOC(4,0) for i=0,3 do z[i]=i*10 end local p=z:pack() local w,x,y,v=z:unpack() local two=select('#',z:unpack(1,2)) z:clear(0,0) local after=z[0] z:clear() local cleared=z:pack(0,3) return #z..':'..p.n..':'..p[1]..':'..p[4]..':'..w..x..y..v..':'..two..':'..tostring(after)..':'..cleared.n..':'..tostring(cleared[4])..':'..tostring(pcall(function() return z[4] end))..':'..tostring(pcall(function() z:clear(0,4) end))..':'..tostring(pcall(function() return z[-1] end))","4:4:0:30:0102030:2:nil:4:nil:false:false:false");
    }
    #[test]
    fn nested_shadowing_and_rhs_capture() {
        check("local a=LUARIS_STACKALLOC(2) a[1]=3 do local a=LUARIS_STACKALLOC(2) local i=2 a[i]=7 end local i=1 a[i]=a[i]+4 local function f() return a[i] end return tostring(f())","7");
    }
    #[test]
    fn dynamic_access_and_unpack_allocate_no_tables() {
        let out = apply(
            "local a=LUARIS_STACKALLOC(4) local i=2 a[i]=8 a:clear(1,1) return a:unpack(1,i)",
        );
        assert!(!out.contains('{'), "{out}");
        assert_eq!(run(&out), "nil\t8");
    }
    #[test]
    fn immutable_aliases_and_parenthesized_views_share_slots() {
        let out = apply("local a=LUARIS_STACKALLOC(3) local p,n=(a),2 local q=p; (q)[n]=9 local function read() return (p)[n],#(q) end return read()");
        assert!(!out.contains('{'), "{out}");
        assert_eq!(run(&out), "9\t3");
        assert!(std::panic::catch_unwind(|| apply(
            "local a=LUARIS_STACKALLOC(3) local p=a p={} return p[1]"
        ))
        .is_err());
        assert!(std::panic::catch_unwind(|| apply(
            "local a=LUARIS_STACKALLOC(3) local p=a return p"
        ))
        .is_err());
    }
    #[test]
    fn inlined_array_parameters_and_captured_aliases() {
        let source = "local a=LUARIS_STACKALLOC(3) local function set(p,n) LUARIS_ATTRIBUTES(INLINE()) local q=p q[n]=7 local function get() return (q)[n] end return get end local f=set(a,2) return f(),a[2]";
        let inlined =
            super::super::inline_block::rewrite(luaris_ast::parse(source).unwrap(), false);
        let out = luaris_ast::print(&rewrite(inlined, false));
        assert!(
            !out.contains("LUARIS_STACKALLOC(") && !out.contains('{'),
            "{out}"
        );
        assert_eq!(run(&out), "7\t7");
    }
}
