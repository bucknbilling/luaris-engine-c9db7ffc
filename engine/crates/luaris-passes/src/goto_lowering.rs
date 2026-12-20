//! Lexical goto lowering shared by both VMs and native functions. Segments end
//! at local declarations: a back edge closes/recreates only locals after its
//! target. No helper function frames, hoisted user locals, or value packing.
use luaris_ast::{parse, source_map, Ast};
use full_moon::{
    ast::{Block, Expression, FunctionBody, LastStmt, Prefix, Stmt},
    node::Node,
    tokenizer::TokenReference,
    visitors::VisitorMut,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
pub struct GotoError(pub String);
impl std::fmt::Display for GotoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
fn offset(token: &TokenReference) -> usize {
    token.token().start_position().bytes()
}
fn fail(node: &impl Node, message: impl AsRef<str>) -> GotoError {
    let line = source_map::line(node)
        .or_else(|| node.start_position().map(|p| p.line()))
        .unwrap_or(1);
    GotoError(format!("{} (source line {line})", message.as_ref()))
}
fn declarations(stmt: &Stmt) -> Vec<&TokenReference> {
    match stmt {
        Stmt::LocalAssignment(s) => s.names().iter().collect(),
        Stmt::ConstAssignment(s) => s.names().iter().collect(),
        Stmt::LocalFunction(s) => vec![s.name()],
        Stmt::ConstFunction(s) => vec![s.name()],
        _ => vec![],
    }
}
fn attribute(stmt: &Stmt) -> bool {
    matches!(stmt,Stmt::FunctionCall(c) if matches!(c.prefix(),Prefix::Name(n) if matches!(n.token().to_string().as_str(),"LUARIS_ATTRIBUTES"|"LPH_ATTRIBUTES")))
}
#[derive(Clone)]
struct Label {
    id: usize,
    active: HashSet<usize>,
}
struct Scope {
    parent: Option<usize>,
    labels: HashMap<String, Label>,
}
struct Jump {
    token: TokenReference,
    name: String,
    scope: usize,
    active: HashSet<usize>,
}
#[derive(Clone, Default)]
struct Loop {
    required: HashSet<String>,
}
#[derive(Default)]
struct Validate {
    scopes: Vec<Scope>,
    jumps: Vec<Jump>,
    labels: HashMap<usize, usize>,
    targets: HashMap<usize, usize>,
    tail: HashSet<usize>,
    names: HashMap<usize, String>,
}
impl Validate {
    fn block(
        &mut self,
        block: &Block,
        parent: Option<usize>,
        mut active: HashSet<usize>,
        loop_: Option<Loop>,
        repeat: bool,
    ) -> Result<(), GotoError> {
        let initial = active.clone();
        let scope = self.scopes.len();
        self.scopes.push(Scope {
            parent,
            labels: HashMap::new(),
        });
        let statements = block.stmts().collect::<Vec<_>>();
        let trailing = if repeat || block.last_stmt().is_some() {
            statements.len()
        } else {
            statements
                .iter()
                .rposition(|s| !matches!(s, Stmt::Label(_)))
                .map_or(0, |i| i + 1)
        };
        for (index, stmt) in statements.iter().enumerate() {
            match stmt {
                Stmt::Label(label) => {
                    let name = label.name().token().to_string();
                    if self.scopes[scope].labels.contains_key(&name) {
                        return Err(fail(label, "duplicate label in the same block"));
                    }
                    if self.labels.len() >= 1024 {
                        return Err(fail(
                            label,
                            "goto lowering exceeds 1024 labels per function",
                        ));
                    }
                    let id = self.labels.len() + 1;
                    self.labels.insert(offset(label.name()), id);
                    if index >= trailing {
                        self.tail.insert(id);
                    }
                    self.scopes[scope].labels.insert(
                        name,
                        Label {
                            id,
                            active: if index >= trailing {
                                initial.clone()
                            } else {
                                active.clone()
                            },
                        },
                    );
                }
                Stmt::Goto(jump) => self.jumps.push(Jump {
                    token: jump.goto_token().clone(),
                    name: jump.label_name().token().to_string(),
                    scope,
                    active: active.clone(),
                }),
                Stmt::Do(s) => {
                    self.block(s.block(), Some(scope), active.clone(), loop_.clone(), false)?
                }
                Stmt::If(s) => {
                    self.block(s.block(), Some(scope), active.clone(), loop_.clone(), false)?;
                    if let Some(branches) = s.else_if() {
                        for b in branches {
                            self.block(
                                b.block(),
                                Some(scope),
                                active.clone(),
                                loop_.clone(),
                                false,
                            )?;
                        }
                    }
                    if let Some(b) = s.else_block() {
                        self.block(b, Some(scope), active.clone(), loop_.clone(), false)?;
                    }
                }
                Stmt::While(s) => self.block(
                    s.block(),
                    Some(scope),
                    active.clone(),
                    Some(Loop::default()),
                    false,
                )?,
                Stmt::Repeat(s) => {
                    let mut visible = active.clone();
                    for stmt in s.block().stmts() {
                        visible.extend(declarations(stmt).into_iter().map(offset));
                    }
                    let visible = visible
                        .iter()
                        .filter_map(|o| self.names.get(o))
                        .collect::<HashSet<_>>();
                    let required = s
                        .until()
                        .tokens()
                        .filter_map(|t| self.names.get(&offset(t)))
                        .filter(|name| visible.contains(name))
                        .cloned()
                        .collect();
                    self.block(
                        s.block(),
                        Some(scope),
                        active.clone(),
                        Some(Loop { required }),
                        true,
                    )?;
                }
                Stmt::NumericFor(s) => {
                    let mut nested = active.clone();
                    nested.insert(offset(s.index_variable()));
                    self.block(s.block(), Some(scope), nested, Some(Loop::default()), false)?;
                }
                Stmt::GenericFor(s) => {
                    let mut nested = active.clone();
                    nested.extend(s.names().iter().map(offset));
                    self.block(s.block(), Some(scope), nested, Some(Loop::default()), false)?;
                }
                _ => {}
            }
            active.extend(declarations(stmt).into_iter().map(offset));
        }
        if let Some(last) = block.last_stmt() {
            match last {
                LastStmt::Continue(_) => {
                    let Some(loop_) = loop_ else {
                        return Err(fail(last, "continue outside a loop"));
                    };
                    let available = active
                        .iter()
                        .filter_map(|o| self.names.get(o))
                        .collect::<HashSet<_>>();
                    if loop_.required.iter().any(|name| !available.contains(name)) {
                        return Err(fail(
                            last,
                            "continue enters the scope of a local used by the repeat condition",
                        ));
                    }
                }
                LastStmt::Break(_) if loop_.is_none() => {
                    return Err(fail(last, "break outside a loop"))
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn finish(&mut self) -> Result<(), GotoError> {
        for jump in &self.jumps {
            let mut scope = Some(jump.scope);
            let mut target = None;
            while let Some(id) = scope {
                if let Some(label) = self.scopes[id].labels.get(&jump.name) {
                    target = Some(label);
                    break;
                }
                scope = self.scopes[id].parent;
            }
            let Some(target) = target else {
                return Err(fail(
                    &jump.token,
                    format!("no visible label '{}' for goto", jump.name),
                ));
            };
            if !target.active.is_subset(&jump.active) {
                return Err(fail(
                    &jump.token,
                    format!("goto '{}' enters the scope of a local", jump.name),
                ));
            }
            self.targets.insert(offset(&jump.token), target.id);
        }
        Ok(())
    }
}

struct Emit<'a> {
    validation: &'a Validate,
    signal: String,
    prefix: String,
    serial: usize,
}
impl Emit<'_> {
    fn fresh(&mut self) -> String {
        self.serial += 1;
        format!("{}{}", self.prefix, self.serial)
    }
    fn parsed(&self, source: &str) -> Result<Block, GotoError> {
        parse(source)
            .map(|a| a.nodes().clone())
            .map_err(|_| GotoError("goto lowering produced an invalid control-flow block".into()))
    }
    fn guard(&self, body: &str) -> String {
        format!("if {}==0 then\n{body}\nend\n", self.signal)
    }
    fn block(
        &mut self,
        block: &Block,
        repeat_condition: Option<(&str, &Expression)>,
        evaluate_condition: bool,
    ) -> Result<String, GotoError> {
        let mut stmts = block.stmts().collect::<Vec<_>>();
        let header = if stmts.first().is_some_and(|s| attribute(s)) {
            format!("{}\n", stmts.remove(0))
        } else {
            String::new()
        };
        let tail = if evaluate_condition || block.last_stmt().is_some() {
            stmts.len()
        } else {
            stmts
                .iter()
                .rposition(|s| !matches!(s, Stmt::Label(_)))
                .map_or(0, |i| i + 1)
        };
        let mut result = header
            + &self.segment(
                &stmts[..tail],
                block.last_stmt(),
                repeat_condition,
                evaluate_condition,
            )?;
        // Lua end-of-block labels are outside locals declared in this block.
        for stmt in &stmts[tail..] {
            if let Stmt::Label(label) = stmt {
                result.push_str(&self.label(self.validation.labels[&offset(label.name())]));
            }
        }
        Ok(result)
    }
    fn label(&self, id: usize) -> String {
        format!("if {}=={id} then {}=0 end\n", self.signal, self.signal)
    }
    fn segment(
        &mut self,
        stmts: &[&Stmt],
        last: Option<&LastStmt>,
        repeat_condition: Option<(&str, &Expression)>,
        evaluate_condition: bool,
    ) -> Result<String, GotoError> {
        let local = stmts
            .iter()
            .position(|s| !declarations(s).is_empty())
            .unwrap_or(stmts.len());
        let labels = stmts[..local]
            .iter()
            .filter_map(|s| {
                if let Stmt::Label(l) = s {
                    Some(self.validation.labels[&offset(l.name())])
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        let mut out = String::new();
        for stmt in &stmts[..local] {
            if let Stmt::Label(l) = stmt {
                out.push_str(&self.label(self.validation.labels[&offset(l.name())]));
            } else if attribute(stmt) {
                out.push_str(&stmt.to_string());
                out.push('\n');
            } else {
                let source = self.stmt(stmt, repeat_condition)?;
                out.push_str(&self.guard(&source));
            }
        }
        if local < stmts.len() {
            let rest = self.segment(
                &stmts[local + 1..],
                last,
                repeat_condition,
                evaluate_condition,
            )?;
            out.push_str(&self.guard(&format!("{}\n{rest}", stmts[local])));
        } else {
            if let Some(last) = last {
                let source = match last {
                    LastStmt::Return(_) => last.to_string(),
                    LastStmt::Break(_) => format!("{}=-1", self.signal),
                    LastStmt::Continue(_) => {
                        let before = repeat_condition
                            .map(|(name, expr)| format!("{name}=({expr})\n"))
                            .unwrap_or_default();
                        format!("{before}{}=-2", self.signal)
                    }
                    _ => {
                        return Err(fail(
                            last,
                            "unsupported terminal statement in goto function",
                        ))
                    }
                };
                out.push_str(&self.guard(&source));
            }
            if evaluate_condition {
                if let Some((name, expr)) = repeat_condition {
                    out.push_str(&self.guard(&format!("{name}=({expr})")));
                }
            }
        }
        if !labels.is_empty() {
            let condition = labels
                .iter()
                .map(|id| format!("{}~={id}", self.signal))
                .collect::<Vec<_>>()
                .join(" and ");
            out = format!("repeat\n{out}until {condition}\n");
        }
        Ok(out)
    }
    fn loop_end(&self) -> String {
        format!("if {s}==-1 or {s}>0 then if {s}==-1 then {s}=0 end break end\nif {s}==-2 then {s}=0 end\n",s=self.signal)
    }
    fn stmt(
        &mut self,
        stmt: &Stmt,
        repeat_condition: Option<(&str, &Expression)>,
    ) -> Result<String, GotoError> {
        Ok(match stmt {
            Stmt::Goto(jump) => format!(
                "{}={}",
                self.signal,
                self.validation.targets[&offset(jump.goto_token())]
            ),
            Stmt::Do(s) => {
                let body = self.block(s.block(), repeat_condition, false)?;
                s.clone().with_block(self.parsed(&body)?).to_string()
            }
            Stmt::If(s) => {
                let body = self.block(s.block(), repeat_condition, false)?;
                let mut node = s.clone().with_block(self.parsed(&body)?);
                if let Some(branches) = s.else_if() {
                    let mut converted = Vec::new();
                    for b in branches {
                        let body = self.block(b.block(), repeat_condition, false)?;
                        converted.push(b.clone().with_block(self.parsed(&body)?));
                    }
                    node = node.with_else_if(Some(converted));
                }
                if let Some(b) = s.else_block() {
                    let body = self.block(b, repeat_condition, false)?;
                    node = node.with_else(Some(self.parsed(&body)?));
                }
                node.to_string()
            }
            Stmt::While(s) => {
                let body = self.block(s.block(), None, false)? + &self.loop_end();
                s.clone().with_block(self.parsed(&body)?).to_string()
            }
            Stmt::NumericFor(s) => {
                let body = self.block(s.block(), None, false)? + &self.loop_end();
                s.clone().with_block(self.parsed(&body)?).to_string()
            }
            Stmt::GenericFor(s) => {
                let body = self.block(s.block(), None, false)? + &self.loop_end();
                s.clone().with_block(self.parsed(&body)?).to_string()
            }
            Stmt::Repeat(s) => {
                let name = self.fresh();
                let body =
                    self.block(s.block(), Some((&name, s.until())), true)? + &self.loop_end();
                let condition = parse(&format!("return {name}")).unwrap();
                let Some(LastStmt::Return(ret)) = condition.nodes().last_stmt() else {
                    unreachable!()
                };
                format!(
                    "do local {name}=false\n{}\nend",
                    s.clone()
                        .with_block(self.parsed(&body)?)
                        .with_until(ret.returns().iter().next().unwrap().clone())
                )
            }
            _ => stmt.to_string(),
        })
    }
}

fn contains_jumps(block: &Block) -> bool {
    block.stmts().any(|s| match s {
        Stmt::Goto(_) | Stmt::Label(_) => true,
        Stmt::Do(s) => contains_jumps(s.block()),
        Stmt::While(s) => contains_jumps(s.block()),
        Stmt::Repeat(s) => contains_jumps(s.block()),
        Stmt::NumericFor(s) => contains_jumps(s.block()),
        Stmt::GenericFor(s) => contains_jumps(s.block()),
        Stmt::If(s) => {
            contains_jumps(s.block())
                || s.else_if()
                    .is_some_and(|branches| branches.iter().any(|b| contains_jumps(b.block())))
                || s.else_block().is_some_and(contains_jumps)
        }
        _ => false,
    })
}

fn one(block: Block) -> Result<Block, GotoError> {
    if !contains_jumps(&block) {
        return Ok(block);
    }
    // Nested functions have already been lowered by the bottom-up visitor.
    let ast = parse(&block.to_string())
        .map_err(|_| GotoError("goto input could not be reparsed".into()))?;
    // Repeat conditions copied to continue sites must retain their original
    // binding even when a nested block shadows the same spelling.
    let renames = crate::scope::resolve(&ast, 0x4a554d50);
    let ast = crate::scope::rewrite_offsets(ast, &renames).update_positions();
    let mut validation = Validate {
        names: crate::scope::resolve(&ast, 0x474f544f),
        ..Validate::default()
    };
    validation.block(ast.nodes(), None, HashSet::new(), None, false)?;
    validation.finish()?;
    if validation.labels.is_empty() && validation.jumps.is_empty() {
        return Ok(block);
    }
    let original = ast.to_string();
    let mut prefix = "__luaris_jump_".to_owned();
    while original.contains(&prefix) {
        prefix.push('_');
    }
    let signal = format!("{prefix}state");
    let mut emit = Emit {
        validation: &validation,
        signal: signal.clone(),
        prefix,
        serial: 0,
    };
    let mut body = ast.nodes().clone();
    let mut header = String::new();
    if body.stmts().next().is_some_and(attribute) {
        let mut stmts = body.stmts_with_semicolon().cloned().collect::<Vec<_>>();
        header.push_str(&stmts.remove(0).0.to_string());
        header.push('\n');
        body = body.with_stmts(stmts);
    }
    let output = format!(
        "{header}local {signal}=0\n{}",
        emit.block(&body, None, false)?
    );
    if output.len() > original.len().saturating_mul(32).saturating_add(65536) {
        return Err(GotoError("goto lowering expansion budget exceeded".into()));
    }
    emit.parsed(&output)
}

pub fn lower(ast: Ast) -> Result<Ast, GotoError> {
    struct Functions {
        error: Option<GotoError>,
    }
    impl VisitorMut for Functions {
        fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
            if self.error.is_some() {
                return body;
            }
            match one(body.block().clone()) {
                Ok(block) => body.with_block(block),
                Err(error) => {
                    self.error = Some(error);
                    body
                }
            }
        }
    }
    let mut visitor = Functions { error: None };
    let ast = visitor.visit_ast(ast);
    if let Some(error) = visitor.error {
        return Err(error);
    }
    let block = one(ast.nodes().clone())?;
    Ok(ast.with_nodes(block).update_positions())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    fn execute(source: &str, expected: &str) {
        let lowered = lower(parse(source).unwrap()).unwrap().to_string();
        let path = std::env::temp_dir().join(format!(
            "luaris-goto-{}-{}.lua",
            std::process::id(),
            expected
        ));
        std::fs::write(&path, &lowered).unwrap();
        let run = Command::new("luau.exe").arg(&path).output().unwrap();
        assert!(
            run.status.success(),
            "{}\n{lowered}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), expected);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn back_edges_preserve_prior_cells_and_refresh_later_cells() {
        execute(
            r#"
            local i=0 local stable=0 local closures={}
            ::again::
            stable=stable+1
            local cell=stable
            closures[#closures+1]=function() cell=cell+10 return cell end
            i=i+1 if i<3 then goto again end
            assert(stable==3 and closures[1]()==11 and closures[2]()==12 and closures[3]()==13)
            local n=0
            ::before:: local keep=4
            ::after:: n=n+1 keep=keep+1 if n<3 then goto after end
            assert(keep==7)
            print('cells')
        "#,
            "cells",
        );
    }
    #[test]
    fn jumps_leave_nested_loops_and_resolve_nearest_labels() {
        execute(
            r#"
            local trace=''
            ::outer::
            for i=1,3 do
                while true do
                    repeat trace=trace..i goto done until false
                end
            end
            error('unreachable')
            ::done::
            do goto near ::near:: trace=trace..'n' end
            goto finish
            do ::near:: error('wrong scope') end
            ::finish::
            assert(trace=='1n') print('loops')
        "#,
            "loops",
        );
    }
    #[test]
    fn repeat_continue_keeps_condition_bindings_and_evaluates_once() {
        execute(
            r#"
            local n=0 local checks=0
            ::start::
            repeat
                n=n+1 local done=n>=3
                if n==2 then local done=false do continue end end
                if n<3 then continue end
            until (function() local dummy=0 checks=checks+1 return done end)()
            assert(n==3 and checks==3)
            repeat n=n+1 if n<5 then continue end local unused=1 until n>=5
            assert(n==5)
            print('repeat')
        "#,
            "repeat",
        );
    }
    #[test]
    fn trailing_labels_escape_locals_and_control_flow_preserves_returns() {
        execute(
            r#"
            local function f(...)
                do goto done local impossible=error('bad') ::done:: end
                for i=1,5 do
                    if i==1 then continue end
                    if i==2 then break end
                    error('bad loop')
                end
                goto result ::result:: return ...
            end
            local function pack(...) return {n=select('#',...),...} end
            local t=pack(f(1,nil,3,nil)) assert(t.n==4 and t[1]==1 and t[2]==nil and t[3]==3 and t[4]==nil)
            local function co()
                ::before:: local x=coroutine.yield('yield')
                goto after ::after:: return x
            end
            local thread=coroutine.create(co)
            local ok,x=coroutine.resume(thread) assert(ok and x=='yield')
            ok,x=coroutine.resume(thread,42) assert(ok and x==42)
            print('returns')
        "#,
            "returns",
        );
    }
    #[test]
    fn invalid_jumps_are_diagnostics() {
        for (source, reason) in [
            ("goto missing", "no visible label"),
            ("goto x local v=1 ::x:: return v", "enters the scope"),
            ("::x:: ::x::", "duplicate label"),
            ("goto x do ::x:: end", "no visible label"),
            ("::x:: local function f() goto x end", "no visible label"),
            (
                "repeat goto x local v=1 ::x:: until v==1",
                "enters the scope",
            ),
            ("::start:: repeat continue local v=1 until v==1", "parse"),
            (
                "::start:: repeat if true then continue end local v=1 until v==1",
                "continue enters",
            ),
        ] {
            let result = parse(source)
                .map_err(|_| "parse".to_owned())
                .and_then(|a| lower(a).map(|_| ()).map_err(|e| e.to_string()));
            let error = result.expect_err(source);
            assert!(error.contains(reason), "{source}: {error}");
        }
    }
}
