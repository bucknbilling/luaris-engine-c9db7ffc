//! Statement-position inlining with hygienic locals, live captures, exact
//! argument/return adjustment, varargs and structured early-return propagation.
use full_moon::ast::{
    Ast, Block, Call, Expression, Field, FunctionArgs, FunctionBody, FunctionCall, LastStmt,
    Parameter, Prefix, Stmt, Suffix, Var,
};
use full_moon::node::Node;
use full_moon::visitors::{Visit, VisitMut, Visitor, VisitorMut};
use std::collections::{BTreeMap, HashMap, HashSet};
const SALT: u64 = 0x494E_4C42_4C4B;
#[derive(Clone)]
struct Candidate {
    params: Vec<String>,
    variadic: bool,
    body: Block,
}
fn function_value(expression: &Expression) -> Option<&FunctionBody> {
    match expression {
        Expression::Function(function) => Some(function.body()),
        Expression::Parentheses { expression, .. }
        | Expression::TypeAssertion { expression, .. } => function_value(expression),
        _ => None,
    }
}
fn body_candidate(body: &FunctionBody) -> Option<Candidate> {
    let first = body.block().stmts().next()?;
    if !super::inline::requests_inline(first) || !super::inline::allows_inline_attributes(first) {
        return None;
    }
    let mut params = Vec::new();
    let mut variadic = false;
    for parameter in body.parameters().iter() {
        match parameter {
            Parameter::Name(name) => params.push(name.token().to_string()),
            Parameter::Ellipsis(_) => variadic = true,
            _ => return None,
        }
    }
    Some(Candidate {
        params,
        variadic,
        body: body.block().clone().with_stmts(
            body.block()
                .stmts_with_semicolon()
                .skip(1)
                .cloned()
                .collect(),
        ),
    })
}
fn declaration(s: &Stmt) -> Option<(&full_moon::tokenizer::TokenReference, &FunctionBody)> {
    match s {
        Stmt::LocalFunction(f) => Some((f.name(), f.body())),
        Stmt::ConstFunction(f) => Some((f.name(), f.body())),
        Stmt::LocalAssignment(a) if a.names().len() == 1 && a.expressions().len() == 1 => Some((
            a.names().iter().next()?,
            function_value(a.expressions().iter().next()?)?,
        )),
        Stmt::ConstAssignment(a) if a.names().len() == 1 && a.expressions().len() == 1 => Some((
            a.names().iter().next()?,
            function_value(a.expressions().iter().next()?)?,
        )),
        _ => None,
    }
}
fn local_names(block: &Block) -> HashSet<String> {
    #[derive(Default)]
    struct Locals {
        depth: usize,
        names: HashSet<String>,
    }
    impl Visitor for Locals {
        fn visit_function_body(&mut self, _: &FunctionBody) {
            self.depth += 1;
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            self.depth -= 1;
        }
        fn visit_local_assignment(&mut self, a: &full_moon::ast::LocalAssignment) {
            if self.depth == 0 {
                self.names
                    .extend(a.names().iter().map(|n| n.token().to_string()));
            }
        }
        fn visit_local_function(&mut self, f: &full_moon::ast::LocalFunction) {
            if self.depth == 0 {
                self.names.insert(f.name().token().to_string());
            }
        }
        fn visit_const_assignment(&mut self, a: &full_moon::ast::luau::ConstAssignment) {
            if self.depth == 0 {
                self.names.extend(a.names().iter().map(|n| n.token().to_string()));
            }
        }
        fn visit_const_function(&mut self, f: &full_moon::ast::luau::ConstFunction) {
            if self.depth == 0 {
                self.names.insert(f.name().token().to_string());
            }
        }
        fn visit_numeric_for(&mut self, f: &full_moon::ast::NumericFor) {
            if self.depth == 0 {
                self.names.insert(f.index_variable().token().to_string());
            }
        }
        fn visit_generic_for(&mut self, f: &full_moon::ast::GenericFor) {
            if self.depth == 0 {
                self.names
                    .extend(f.names().iter().map(|n| n.token().to_string()));
            }
        }
    }
    let mut locals = Locals::default();
    block.visit(&mut locals);
    locals.names
}
fn bare_local(e: &Expression, names: &HashSet<String>) -> bool {
    match e {
        Expression::Var(Var::Name(n)) => names.contains(&n.token().to_string()),
        Expression::Parentheses { expression, .. } => bare_local(expression, names),
        _ => false,
    }
}
fn target(call: &FunctionCall) -> Option<(String, String)> {
    let Prefix::Name(name) = call.prefix() else {
        return None;
    };
    let suffixes = call
        .suffixes()
        .filter(|suffix| !matches!(suffix, Suffix::TypeInstantiation(_)))
        .collect::<Vec<_>>();
    let [Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))] =
        suffixes.as_slice()
    else {
        return None;
    };
    Some((name.token().to_string(), arguments.to_string()))
}
fn loop_stmt(stmt: &Stmt) -> bool {
    matches!(
        stmt,
        Stmt::NumericFor(_) | Stmt::GenericFor(_) | Stmt::While(_) | Stmt::Repeat(_)
    )
}
struct Returns<'a> {
    depth: usize,
    done: &'a str,
    values: &'a [String],
    packed: bool,
    pack: &'a str,
    varargs: Option<String>,
}
impl VisitorMut for Returns<'_> {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        self.depth += 1;
        body
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.depth -= 1;
        body
    }
    fn visit_expression(&mut self, e: Expression) -> Expression {
        if self.depth == 0 && matches!(&e,Expression::Symbol(t) if t.token().to_string()=="...") {
            if let Some(source) = &self.varargs {
                let (l, t) = crate::util::source_trivia(&e);
                return crate::util::graft_parsed_trivia(
                    crate::util::parse_expr(source).unwrap(),
                    l,
                    t,
                );
            }
        }
        e
    }
    fn visit_block_end(&mut self, block: Block) -> Block {
        if self.depth != 0 {
            return block;
        }
        let mut stmts = Vec::new();
        for (stmt, semi) in block.stmts_with_semicolon() {
            stmts.push((stmt.clone(), semi.clone()));
            if loop_stmt(stmt) {
                stmts.push((
                    crate::util::parse_stmt(&format!("if {} then break end\n", self.done)).unwrap(),
                    None,
                ));
            }
        }
        let mut last = block.last_stmt_with_semicolon().cloned();
        if let Some((LastStmt::Return(ret), _)) = &last {
            let values = ret.returns().to_string();
            let assignment = if self.packed {
                format!("{}={}({values})\n", self.values[0], self.pack)
            } else if ret.returns().is_empty() {
                format!("{}=nil\n", self.values.join(","))
            } else {
                format!("{}={values}\n", self.values.join(","))
            };
            stmts.push((crate::util::parse_stmt(&assignment).unwrap(), None));
            stmts.push((
                crate::util::parse_stmt(&format!("{}=true\n", self.done)).unwrap(),
                None,
            ));
            last = Some((
                LastStmt::Break(full_moon::tokenizer::TokenReference::symbol("break\n").unwrap()),
                None,
            ));
        }
        block.with_stmts(stmts).with_last_stmt(last)
    }
}
struct Inliner {
    candidates: BTreeMap<String, Candidate>,
    names: crate::namegen::NameGen,
    pack: String,
    unpack: String,
    expanded: usize,
    used: bool,
    uses_pack: bool,
    locals: Vec<HashSet<String>>,
    lua51: bool,
    active: HashSet<String>,
}
struct RepeatCondition<'a> {
    prefix: &'a str,
    loops: usize,
    functions: usize,
}
impl VisitorMut for RepeatCondition<'_> {
    fn visit_function_body(&mut self, b: FunctionBody) -> FunctionBody {
        self.functions += 1;
        b
    }
    fn visit_function_body_end(&mut self, b: FunctionBody) -> FunctionBody {
        self.functions -= 1;
        b
    }
    fn visit_numeric_for(&mut self, b: full_moon::ast::NumericFor) -> full_moon::ast::NumericFor {
        self.loops += 1;
        b
    }
    fn visit_numeric_for_end(
        &mut self,
        b: full_moon::ast::NumericFor,
    ) -> full_moon::ast::NumericFor {
        self.loops -= 1;
        b
    }
    fn visit_generic_for(&mut self, b: full_moon::ast::GenericFor) -> full_moon::ast::GenericFor {
        self.loops += 1;
        b
    }
    fn visit_generic_for_end(
        &mut self,
        b: full_moon::ast::GenericFor,
    ) -> full_moon::ast::GenericFor {
        self.loops -= 1;
        b
    }
    fn visit_while(&mut self, b: full_moon::ast::While) -> full_moon::ast::While {
        self.loops += 1;
        b
    }
    fn visit_while_end(&mut self, b: full_moon::ast::While) -> full_moon::ast::While {
        self.loops -= 1;
        b
    }
    fn visit_repeat(&mut self, b: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.loops += 1;
        b
    }
    fn visit_repeat_end(&mut self, b: full_moon::ast::Repeat) -> full_moon::ast::Repeat {
        self.loops -= 1;
        b
    }
    fn visit_block_end(&mut self, b: Block) -> Block {
        if self.loops == 0
            && self.functions == 0
            && matches!(b.last_stmt(), Some(LastStmt::Continue(_)))
        {
            let mut statements = b.stmts_with_semicolon().cloned().collect::<Vec<_>>();
            statements.extend(
                luaris_ast::parse(self.prefix)
                    .unwrap()
                    .nodes()
                    .stmts_with_semicolon()
                    .cloned(),
            );
            b.with_stmts(statements)
        } else {
            b
        }
    }
}
impl Inliner {
    fn attempt(&mut self, stmt: &Stmt) -> Option<String> {
        let saved = (self.expanded, self.used, self.uses_pack);
        let result = self
            .assignment(stmt)
            .or_else(|| self.general_statement(stmt));
        let additional = result
            .as_ref()
            .map(|s| s.len().saturating_sub(stmt.to_string().len()))
            .unwrap_or(0);
        let charged = self.expanded.saturating_sub(saved.0).max(additional);
        if result.as_ref().is_none_or(|s| s.len() > 262144) || saved.0 + charged > 262144 {
            (self.expanded, self.used, self.uses_pack) = saved;
            None
        } else {
            self.expanded = saved.0 + charged;
            result
        }
    }
    fn args(&mut self, args: &FunctionArgs, prefix: &mut String) -> String {
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                self.expressions(arguments.iter(), prefix)
            }
            FunctionArgs::String(s) => s.to_string(),
            FunctionArgs::TableConstructor(t) => {
                self.expression(&Expression::TableConstructor(t.clone()), false, prefix)
            }
            _ => unreachable!("unknown call arguments"),
        }
    }
    fn chain(&mut self, start: &Prefix, suffixes: &[&Suffix], prefix: &mut String) -> String {
        let mut anonymous = match start {
            Prefix::Expression(expression)
                if matches!(
                    suffixes
                        .iter()
                        .find(|s| !matches!(s, Suffix::TypeInstantiation(_))),
                    Some(Suffix::Call(Call::AnonymousCall(_)))
                ) =>
            {
                function_value(expression).and_then(body_candidate)
            }
            _ => None,
        };
        let mut value = match start {
            Prefix::Name(n) => n.to_string(),
            Prefix::Expression(e) => self.expression(e, false, prefix),
            _ => unreachable!("unknown call prefix"),
        };
        for (index, suffix) in suffixes.iter().enumerate() {
            match suffix {
                // Explicit generic arguments have no runtime evaluation.
                Suffix::TypeInstantiation(_) => {}
                Suffix::Index(full_moon::ast::Index::Brackets { expression, .. }) => {
                    let object = self.save(&value, prefix);
                    let key = self.expression(expression, false, prefix);
                    value = format!("{object}[{key}]");
                }
                Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                    value = format!("({value}).{}", name.token());
                }
                Suffix::Call(Call::AnonymousCall(args)) => {
                    if let Some(candidate) = anonymous.take() {
                        let id = self.names.fresh();
                        self.candidates.insert(id.clone(), candidate);
                        let args = self.args(args, prefix);
                        let all = index + 1 == suffixes.len();
                        let expanded = self.transplant(&id, &args, 1, all);
                        self.candidates.remove(&id);
                        if let Some((source, values)) = expanded {
                            prefix.push_str(&source);
                            value = if all {
                                format!("{}({},1,{}.n)", self.unpack, values[0], values[0])
                            } else {
                                values[0].clone()
                            };
                        } else {
                            value = format!("({value})({args})");
                        }
                        continue;
                    }
                    let callee = self.save(&value, prefix);
                    let args = self.args(args, prefix);
                    value = format!("{callee}({args})");
                }
                Suffix::Call(Call::MethodCall(method)) => {
                    let object = self.save(&value, prefix);
                    // Lua 5.1 resolves SELF before the arguments. Luau's
                    // NAMECALL occurs after argument evaluation instead.
                    let callee = if self.lua51 {
                        Some(self.save(&format!("{object}.{}", method.name().token()), prefix))
                    } else {
                        None
                    };
                    let args = self.args(method.args(), prefix);
                    value = if let Some(callee) = callee {
                        format!(
                            "{callee}({object}{}{args})",
                            if args.is_empty() { "" } else { "," }
                        )
                    } else {
                        format!("{object}:{}({args})", method.name().token())
                    };
                }
                _ => unreachable!("unknown call suffix"),
            }
        }
        value
    }
    fn save(&mut self, source: &str, prefix: &mut String) -> String {
        let name = self.names.fresh();
        prefix.push_str(&format!("local {name}=({source})\n"));
        name
    }
    fn expressions<'a>(
        &mut self,
        items: impl Iterator<Item = &'a Expression>,
        prefix: &mut String,
    ) -> String {
        let items = items.collect::<Vec<_>>();
        let mut values = Vec::new();
        for (index, e) in items.iter().enumerate() {
            let all = index + 1 == items.len();
            let value = self.expression(e, all, prefix);
            values.push(if all {
                value
            } else {
                self.save(&value, prefix)
            });
        }
        values.join(",")
    }
    fn expression(&mut self, e: &Expression, all: bool, prefix: &mut String) -> String {
        match e {
            Expression::Parentheses { expression, .. } => {
                format!("({})", self.expression(expression, false, prefix))
            }
            Expression::UnaryOperator { unop, expression } => {
                format!("({}({}))", unop, self.expression(expression, false, prefix))
            }
            Expression::BinaryOperator { lhs, binop, rhs } => {
                let op = binop.tokens().next().unwrap().token().to_string();
                let op = op.trim();
                let deferred = !matches!(op, "and" | "or" | "..")
                    && bare_local(lhs, self.locals.last().unwrap());
                let lhs = self.expression(lhs, false, prefix);
                // Lua's register compilers use a direct local operand at the
                // arithmetic instruction, after RHS calls. Upvalue/global and
                // indexed reads are evaluated before those calls instead.
                let left = if deferred {
                    lhs
                } else {
                    self.save(&lhs, prefix)
                };
                if matches!(op, "and" | "or") {
                    let mut guarded = String::new();
                    let right = self.expression(rhs, false, &mut guarded);
                    prefix.push_str(&format!(
                        "if {}{left} then\n{guarded}{left}=({right})\nend\n",
                        if op == "or" { "not " } else { "" }
                    ));
                    left
                } else {
                    let right = self.expression(rhs, false, prefix);
                    format!("({left} {op} ({right}))")
                }
            }
            Expression::FunctionCall(call) => {
                let Some((id, _)) = target(call) else {
                    return self.chain(call.prefix(), &call.suffixes().collect::<Vec<_>>(), prefix);
                };
                let Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses {
                    arguments, ..
                })) = call
                    .suffixes()
                    .find(|suffix| !matches!(suffix, Suffix::TypeInstantiation(_)))
                    .unwrap()
                else {
                    unreachable!()
                };
                let candidate = self.candidates.contains_key(&id);
                // Lua reads the callee before arguments can mutate its binding.
                let callee = if candidate {
                    id.clone()
                } else {
                    self.save(&id, prefix)
                };
                let args = self.expressions(arguments.iter(), prefix);
                if candidate {
                    if let Some((source, values)) = self.transplant(&id, &args, 1, all) {
                        prefix.push_str(&source);
                        return if all {
                            format!("{}({},1,{}.n)", self.unpack, values[0], values[0])
                        } else {
                            values[0].clone()
                        };
                    }
                }
                format!("{callee}({args})")
            }
            Expression::Var(Var::Expression(v)) => {
                self.chain(v.prefix(), &v.suffixes().collect::<Vec<_>>(), prefix)
            }
            Expression::TypeAssertion { expression, .. } => {
                format!("({})", self.expression(expression, false, prefix))
            }
            Expression::IfExpression(branch) => {
                let result = self.names.fresh();
                prefix.push_str(&format!("local {result}\n"));
                let mut arms = vec![(branch.condition(), branch.if_expression())];
                if let Some(rest) = branch.else_if_expressions() {
                    arms.extend(rest.iter().map(|a| (a.condition(), a.expression())));
                }
                for (condition, value) in &arms {
                    let condition = self.expression(condition, false, prefix);
                    prefix.push_str(&format!("if {condition} then\n"));
                    let value = self.expression(value, false, prefix);
                    prefix.push_str(&format!("{result}=({value})\nelse\n"));
                }
                let value = self.expression(branch.else_expression(), false, prefix);
                prefix.push_str(&format!(
                    "{result}=({value})\n{}",
                    "end\n".repeat(arms.len())
                ));
                result
            }
            Expression::TableConstructor(table) => {
                let fields = table.fields().iter().collect::<Vec<_>>();
                let mut rendered = Vec::new();
                for (i, field) in fields.iter().enumerate() {
                    match field {
                        Field::ExpressionKey { key, value, .. } => {
                            let key = self.expression(key, false, prefix);
                            let key = self.save(&key, prefix);
                            let value = self.expression(value, false, prefix);
                            let value = self.save(&value, prefix);
                            rendered.push(format!("[{key}]={value}"));
                        }
                        Field::NameKey { key, value, .. } => {
                            let value = self.expression(value, false, prefix);
                            let value = self.save(&value, prefix);
                            rendered.push(format!("{}={value}", key.token()));
                        }
                        Field::NoKey(value) => {
                            let all = i + 1 == fields.len();
                            let value = self.expression(value, all, prefix);
                            rendered.push(if all {
                                value
                            } else {
                                self.save(&value, prefix)
                            });
                        }
                        _ => return e.to_string(),
                    }
                }
                format!("{{{}}}", rendered.join(","))
            }
            _ => e.to_string(),
        }
    }
    fn general_statement(&mut self, stmt: &Stmt) -> Option<String> {
        let before = self.expanded;
        let mut source = String::new();
        match stmt {
            Stmt::LocalAssignment(a) => {
                let values = self.expressions(a.expressions().iter(), &mut source);
                if values.is_empty() {
                    return None;
                }
                source = format!(
                    "local {}\ndo\n{source}{}={values}\nend\n",
                    a.names(),
                    a.names()
                );
            }
            Stmt::ConstAssignment(a) => {
                let values = self.expressions(a.expressions().iter(), &mut source);
                if values.is_empty() {
                    return None;
                }
                // Generated temporaries use locals; the source const binding
                // remains immutable to all original references.
                source = format!("local {}\ndo\n{source}{}={values}\nend\n", a.names(), a.names());
            }
            Stmt::Assignment(a) => {
                let mut addresses = Vec::new();
                for v in a.variables().iter() {
                    if let Var::Expression(v) = v {
                        let mut suffixes = v.suffixes().cloned().collect::<Vec<_>>();
                        let last = suffixes.pop()?;
                        let receiver = full_moon::ast::VarExpression::new(v.prefix().clone())
                            .with_suffixes(suffixes);
                        let receiver = self.expression(
                            &Expression::Var(Var::Expression(Box::new(receiver))),
                            false,
                            &mut source,
                        );
                        let object = self.save(&receiver, &mut source);
                        let key = match last {
                            Suffix::Index(full_moon::ast::Index::Brackets {
                                expression, ..
                            }) => {
                                let key = self.expression(&expression, false, &mut source);
                                self.save(&key, &mut source)
                            }
                            Suffix::Index(full_moon::ast::Index::Dot { name, .. }) => {
                                format!("\"{}\"", name.token())
                            }
                            _ => return None,
                        };
                        addresses.push(format!("{object}[{key}]"));
                    } else {
                        addresses.push(v.to_string());
                    }
                }
                let values = self.expressions(a.expressions().iter(), &mut source);
                let temporaries = addresses
                    .iter()
                    .map(|_| self.names.fresh())
                    .collect::<Vec<_>>();
                source.push_str(&format!("local {}={values}\n", temporaries.join(",")));
                // Keep a parallel assignment so native Lua/Luau retain their
                // own assignment commit order, including aliased addresses.
                source.push_str(&format!(
                    "{}={}\n",
                    addresses.join(","),
                    temporaries.join(",")
                ));
                source = format!("do\n{source}end\n");
            }
            Stmt::FunctionCall(call) => {
                let value =
                    self.expression(&Expression::FunctionCall(call.clone()), false, &mut source);
                let _ = self.save(&value, &mut source);
                source = format!("do\n{source}end\n");
            }
            Stmt::If(branch) => {
                let mut arms = vec![(branch.condition(), branch.block())];
                if let Some(rest) = branch.else_if() {
                    arms.extend(rest.iter().map(|a| (a.condition(), a.block())));
                }
                for (condition, block) in &arms {
                    let condition = self.expression(condition, false, &mut source);
                    source.push_str(&format!("if {condition} then\n{block}\nelse\n"));
                }
                if let Some(block) = branch.else_block() {
                    source.push_str(&block.to_string());
                }
                source.push_str(&format!("\n{}", "end\n".repeat(arms.len())));
                source = format!("do\n{source}end\n");
            }
            Stmt::While(w) => {
                let condition = self.expression(w.condition(), false, &mut source);
                source = format!(
                    "while true do\n{source}if not ({condition}) then break end\n{}\nend\n",
                    w.block()
                );
            }
            Stmt::Repeat(r) => {
                let condition = self.expression(r.until(), false, &mut source);
                if self.expanded == before {
                    return None;
                }
                let result = self.names.fresh();
                source.push_str(&format!("{result}=({condition})\n"));
                let mut body = r.block().clone().visit_mut(&mut RepeatCondition {
                    prefix: &source,
                    loops: 0,
                    functions: 0,
                });
                // A repeat-local remains visible to the condition. Continue
                // evaluates the same condition at its original lexical site;
                // break and return never evaluate it.
                if body.last_stmt().is_none() {
                    let mut stmts = body.stmts_with_semicolon().cloned().collect::<Vec<_>>();
                    stmts.extend(
                        luaris_ast::parse(&source)
                            .unwrap()
                            .nodes()
                            .stmts_with_semicolon()
                            .cloned(),
                    );
                    body = body.with_stmts(stmts);
                }
                source = format!("repeat\nlocal {result}\n{body}\nuntil {result}\n");
            }
            Stmt::NumericFor(n) => {
                let mut bounds = vec![n.start(), n.end()];
                if let Some(step) = n.step() {
                    bounds.push(step);
                }
                let values = self.expressions(bounds.into_iter(), &mut source);
                source = format!(
                    "do\n{source}for {}={values} do\n{}\nend\nend\n",
                    n.index_variable(),
                    n.block()
                );
            }
            Stmt::GenericFor(g) => {
                let values = self.expressions(g.expressions().iter(), &mut source);
                source = format!(
                    "do\n{source}for {} in {values} do\n{}\nend\nend\n",
                    g.names(),
                    g.block()
                );
            }
            _ => return None,
        }
        (self.expanded > before).then_some(source)
    }
    fn transplant(
        &mut self,
        id: &str,
        args: &str,
        count: usize,
        all: bool,
    ) -> Option<(String, Vec<String>)> {
        let candidate = self.candidates.get(id)?.clone();
        let cost = candidate.body.to_string().len() + args.len();
        if cost > 65536 || self.expanded + cost > 262144 {
            return None;
        }
        if !self.active.insert(id.to_owned()) {
            return None;
        }
        let previous_expanded = self.expanded;
        self.expanded += cost;
        self.used = true;
        let previous_pack = self.uses_pack;
        let values = (0..count.max(1))
            .map(|_| self.names.fresh())
            .collect::<Vec<_>>();
        let done = self.names.fresh();
        let mut source = format!("local {}\ndo\nlocal {done}=false\n", values.join(","));
        let varargs = if candidate.variadic {
            self.uses_pack = true;
            let packed = self.names.fresh();
            source.push_str(&format!("local {packed}={}({args})\n", self.pack));
            if !candidate.params.is_empty() {
                source.push_str(&format!(
                    "local {}={}({packed},1,{})\n",
                    candidate.params.join(","),
                    self.unpack,
                    candidate.params.len()
                ));
            }
            Some(format!(
                "{}({packed},{},{packed}.n)",
                self.unpack,
                candidate.params.len() + 1
            ))
        } else {
            if !candidate.params.is_empty() {
                source.push_str(&format!(
                    "local {}={}\n",
                    candidate.params.join(","),
                    if args.trim().is_empty() { "nil" } else { args }
                ));
            } else if !args.trim().is_empty() {
                let discard = self.names.fresh();
                source.push_str(&format!("local {discard}={args}\n"));
            }
            None
        };
        self.uses_pack |= all;
        if all {
            source.push_str(&format!("{}={}()\n", values[0], self.pack));
        }
        // Resolve nested inline calls before transplanting this body. A single
        // outer AST walk does not revisit statements inserted at block end.
        let mut locals = local_names(&candidate.body);
        locals.extend(candidate.params.iter().cloned());
        self.locals.push(locals);
        let body = candidate.body.visit_mut(self);
        self.locals.pop();
        self.active.remove(id);
        let body = body.visit_mut(&mut Returns {
            depth: 0,
            done: &done,
            values: &values,
            packed: all,
            pack: &self.pack,
            varargs,
        });
        source.push_str(&format!("repeat\n{body}\nuntil true\nend\n"));
        let charged = source.len().max(cost);
        if charged > 65536 || self.expanded - cost + charged > 262144 {
            self.expanded = previous_expanded;
            self.used = self.expanded != 0;
            self.uses_pack = previous_pack;
            return None;
        }
        self.expanded = self.expanded - cost + charged;
        Some((source, values))
    }
    fn assignment(&mut self, stmt: &Stmt) -> Option<String> {
        let (call, lhs, local, count) = match stmt {
            Stmt::LocalAssignment(a) if a.expressions().len() == 1 => {
                let Expression::FunctionCall(call) = a.expressions().iter().next()? else {
                    return None;
                };
                (call, a.names().to_string(), true, a.names().len())
            }
            Stmt::ConstAssignment(a) if a.expressions().len() == 1 => {
                let Expression::FunctionCall(call) = a.expressions().iter().next()? else {
                    return None;
                };
                (call, a.names().to_string(), true, a.names().len())
            }
            Stmt::Assignment(a)
                if a.expressions().len() == 1
                    && a.variables().iter().all(|v| matches!(v, Var::Name(_))) =>
            {
                let Expression::FunctionCall(call) = a.expressions().iter().next()? else {
                    return None;
                };
                (call, a.variables().to_string(), false, a.variables().len())
            }
            Stmt::FunctionCall(call) => (call, String::new(), false, 0),
            _ => return None,
        };
        let (id, args) = target(call)?;
        let (mut source, values) = self.transplant(&id, &args, count, false)?;
        if count > 0 {
            source.push_str(&format!("{lhs}={}\n", values.join(",")));
        }
        Some(format!(
            "{}do\n{source}end\n",
            if local {
                format!("local {lhs}\n")
            } else {
                String::new()
            }
        ))
    }
}
impl VisitorMut for Inliner {
    fn visit_function_body(&mut self, body: FunctionBody) -> FunctionBody {
        let mut names = local_names(body.block());
        names.extend(body.parameters().iter().filter_map(|p| {
            if let Parameter::Name(n) = p {
                Some(n.token().to_string())
            } else {
                None
            }
        }));
        self.locals.push(names);
        body
    }
    fn visit_function_body_end(&mut self, body: FunctionBody) -> FunctionBody {
        self.locals.pop();
        body
    }
    fn visit_block_end(&mut self, block: Block) -> Block {
        let mut statements = Vec::new();
        for (stmt, semi) in block.stmts_with_semicolon() {
            if let Some(source) = self.attempt(stmt) {
                let ast =
                    luaris_ast::parse(&source).expect("inline statement expansion must parse");
                statements.extend(ast.nodes().stmts_with_semicolon().cloned());
            } else {
                statements.push((stmt.clone(), semi.clone()));
            }
        }
        let mut last = block.last_stmt_with_semicolon().cloned();
        if let Some((LastStmt::Return(ret), _)) = &last {
            let before = self.expanded;
            let mut source = String::new();
            let values = self.expressions(ret.returns().iter(), &mut source);
            if self.expanded > before {
                let ast = luaris_ast::parse(&format!("{source}return {values}\n"))
                    .expect("inline return expression must parse");
                statements.extend(ast.nodes().stmts_with_semicolon().cloned());
                last = ast.nodes().last_stmt_with_semicolon().cloned();
                return block.with_stmts(statements).with_last_stmt(last);
            }
            if ret.returns().len() == 1 {
                if let Expression::FunctionCall(call) = ret.returns().iter().next().unwrap() {
                    if let Some((id, args)) = target(call) {
                        if let Some((source, values)) = self.transplant(&id, &args, 1, true) {
                            let ast = luaris_ast::parse(&format!(
                                "{source}return {}({},1,{}.n)\n",
                                self.unpack, values[0], values[0]
                            ))
                            .unwrap();
                            statements.extend(ast.nodes().stmts_with_semicolon().cloned());
                            last = ast.nodes().last_stmt_with_semicolon().cloned();
                        }
                    }
                }
            }
        }
        block.with_stmts(statements).with_last_stmt(last)
    }
}
pub(super) fn rewrite(ast: Ast, lua51: bool) -> Ast {
    if !crate::scope::all_identifier_texts(&ast).contains("INLINE") {
        return ast;
    }
    let original = ast.clone();
    // Unique lexical names prevent both transplanted parameter capture and
    // call-site shadows from changing which enclosing mutable local is used.
    let ast = luaris_ast::parse(&luaris_ast::print(&super::inline::normalize_calls(ast))).unwrap();
    let renamed = crate::scope::rewrite_offsets(ast.clone(), &crate::scope::resolve(&ast, SALT));
    let ast = luaris_ast::parse(&luaris_ast::print(&renamed)).unwrap();
    let ast = resolve_immutable_aliases(ast);
    let bindings =
        crate::scope::resolve_with_generator(&ast, SALT, crate::namegen::NameGenerator::Number);
    let mutable = super::inline::mutable_bindings(&ast, &bindings);
    struct Collect<'a> {
        bindings: &'a HashMap<usize, String>,
        mutable: &'a HashSet<String>,
        found: BTreeMap<String, Candidate>,
    }
    impl Visitor for Collect<'_> {
        fn visit_stmt(&mut self, s: &Stmt) {
            let Some((name, body)) = declaration(s) else {
                return;
            };
            if !body
                .block()
                .stmts()
                .next()
                .is_some_and(super::inline::requests_inline)
            {
                return;
            }
            let Some(binding) = self.bindings.get(&super::inline::offset(name)) else {
                return;
            };
            if self.mutable.contains(binding) {
                return;
            }
            let name = name.token().to_string();
            if body.tokens().any(|t| t.token().to_string() == name) {
                return;
            }
            if !super::inline::allows_inline_attributes(body.block().stmts().next().unwrap()) {
                return;
            }
            let mut params = Vec::new();
            let mut variadic = false;
            for param in body.parameters().iter() {
                match param {
                    Parameter::Name(n) => params.push(n.token().to_string()),
                    Parameter::Ellipsis(_) => variadic = true,
                    _ => return,
                }
            }
            let stmts = body
                .block()
                .stmts_with_semicolon()
                .skip(1)
                .cloned()
                .collect();
            self.found.insert(
                name,
                Candidate {
                    params,
                    variadic,
                    body: body.block().clone().with_stmts(stmts),
                },
            );
        }
    }
    let mut collect = Collect {
        bindings: &bindings,
        mutable: &mutable,
        found: BTreeMap::new(),
    };
    collect.visit_ast(&ast);
    struct HasAnonymous(bool);
    impl Visitor for HasAnonymous {
        fn visit_function_call(&mut self, call: &FunctionCall) {
            if let Prefix::Expression(expression) = call.prefix() {
                self.0 |= function_value(expression)
                    .and_then(body_candidate)
                    .is_some();
            }
        }
    }
    let mut anonymous = HasAnonymous(false);
    anonymous.visit_ast(&ast);
    if collect.found.is_empty() && !anonymous.0 {
        return original;
    }
    let mut names =
        crate::namegen::NameGen::new(SALT ^ 0x41524753, crate::scope::all_identifier_texts(&ast));
    let pack = names.fresh();
    let unpack = names.fresh();
    let candidate_names = collect.found.keys().cloned().collect::<HashSet<_>>();
    let mut inliner = Inliner {
        candidates: collect.found,
        names,
        pack: pack.clone(),
        unpack: unpack.clone(),
        expanded: 0,
        used: false,
        uses_pack: false,
        active: HashSet::new(),
        locals: vec![local_names(ast.nodes())],
        lua51,
    };
    let mut ast = inliner.visit_ast(ast);
    if !inliner.used {
        return original;
    }
    // Count after transplantation, not by old token positions: generated nodes
    // have fresh positions and can contain copied nested function declarations.
    struct References<'a> {
        names: &'a HashSet<String>,
        uses: HashMap<String, usize>,
        defs: HashMap<String, usize>,
    }
    impl Visitor for References<'_> {
        fn visit_identifier(&mut self, t: &full_moon::tokenizer::Token) {
            let n = t.to_string();
            if self.names.contains(&n) {
                *self.uses.entry(n).or_default() += 1;
            }
        }
        fn visit_stmt(&mut self, s: &Stmt) {
            if let Some((name, _)) = declaration(s) {
                let n = name.token().to_string();
                if self.names.contains(&n) {
                    *self.defs.entry(n).or_default() += 1;
                }
            }
        }
    }
    struct DropDefs {
        names: HashSet<String>,
    }
    impl VisitorMut for DropDefs {
        fn visit_block(&mut self, b: Block) -> Block {
            let stmts = b
                .stmts_with_semicolon()
                .filter(|(s, _)| {
                    !declaration(s)
                        .is_some_and(|(n, _)| self.names.contains(&n.token().to_string()))
                })
                .cloned()
                .collect();
            b.with_stmts(stmts)
        }
    }
    let mut references = References {
        names: &candidate_names,
        uses: HashMap::new(),
        defs: HashMap::new(),
    };
    references.visit_ast(&ast);
    let remove = references
        .defs
        .iter()
        .filter(|(name, count)| references.uses.get(*name) == Some(count))
        .map(|(name, _)| name.clone())
        .collect();
    ast = DropDefs { names: remove }.visit_ast(ast);
    if inliner.uses_pack {
        let primitives=luaris_ast::parse(&format!("local {pack}=table.pack or function(...) return {{n=select('#',...),...}} end\nlocal {unpack}=table.unpack or unpack\n")).unwrap();
        let mut stmts = ast
            .nodes()
            .stmts_with_semicolon()
            .cloned()
            .collect::<Vec<_>>();
        let at = usize::from(
            stmts
                .first()
                .is_some_and(|(s, _)| super::is_attributes_call(s)),
        );
        stmts.splice(at..at, primitives.nodes().stmts_with_semicolon().cloned());
        let block = ast.nodes().clone().with_stmts(stmts);
        ast = ast.with_nodes(block);
    }
    luaris_ast::parse(&luaris_ast::print(&ast)).expect("inlined source must parse")
}

/// An immutable local alias to an immutable inline candidate is a statically
/// known call target. Unique lexical names let references cross nested scopes
/// without changing captured cells or an initializer's outer binding.
fn resolve_immutable_aliases(ast: Ast) -> Ast {
    fn local_read(expression: &Expression) -> Option<&full_moon::tokenizer::TokenReference> {
        match expression {
            Expression::Var(Var::Name(name)) => Some(name),
            Expression::Parentheses { expression, .. }
            | Expression::TypeAssertion { expression, .. } => local_read(expression),
            _ => None,
        }
    }
    let bindings = crate::scope::resolve(&ast, SALT ^ 0x414c494153);
    let mutable = super::inline::mutable_bindings(&ast, &bindings);
    struct Collect<'a> {
        bindings: &'a HashMap<usize, String>,
        mutable: &'a HashSet<String>,
        roots: HashSet<String>,
        aliases: Vec<(String, String)>,
    }
    impl Collect<'_> {
        fn immutable(&self, n: &full_moon::tokenizer::TokenReference) -> bool {
            self.bindings
                .get(&super::inline::offset(n))
                .is_some_and(|id| !self.mutable.contains(id))
        }
    }
    impl Visitor for Collect<'_> {
        fn visit_stmt(&mut self, stmt: &Stmt) {
            if let Some((name, body)) = declaration(stmt) {
                if self.immutable(name) && body_candidate(body).is_some() {
                    self.roots.insert(name.token().to_string());
                }
            }
            let assignment = match stmt {
                Stmt::LocalAssignment(a) => Some((a.names(), a.expressions())),
                Stmt::ConstAssignment(a) => Some((a.names(), a.expressions())),
                _ => None,
            };
            if let Some((names, expressions)) = assignment {
                if names.len() != 1 || expressions.len() != 1 {
                    return;
                }
                let name = names.iter().next().unwrap();
                if let Some(source) = local_read(expressions.iter().next().unwrap()) {
                    if self.immutable(name) && self.immutable(source) {
                        self.aliases
                            .push((name.token().to_string(), source.token().to_string()));
                    }
                }
            }
        }
    }
    let mut collect = Collect {
        bindings: &bindings,
        mutable: &mutable,
        roots: HashSet::new(),
        aliases: Vec::new(),
    };
    collect.visit_ast(&ast);
    let mut aliases = HashMap::new();
    // Declaration order is lexical; immutable aliases cannot reference a later
    // local declaration. A single pass also handles chains without quadratic work.
    for (name, source) in collect.aliases {
        if let Some(root) = aliases
            .get(&source)
            .cloned()
            .or_else(|| collect.roots.contains(&source).then_some(source))
        {
            aliases.insert(name, root);
        }
    }
    if aliases.is_empty() {
        return ast;
    }
    let mut renames = HashMap::new();
    crate::scope::for_each_token(&ast, |token| {
        if let Some(root) = aliases.get(&token.to_string()) {
            if bindings.contains_key(&token.start_position().bytes()) {
                renames.insert(token.start_position().bytes(), root.clone());
            }
        }
    });
    struct RemoveAliases(HashMap<String, String>);
    impl VisitorMut for RemoveAliases {
        fn visit_block(&mut self, block: Block) -> Block {
            let statements = block.stmts_with_semicolon().filter(|(s, _)| {
                let names = match s {
                    Stmt::LocalAssignment(a) => Some(a.names()),
                    Stmt::ConstAssignment(a) => Some(a.names()),
                    _ => None,
                };
                !names.is_some_and(|names| names.len() == 1 && self.0.contains_key(&names.iter().next().unwrap().token().to_string()))
            }).cloned().collect();
            block.with_stmts(statements)
        }
    }
    // Drop declarations before rewriting their names to avoid shadowing roots.
    let ast = RemoveAliases(aliases).visit_ast(ast);
    crate::scope::rewrite_offsets(ast, &renames).update_positions()
}

pub(super) fn remaining_warnings(ast: &Ast) -> Vec<String> {
    struct Remaining(Vec<String>);
    impl Visitor for Remaining {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            let Some(marker) = body.block().stmts().next() else {
                return;
            };
            if let Some(checked) = super::attributes::checked(marker, "INLINE") {
                if checked {
                    super::reject_macro("INLINE could not inline every use: remaining references, attribute boundaries or expansion limits require a callable. Use INLINE(false) to permit a retained callable.");
                }
                if self.0.len() >= 100 {
                    return;
                }
                self.0.push("INLINE retained a callable: remaining references, attribute boundaries or expansion limits prevent complete inlining".to_owned());
            }
        }
    }
    let mut remaining = Remaining(vec![]);
    remaining.visit_ast(ast);
    remaining.0
}
#[cfg(test)]
mod tests {
    use super::*;
    fn apply(source: &str) -> String {
        let s = source.to_owned();
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || luaris_ast::print(&rewrite(luaris_ast::parse(&s).unwrap(), false)))
            .unwrap()
            .join()
            .unwrap()
    }
    fn run(source: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "luaris-inline-{}-{:?}.luau",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&path, source).unwrap();
        let out = std::process::Command::new("luau.exe")
            .arg(&path)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(path);
        assert!(
            out.status.success(),
            "{}\n{source}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }
    fn differential(source: &str) {
        let out = apply(source);
        assert_ne!(out, source);
        assert_eq!(
            run(&out.replace("LUARIS_ATTRIBUTES(INLINE())", "")),
            run(&source.replace("LUARIS_ATTRIBUTES(INLINE())", "")),
            "{out}"
        );
    }
    #[test]
    fn type_assertions_keep_single_results() {
        differential("local function f() LUARIS_ATTRIBUTES(INLINE()) return 1,2,3 end local a,b,c=f() :: any print(a,b,c) print(f() :: any) local function g(...) print(select('#',...),...) end g(f() :: any)");
        differential("local function f() LUARIS_ATTRIBUTES(INLINE()) return 1 end local function multi() return 1,2,3 end local a,b,c=f(),multi() :: any print(a,b,c) print(f(),multi() :: any)");
    }
    #[test]
    fn generic_calls_compose_with_statement_inlining() {
        differential("local function identity<T>(x:T):T return x end local function f<T>(a:T) LUARIS_ATTRIBUTES(INLINE()) local x=a return x,nil,9 end local x,y,z=f<<number>>(identity<<number>>(7)) print(x,y,z)");
    }
    #[test]
    fn function_policy_compositions_inherit_the_caller_and_preserve_behavior() {
        for policy in [
            "OPTIMIZE(0)", "OPTIMIZE(3)", "UNSAFE_ENVIRONMENT", "STATIC_ENVIRONMENT", "NO_UPVALUES",
            "TRANSFORM()", "TRANSFORM(CONTROL_FLOW(false),EXTRACT(CONSTANTS,GLOBALS),REWRITE_NAMECALLS)",
            "VM(ONYX),PRESET(SECURE),ERROR_HANDLING(false),OPTIMIZE(2),UNSAFE_ENVIRONMENT,NO_UPVALUES,TRANSFORM(EXTRACT)",
        ] {
            let marker = format!("LUARIS_ATTRIBUTES(INLINE(),{policy})");
            let source = format!("local total=2 local function f(x,...) {marker} total=total+x return total,... end local a,b,c=f(3,nil,9) print(a,b,c,total)");
            let output = crate::macros::apply_macros_with_warnings(&source, &Default::default()).unwrap();
            // Deprecated spellings still inline; they only add their notice.
            assert!(output.warnings.iter().all(|w| w.contains(" is deprecated and will be removed")), "{policy}: {:?}", output.warnings);
            assert!(!output.source.contains("INLINE"), "{policy}: {}", output.source);
            assert_eq!(run(&output.source), run(&source.replace(&marker, "")), "{policy}");
        }
        let output = crate::macros::apply_macros(
            "local function f(x) LUARIS_ATTRIBUTES(INLINE(),OPTIMIZE(0)) return tostring(x)..tostring(x) end local function caller(x) LUARIS_ATTRIBUTES(OPTIMIZE(3)) return f(x) end print(caller(4))",
            &Default::default(),
        ).unwrap();
        assert!(output.contains("local tostring=tostring"), "{output}");
        assert_eq!(run(&output), "44");
    }
    #[test]
    fn unchecked_escape_keeps_its_zero_upvalue_policy() {
        let output = crate::macros::apply_macros_with_warnings(
            "local function f(x) LUARIS_ATTRIBUTES(INLINE(false),NO_UPVALUES) return x end print(f(4)) return {f}",
            &Default::default(),
        ).unwrap();
        assert!(output.warnings.iter().any(|w| w.contains("INLINE retained")), "{:?}", output.warnings);
        assert!(output.source.contains("__cf_setenv(__cf_wrapper"), "{}", output.source);
    }
    #[test]
    fn malformed_policies_cannot_disappear_during_checked_inlining() {
        for policy in [
            "OPTIMIZE(4)", "OPTIMIZE(1.5)", "OPTIMIZE(1,2)", "OPTIMIZE()",
            "STATIC_ENVIRONMENT()", "UNSAFE_ENVIRONMENT()", "UNSAFE_ENVIRONMENT,UNSAFE_ENVIRONMENT", "NO_UPVALUES()", "NO_UPVALUES,NO_UPVALUES",
            "TRANSFORM(BOGUS)", "TRANSFORM(CONTROL_FLOW(1))", "TRANSFORM(EXTRACT(GLOBALS()))",
            "TRANSFORM(EXTRACT(1))", "TRANSFORM(1)", "TRANSFORM{}", "TRANSFORM().x",
        ] {
            let source = format!("local function f() LUARIS_ATTRIBUTES(INLINE(),{policy}) return 2 end print(f())");
            assert!(std::panic::catch_unwind(|| crate::macros::apply_macros(&source, &Default::default())).is_err(), "{policy}");
        }
    }
    #[test]
    fn const_functions_values_aliases_and_call_results_inline() {
        let source = "const function f(a,...) LUARIS_ATTRIBUTES(INLINE()) return a+1,... end const alias=f const v=function(x) LUARIS_ATTRIBUTES(INLINE()) return alias(x,nil,8) end const a,b,c=v(3) print(a,b,c)";
        let out = apply(source);
        assert!(!out.contains("INLINE"), "{out}");
        // The installed runtime predates const declarations; compare the
        // equivalent lexical declarations while keeping parser coverage above.
        assert_eq!(run(&out.replace("const ", "local ")), "4\tnil\t8");
    }
    #[test]
    fn local_assignment_does_not_shadow_its_arguments() {
        differential("local x=8 local function f(a) LUARIS_ATTRIBUTES(INLINE()) local x=a+1 return x end local x=f(x) print(x)");
    }
    #[test]
    fn live_captures_and_call_site_shadows() {
        differential("local n=7 local function f(a) LUARIS_ATTRIBUTES(INLINE()) n=n+a return n end do local n=100 local x=f(3) print(x,n) end print(n)");
    }
    #[test]
    fn varargs_and_multiple_values_keep_nil_holes() {
        differential("local function f(a,...) LUARIS_ATTRIBUTES(INLINE()) local n=select('#',...) return a,n,... end local function values() return 3,nil,5 end local a,n,x,y=f(1,values()) print(a,n,x,y) local function g(...) return f(...) end print(g(7,nil,9,nil))");
    }
    #[test]
    fn early_returns_leave_nested_loops_and_preserve_nested_functions() {
        differential("local function f(a) LUARIS_ATTRIBUTES(INLINE()) for i=1,4 do for j=1,4 do if i+j==a then local function g() return i,j end return g() end end end return -1,nil end local x,y=f(5) print(x,y) local z,w=f(20) print(z,w)");
    }
    #[test]
    fn statement_calls_preserve_side_effects_and_parameter_adjustment() {
        differential("local n=0 local function f(a,b) LUARIS_ATTRIBUTES(INLINE()) n=n+1 assert(b==nil) return a end f(3) local function zero() LUARIS_ATTRIBUTES(INLINE()) n=n+2 end zero(f(4)) print(n)");
    }
    #[test]
    fn leaves_unattributed_source_byte_identical() {
        let s = "local function f(a) local x=a return x end local x=f(1)";
        assert_eq!(apply(s), s);
    }
    #[test]
    fn expressions_preserve_order_short_circuit_and_multiple_returns() {
        differential("local n=2 local log='' local function f(x) LUARIS_ATTRIBUTES(INLINE()) log=log..x n=n+1 return n,nil,9 end local a=n+f('a') local b=false and f('b') local c=true or f('c') local d=nil or f('d') print(a,b,c,d,log) print(f('e')) local function g() return n,f('f') end print(g())");
    }
    #[test]
    fn expression_reads_distinguish_locals_from_captured_upvalues() {
        differential("local n=2 local function f() LUARIS_ATTRIBUTES(INLINE()) n=n+1 return n end local function g() return n+f() end print(g()) local a=n+f() print(a) local t=setmetatable({},{__index=function() return n end}) print(t.x+f())");
        differential("local n='a' local function f() LUARIS_ATTRIBUTES(INLINE()) n='b' return 'c' end local x=n..f() print(x)");
    }
    #[test]
    fn indexed_assignments_save_addresses_before_inlined_values() {
        differential("local t={} local i=1 local log='' local function key() log=log..'k' return i end local function f() LUARIS_ATTRIBUTES(INLINE()) log=log..'f' i=3 return 7,8 end t[key()],t[key()]=f() print(t[1],i,log)");
    }
    #[test]
    fn while_conditions_inline_on_each_iteration_and_continue() {
        differential("local n=0 local function f() LUARIS_ATTRIBUTES(INLINE()) n=n+1 return n<4 end local sum=0 while f() do if n==2 then continue end sum=sum+n end print(sum,n)");
    }
    #[test]
    fn immutable_local_function_values_are_inlined() {
        differential("local n=3 local f=function(x,...) LUARIS_ATTRIBUTES(INLINE()) n=n+x return n,... end print(f(2,nil,7)) print(n)");
    }
    #[test]
    fn immediate_functions_preserve_captures_argument_order_and_return_adjustment() {
        differential("local n=3 local function arg() n=n+1 return 8,nil,5 end local a,b,c,d=(function(x,...) LUARIS_ATTRIBUTES(INLINE()) n=n+x return n,... end)(arg()) print(a,b,c,d,n) print((function(...) LUARIS_ATTRIBUTES(INLINE()) return ... end)(1,nil,9)) print(((function(...) LUARIS_ATTRIBUTES(INLINE()) return ... end)(1,nil,9)))");
        differential("local n=2 local f=(function(x) LUARIS_ATTRIBUTES(INLINE()) return x+n end) print(f(3)) local a=(function() LUARIS_ATTRIBUTES(INLINE()) return {x=7},99 end)().x print(a)");
    }
    #[test]
    fn immutable_alias_chains_preserve_lexical_captures() {
        differential("local n=4 local function f(x,...) LUARIS_ATTRIBUTES(INLINE()) n=n+x return n,... end local alias=f local nextAlias=(alias) do local f=function() return 999 end print(nextAlias(3,nil,8)) end local function nested() local a=nextAlias return a(2) end print(nested(),n)");
        let source="local function f(x) LUARIS_ATTRIBUTES(INLINE(false)) return x end local alias=f f=function(x) return x+8 end print(alias(2),f(2))";
        let output = apply(source);
        assert!(
            output.contains("INLINE"),
            "mutable targets must retain their original callable"
        );
        assert_eq!(
            run(&output.replace("LUARIS_ATTRIBUTES(INLINE(false))", "")),
            "2\t10"
        );
    }
    #[test]
    fn nested_inline_dependencies_expand_before_transplanting() {
        let source="local n=2 local function child(x,...) LUARIS_ATTRIBUTES(INLINE()) n=n+x return n,... end local function parent(x,...) LUARIS_ATTRIBUTES(INLINE()) local a,b,c=child(x,...) return a,b,c end local a,b,c=parent(3,nil,7) print(a,b,c,n)";
        let output = apply(source);
        assert!(!output.contains("INLINE"), "{output}");
        differential(source);
    }
    #[test]
    fn conditionals_tables_and_call_chains_preserve_luau_semantics() {
        differential("local log='' local function f(x) LUARIS_ATTRIBUTES(INLINE()) log=log..x return x,nil,9 end local a=if f('a')=='x' then f('b') elseif f('c')=='c' then f('d') else f('e') if f('f')=='x' then print('bad') elseif f('g')=='g' then print(a,log) end local t={f('h'),[f('i')]=f('j'),f('k')} print(t[1],t[2],t[3],t[4],t.i,log)");
        differential("local log='' local function f(x) LUARIS_ATTRIBUTES(INLINE()) log=log..x return 7 end local t=setmetatable({},{__index=function(_,k) log=log..'lookup' return function(self,x) log=log..'call' return setmetatable({x=x},{__index=function(_,key) return key end}) end end}) local a=t:m(f('a'))[f('b')] local b=t.m(f('c')).x print(a,b,log)");
    }
    #[test]
    fn generated_temporaries_do_not_accumulate_across_statements() {
        let mut source = String::from(
            "local function f(x) LUARIS_ATTRIBUTES(INLINE()) return x+1 end local sum=0\n",
        );
        for _ in 0..250 {
            source.push_str("do local x=f(2) sum=sum+x end\n");
        }
        source.push_str("print(sum)");
        differential(&source);
    }
    #[test]
    fn repeat_conditions_keep_body_scope_continue_break_and_return() {
        differential("local n,checks=0,0 local function stop(x) LUARIS_ATTRIBUTES(INLINE()) checks=checks+1 return x>=4 end repeat local x n=n+1 x=n if n%2==0 then continue end for i=1,2 do if i==1 then continue end end until stop(x) print(n,checks)");
        differential("local n,checks=0,0 local function stop(x) LUARIS_ATTRIBUTES(INLINE()) checks=checks+1 return x>=4 end local function g() repeat n=n+1 if n==1 then continue end return n until stop(n) end print(g(),checks)");
        differential("local n,checks=0,0 local function stop(x) LUARIS_ATTRIBUTES(INLINE()) checks=checks+1 return x>=4 end repeat n=n+1 if n==2 then break end until stop(n) print(n,checks)");
        differential("local n=0 local function stop(x) LUARIS_ATTRIBUTES(INLINE()) return x>=4 end repeat n=n+1 continue until stop(n) print(n)");
    }
    #[test]
    fn loop_bounds_inline_once_and_keep_iterator_result_adjustment() {
        differential("local log='' local function bound(x) LUARIS_ATTRIBUTES(INLINE()) log=log..x return x end local total=0 for i=bound(1),bound(5),bound(2) do total=total+i end local function iter() LUARIS_ATTRIBUTES(INLINE()) return ipairs({4,5}) end for k,v in iter() do total=total+k*v end print(total,log)");
    }
}
