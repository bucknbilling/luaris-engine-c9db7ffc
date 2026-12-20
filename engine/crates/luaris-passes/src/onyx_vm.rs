//! Independent stack interpreter for VM(ONYX) functions and chunks.
//! Uses sealed constant readers, per-instruction integrity checks, fresh lexical
//! capture cells, and the shared revocation owner. Explicit mixed-VM boundaries
//! retain live captures without downgrading the containing function. Arithmetic
//! integrity tags are not cryptographic MACs.

use crate::vm_codec;
pub(crate) mod language;
use std::collections::HashMap;
use full_moon::ast::{
    BinOp, Block, Call, Expression, Field, FunctionArgs, FunctionBody, If, Index, LastStmt,
    Parameter, Prefix, Stmt, Suffix, UnOp, Var,
};

// Onyx opcode space: a compact (op, arg) stack tape, distinct from the shared
// VM's 6-field register instructions.
const PUSHK: u8 = 1; // push constants[arg]
const PUSHL: u8 = 2; // push locals[arg]
const STOREL: u8 = 3; // locals[arg] = pop
const ADD: u8 = 4;
const SUB: u8 = 5;
const MUL: u8 = 6;
const DIV: u8 = 7;
const MOD: u8 = 8;
const POW: u8 = 9;
const NEG: u8 = 10; // unary minus
const RET: u8 = 11; // return the explicit-length tuple on top of the stack
const PUSHNIL: u8 = 12;
const EQ: u8 = 13;
const NE: u8 = 14;
const LT: u8 = 15;
const LE: u8 = 16;
const GT: u8 = 17;
const GE: u8 = 18;
const NOT: u8 = 19; // unary not
const JMP: u8 = 20; // nextpc = arg
const JMPIFNOT: u8 = 21; // pop; if falsy, nextpc = arg
const ANDJMP: u8 = 22; // if top falsy keep+jump arg, else pop and fall through
const ORJMP: u8 = 23; // if top truthy keep+jump arg, else pop and fall through

// Numeric-for induction over three consecutive local slots at `arg` (i, limit,
// step). FORCHECK pushes whether the loop continues (direction by step sign);
// FORNEXT advances i by step. Matches Lua runtime-step semantics.
const FORCHECK: u8 = 24;
const FORNEXT: u8 = 25;
const NEWTABLE: u8 = 26; // push a fresh table
const GETINDEX: u8 = 27; // pop k, t; push t[k]
const SETKEEP: u8 = 28; // pop v, k; t[k]=v, keep t (table constructor)
const SETINDEX: u8 = 29; // pop v, k, t; t[k]=v (assignment)
const LEN: u8 = 30; // pop x; push #x
const GETGLOBAL: u8 = 31; // push env[constants[arg]]
const EMPTY: u8 = 32; // push an empty explicit-length tuple
const PACK: u8 = 33; // combine arg scalar values with the tuple at the top
const FIRST: u8 = 34; // replace a tuple with its first value (possibly nil)
const CALL: u8 = 35; // pop argument tuple and callee; push exact result tuple
const METHOD: u8 = 36; // resolve receiver[name] after arguments; prepend self
const VARARGS: u8 = 37; // push the current invocation's vararg tuple
const DROP: u8 = 38; // discard the top value
const TUPLEGET: u8 = 39; // replace a tuple with its arg-th value
const SETLIST: u8 = 40; // pop tuple; append at array index arg, retaining table
const RETONE: u8 = 41; // return exactly one scalar without allocating a tuple
const DECLARE: u8 = 42; // allocate a fresh lexical cell (including loop iterations)
const GETUP: u8 = 43;
const SETUP: u8 = 44;
const CLOSURE: u8 = 45;
const CONCAT: u8 = 46;
const IDIV: u8 = 47;
const CALL_FIXED: u8 = 48; // authenticated callee + fixed argument span
const FORTEST: u8 = 49; // induction slot + exit PC, fused comparison/branch
const FORSTEP: u8 = 50; // induction slot + loop PC, fused increment/branch
const CALL_ONE: u8 = 51;
const CALL_TUPLE_ONE: u8 = 52;
const METHOD_ONE: u8 = 53;
const RETNONE: u8 = 54;
const CALL_NONE: u8 = 55;
const PUSHCELL: u8 = 56;
const STORECELL: u8 = 57;
const INTERPOLATE: u8 = 58; // format string followed by arg scalar arguments
const ITERATE: u8 = 59; // native iteration intrinsic over bytecode body; arg = arity
const SWAP: u8 = 60; // swap the two topmost scalar operands
const PREPARE_METHOD: u8 = 61; // resolve Lua 5.1's method before its arguments
const UPDATE_CAPTURE_RETURN: u8 = 62; // captured binary update followed by bare return
const FORPREP: u8 = 63; // normalize and validate the induction triple once
const COMPARE_BRANCH_BASE: u8 = 112; // two leaf operands and a conditional edge
const STACK_COMPARE_BRANCH_BASE: u8 = 118;
const LEAF_BRANCH: u8 = 124;
const RETURN_EXPANDED_STACK: u8 = 125; // scalar prefix followed by an exact-length tail
const RETURN_FIXED_STACK: u8 = 126; // exact scalar span, without a temporary tuple
const TUPLE_WRITE: u8 = 127; // private tuple item to local/live cell/fresh cell/upvalue
const NIL_COMPARE_BASE: u8 = 176; // leaf source, implicit nil RHS, EQ/NE
const CALL_VARARG_ONE: u8 = 178; // fixed scalar prefix plus borrowed varargs, first result
const STORE_BINARY_BASE: u8 = 240;
const COPY_LOCAL: u8 = 254;
const INDEX_LEAF: u8 = 255;
const STORE_BINARY_OPS: [u8; 14] = [ADD, SUB, MUL, DIV, MOD, POW, EQ, NE, LT, LE, GT, GE, CONCAT, IDIV];

const CODE_MOD: u64 = 16_777_213;
const PACKED_CODE_MIN: usize = 1024;

#[derive(Default)]
struct LoopCtx {
    breaks: Vec<usize>,
    continues: Vec<usize>,
}

/// A compiled Onyx program: sealed constant sources, the opcode tape, and the
/// number of local slots used.
#[derive(Debug)]
pub(crate) struct OnyxProgram {
    literal_usage:luaris_ast::provenance::LiteralUsage,
    pub(crate) constants: Vec<String>,
    pub(crate) code: Vec<(u8, i64)>,
    source_lines: Vec<usize>,
    pub(crate) locals: usize,
    pub(crate) parameters: usize,
    pub(crate) has_vararg: bool,
    pub(crate) free_names: Vec<String>,
    pub(crate) capture_access: Vec<u8>,
    children: Vec<OnyxProgram>,
    captures: Vec<i64>, // positive parent local; negative parent upvalue
    cell_slots: Vec<i64>,
    external: Option<full_moon::ast::Ast>,
    external_factory: Option<String>,
    intense_structure: bool,
    language_policy: Option<crate::function_profiles::FunctionVm>,
    language_profile: Option<crate::function_profiles::FunctionPreset>,
}

impl OnyxProgram {
    pub(crate) fn literal_usage(&self)->luaris_ast::provenance::LiteralUsage {
        let mut usage=self.literal_usage.clone();for child in &self.children {usage.merge(&child.literal_usage());}usage
    }
    pub(crate) fn set_intense_structure(&mut self, enabled: bool) {
        self.intense_structure = enabled;
        for child in &mut self.children { child.set_intense_structure(enabled); }
    }
    pub(crate) fn clear_source_lines(&mut self) {
        self.source_lines.fill(0);
        for child in &mut self.children { child.clear_source_lines(); }
    }
    fn has_source_lines(&self) -> bool {
        self.source_lines.iter().any(|line| *line > 0) || self.children.iter().any(Self::has_source_lines)
    }
    pub(crate) fn has_iteration(&self) -> bool {
        self.code.iter().any(|(op, _)| *op == ITERATE)
            || self.children.iter().any(Self::has_iteration)
    }
    pub(crate) fn prepare_external(
        &mut self,
        build: &mut impl FnMut(full_moon::ast::Ast, &[String]) -> String,
    ) {
        if let Some(ast) = self.external.take() {
            self.external_factory = Some(build(ast, &self.free_names));
        }
        for child in &mut self.children {
            child.prepare_external(build);
        }
    }
}

pub(crate) fn capture_bridge(names:&[String],access:&[u8],slot:&str,write:&str,value:&str,owner:&str)->String {
    assert_eq!(names.len(),access.len(),"capture permission count");
    if names.is_empty() {return "nil".into();}
    let routes=names.iter().zip(access).enumerate().map(|(i,(name,&access))| {
        let read=format!("{value}={name} if {owner} then return {value} end");
        let action=match access {
            0=>String::new(),
            1=>format!("if not {write} then {read} end"),
            2=>format!("if {write} then {name}={value} end"),
            3=>format!("if {write} then {name}={value} else {read} end"),
            _=>panic!("invalid capture permissions"),
        };
        format!("{} {slot}=={} then {action} return",if i==0 {"if"}else{"elseif"},i+1)
    }).collect::<Vec<_>>().join(" ");
    format!("function({slot},{write},{value}) if not ({owner}) then return end {routes} end end")
}

struct Compiler {
    literal_usage:luaris_ast::provenance::LiteralUsage,
    lua51: bool,
    neutral: bool,
    constants: Vec<String>,
    constant_slots: HashMap<String, usize>,
    code: Vec<(u8, i64)>,
    source_lines: Vec<usize>,
    source_line: usize,
    // Lexically-scoped (name, slot) pairs; truncated on block exit. Slots are
    // allocated monotonically so the runtime local frame never aliases.
    locals: Vec<(String, usize)>,
    next_slot: usize,
    // Active loops, innermost last, for break/continue backpatching.
    loops: Vec<LoopCtx>,
    has_vararg: bool,
    free_names: Vec<String>,
    capture_access: Vec<u8>,
    children: Vec<OnyxProgram>,
    // Empty constructors whose final shape Luau predicts from later assignments.
    table_shapes: HashMap<usize, i64>,
}

impl Compiler {
    fn emit(&mut self, instruction: (u8, i64)) {
        if matches!(instruction.0,GETUP|SETUP) {
            self.capture_access[instruction.1 as usize-1]|=if instruction.0==GETUP {1}else{2};
        }
        self.code.push(instruction);
        self.source_lines.push(self.source_line);
    }
    fn emit_many(&mut self, instructions: impl IntoIterator<Item = (u8, i64)>) {
        for instruction in instructions { self.emit(instruction); }
    }

    fn konst(&mut self, source: String) -> usize {
        if let Some(slot) = self.constant_slots.get(&source) {
            return *slot;
        }
        let slot = self.constants.len() + 1;
        self.constant_slots.insert(source.clone(), slot);
        self.constants.push(source);
        slot
    }

    fn declare(&mut self, name: String) -> usize {
        self.next_slot += 1;
        self.locals.push((name, self.next_slot));
        self.next_slot
    }

    /// Reserve a slot without binding a name (hidden induction state).
    fn fresh_slot(&mut self) -> usize {
        self.next_slot += 1;
        self.next_slot
    }

    fn local_slot(&self, name: &str) -> Option<usize> {
        self.locals
            .iter()
            .rev()
            .find(|(existing, _)| existing == name)
            .map(|(_, slot)| *slot)
    }

    fn hoist_numeric_loop_constants(&mut self) {
        // Typed backends can carry small integer operands in sealed instructions;
        // hoisting those first prevents fusion and adds an activation slot per literal.
        let mut direct = vec![self.neutral; self.constants.len()+1];
        if self.neutral {
            let targets=self.code.iter().filter(|(op,_)|matches!(*op,JMP|JMPIFNOT|ANDJMP|ORJMP))
                .map(|(_,target)|*target as usize).collect::<std::collections::HashSet<_>>();
            for (pc,&(op,slot)) in self.code.iter().enumerate() {
                if op!=PUSHK {continue;}
                let source=self.constants[slot as usize-1].trim();
                let small=source.bytes().all(|b|b.is_ascii_digit())
                    && source.parse::<u32>().is_ok_and(|value|value<=1_000_000_000);
                let binary=|at:usize| self.code.get(at).is_some_and(|&(op,_)|
                    STORE_BINARY_OPS.contains(&op) && op!=CONCAT)
                    && self.source_lines.get(at)==self.source_lines.get(pc) && !targets.contains(&(at+1));
                let leaf=self.code.get(pc+1).is_some_and(|&(op,_)|matches!(op,PUSHK|PUSHL))
                    && self.source_lines.get(pc+1)==self.source_lines.get(pc) && !targets.contains(&(pc+2));
                if !small || !(binary(pc+1) || (leaf && binary(pc+2))) { direct[slot as usize]=false; }
            }
        }
        let mut slots = std::collections::BTreeSet::new();
        for (end, &(op, target)) in self.code.iter().enumerate() {
            if matches!(op, JMP | JMPIFNOT | ANDJMP | ORJMP) && target > 0 && target as usize <= end + 1 {
                for &(op, slot) in &self.code[target as usize - 1..=end] {
                    if op == PUSHK && !direct[slot as usize] && crate::numbers::parse_number(&self.constants[slot as usize - 1]).is_some() {
                        slots.insert(slot);
                    }
                }
            }
        }
        let mut prefix = Vec::new();
        let mut locals = std::collections::HashMap::new();
        for slot in slots {
            let local = self.fresh_slot() as i64;
            locals.insert(slot, local);
            prefix.extend([(PUSHK, slot), (STOREL, local)]);
        }
        let shift = prefix.len() as i64;
        for (op, arg) in &mut self.code {
            if matches!(*op, JMP | JMPIFNOT | ANDJMP | ORJMP) { *arg += shift; }
            if *op == PUSHK {
                if let Some(local) = locals.get(arg) { *op = PUSHL; *arg = *local; }
            }
        }
        // Activation locals follow Opal's hoisting rule; never retain decoded
        // constants in the prototype or share them between invocations.
        self.source_lines.splice(0..0, std::iter::repeat_n(0, prefix.len()));
        prefix.append(&mut self.code);
        self.code = prefix;
    }

    fn read_name(&mut self, name: String) {
        if let Some(slot) = self.local_slot(&name) {
            self.emit((PUSHL, slot as i64));
        } else {
            let slot = self.capture(name);
            self.emit((GETUP, slot as i64));
        }
    }

    fn capture(&mut self, name: String) -> usize {
        if let Some(index) = self.free_names.iter().position(|n| n == &name) {
            return index + 1;
        }
        self.free_names.push(name);
        self.capture_access.push(0);
        self.free_names.len()
    }

    fn write_name(&mut self, name: String) {
        let instruction = if let Some(slot) = self.local_slot(&name) {
            (STOREL, slot as i64)
        } else {
            (SETUP, self.capture(name) as i64)
        };
        self.emit(instruction);
    }

    fn closure(&mut self, body: &FunctionBody) -> Option<()> {
        self.closure_program(compile_function_with_self_mode(body, false, self.lua51, self.neutral)?)
    }

    fn closure_program(&mut self, mut child: OnyxProgram) -> Option<()> {
        for (index,name) in child.free_names.iter().enumerate() {
            let capture = match self.local_slot(name) {
                Some(slot) => slot as i64,
                None => {
                    let slot=self.capture(name.clone());
                    self.capture_access[slot-1]|=*child.capture_access.get(index)?;
                    -(slot as i64)
                },
            };
            child.captures.push(capture);
        }
        self.children.push(child);
        self.emit((CLOSURE, self.children.len() as i64));
        Some(())
    }

    /// Lua expands only a bare call or vararg at the end of an expression list.
    /// Parentheses force a single value, including nil when the call returns zero.
    fn expands(expression: &Expression) -> bool {
        matches!(expression, Expression::FunctionCall(_))
            || matches!(expression, Expression::Symbol(t) if t.token().to_string().trim() == "...")
    }

    fn tuple_expr(&mut self, expression: &Expression) -> Option<()> {
        match expression {
            Expression::FunctionCall(call) => {
                self.read_chain(call.prefix(), &call.suffixes().collect::<Vec<_>>(), true)
            }
            Expression::Symbol(t) if t.token().to_string().trim() == "..." && self.has_vararg => {
                self.emit((VARARGS, 0));
                Some(())
            }
            _ => None,
        }
    }

    /// Keep exact arity separately from table length, so nil holes survive.
    fn expression_list(&mut self, expressions: &[&Expression]) -> Option<()> {
        let mut fixed = 0;
        for (index, expression) in expressions.iter().enumerate() {
            if index + 1 == expressions.len() && Self::expands(expression) {
                self.tuple_expr(expression)?;
                // A bare call/vararg already produced a private exact tuple.
                // Consumers only need a new tuple when prepending scalars.
                if fixed != 0 {
                    self.emit((PACK, fixed as i64));
                }
                return Some(());
            }
            self.expr(expression)?;
            fixed += 1;
        }
        self.emit((EMPTY, 0));
        self.emit((PACK, fixed as i64));
        Some(())
    }

    fn save_top(&mut self) -> usize {
        let slot = self.fresh_slot();
        self.emit((STOREL, slot as i64));
        slot
    }

    fn tuple_value(&mut self, tuple: usize, index: usize) {
        self.emit((PUSHL, tuple as i64));
        self.emit((TUPLEGET, index as i64));
    }

    /// pc (1-based) of the next instruction to be emitted — a jump label.
    fn label(&self) -> usize {
        self.code.len() + 1
    }

    /// Emit a jump with a placeholder target; returns its index for backpatching.
    fn emit_jump(&mut self, op: u8) -> usize {
        self.emit((op, 0));
        self.code.len() - 1
    }

    fn patch(&mut self, index: usize, target_pc: usize) {
        self.code[index].1 = target_pc as i64;
    }

    /// Compile an expression, leaving its single value on top of the stack.
    fn expr(&mut self, expression: &Expression) -> Option<()> {
        let previous = self.source_line;
        self.source_line = match expression {
            Expression::BinaryOperator { binop, .. } => luaris_ast::source_map::line(binop),
            Expression::UnaryOperator { unop, .. } => luaris_ast::source_map::line(unop),
            _ => luaris_ast::source_map::line(expression),
        }.unwrap_or(previous);
        let result = self.expr_at_line(expression);
        self.source_line = previous;
        result
    }
    fn expr_at_line(&mut self, expression: &Expression) -> Option<()> {
        if let Some(source)=luaris_ast::provenance::literal_reconstruction_source(expression).filter(|source|vm_codec::supported_literal(source)) {
            self.literal_usage.consume(expression);
            let slot=self.konst(source);
            self.emit((PUSHK,slot as i64));
            return Some(());
        }
        match expression {
            Expression::Number(token) => {
                let source = token.token().to_string();
                if !vm_codec::supported_literal(&source) {
                    return None;
                }
                let slot = self.konst(source);
                self.emit((PUSHK, slot as i64));
            }
            Expression::Symbol(symbol) => {
                let text = symbol.token().to_string();
                match text.trim() {
                    "true" => {
                        let slot = self.konst("true".to_owned());
                        self.emit((PUSHK, slot as i64));
                    }
                    "false" => {
                        let slot = self.konst("false".to_owned());
                        self.emit((PUSHK, slot as i64));
                    }
                    "nil" => self.emit((PUSHNIL, 0)),
                    "..." if self.has_vararg => {
                        self.emit((VARARGS, 0));
                        self.emit((FIRST, 0));
                    }
                    _ => return None,
                }
            }
            Expression::String(token) => {
                let source = token.token().to_string();
                if !vm_codec::supported_literal(&source) {
                    return None;
                }
                let slot = self.konst(source);
                self.emit((PUSHK, slot as i64));
            }
            Expression::Var(Var::Name(token)) => {
                self.read_name(token.token().to_string());
            }
            Expression::Var(Var::Expression(var)) => {
                self.read_prefix_suffixes(var.prefix(), &var.suffixes().collect::<Vec<_>>())?;
            }
            Expression::TableConstructor(constructor) => self.compile_table(constructor)?,
            Expression::Function(function) => self.closure(function.body())?,
            Expression::FunctionCall(call) => {
                self.read_chain(call.prefix(), &call.suffixes().collect::<Vec<_>>(), false)?;
            }
            Expression::Parentheses { expression, .. } => self.expr(expression)?,
            Expression::TypeAssertion { expression, .. } => self.expr(expression)?,
            Expression::IfExpression(branch) => {
                self.expr(branch.condition())?;
                let mut next = self.emit_jump(JMPIFNOT);
                self.expr(branch.if_expression())?;
                let mut ends = vec![self.emit_jump(JMP)];
                if let Some(branches) = branch.else_if_expressions() {
                    for branch in branches {
                        self.patch(next, self.label());
                        self.expr(branch.condition())?;
                        next = self.emit_jump(JMPIFNOT);
                        self.expr(branch.expression())?;
                        ends.push(self.emit_jump(JMP));
                    }
                }
                self.patch(next, self.label());
                self.expr(branch.else_expression())?;
                for jump in ends {
                    self.patch(jump, self.label());
                }
            }
            Expression::InterpolatedString(string) => {
                let format = interpolation_format(string)?;
                let slot = self.konst(crate::string_encrypt::lua_bytes(&format));
                self.emit((PUSHK, slot as i64));
                let mut count = 0;
                for expression in string.expressions() {
                    self.expr(expression)?;
                    count += 1;
                }
                self.emit((INTERPOLATE, count));
            }
            Expression::UnaryOperator { unop, expression } => {
                self.expr(expression)?;
                match unop {
                    UnOp::Minus(_) => self.emit((NEG, 0)),
                    UnOp::Not(_) => self.emit((NOT, 0)),
                    UnOp::Hash(_) => self.emit((LEN, 0)),
                    _ => return None,
                }
            }
            Expression::BinaryOperator { lhs, binop, rhs } => match binop {
                BinOp::And(_) => {
                    self.expr(lhs)?;
                    let jump = self.emit_jump(ANDJMP);
                    self.expr(rhs)?;
                    let here = self.label();
                    self.patch(jump, here);
                }
                BinOp::Or(_) => {
                    self.expr(lhs)?;
                    let jump = self.emit_jump(ORJMP);
                    self.expr(rhs)?;
                    let here = self.label();
                    self.patch(jump, here);
                }
                other => {
                    let op = match other {
                        BinOp::Plus(_) => ADD,
                        BinOp::Minus(_) => SUB,
                        BinOp::Star(_) => MUL,
                        BinOp::Slash(_) => DIV,
                        BinOp::Percent(_) => MOD,
                        BinOp::Caret(_) => POW,
                        BinOp::TwoDots(_) => CONCAT,
                        BinOp::DoubleSlash(_) => IDIV,
                        BinOp::TwoEqual(_) => EQ,
                        BinOp::TildeEqual(_) => NE,
                        BinOp::LessThan(_) => LT,
                        BinOp::LessThanEqual(_) => LE,
                        BinOp::GreaterThan(_) => GT,
                        BinOp::GreaterThanEqual(_) => GE,
                        _ => return None,
                    };
                    fn bare_name(e: &Expression) -> Option<String> {
                        match e {
                            Expression::Var(Var::Name(n)) => Some(n.token().to_string()),
                            Expression::Parentheses { expression, .. } => bare_name(expression),
                            _ => None,
                        }
                    }
                    // Native register compilers read a direct local operand
                    // after evaluating an effectful RHS. Globals/upvalues are
                    // loaded before the RHS. Preserve that distinction.
                    let simple_rhs = matches!(
                        &**rhs,
                        Expression::Number(_) | Expression::String(_) | Expression::Symbol(_)
                    ) || bare_name(rhs)
                        .is_some_and(|n| self.local_slot(&n).is_some());
                    let delayed = op != CONCAT
                        && bare_name(lhs).is_some_and(|n| self.local_slot(&n).is_some())
                        && !simple_rhs;
                    if delayed {
                        self.expr(rhs)?;
                        self.expr(lhs)?;
                        self.emit((SWAP, 0));
                    } else {
                        self.expr(lhs)?;
                        self.expr(rhs)?;
                    }
                    self.emit((op, 0));
                }
            },
            _ => return None,
        }
        Some(())
    }

    /// Evaluate each receiver/callee once. Luau method lookup follows arguments.
    fn read_prefix_suffixes(&mut self, prefix: &Prefix, suffixes: &[&Suffix]) -> Option<()> {
        self.read_chain(prefix, suffixes, false)
    }

    fn read_chain(&mut self, prefix: &Prefix, suffixes: &[&Suffix], expand: bool) -> Option<()> {
        match prefix {
            Prefix::Name(token) => {
                self.read_name(token.token().to_string());
            }
            Prefix::Expression(expression) => self.expr(expression)?,
            _ => return None,
        }
        for (index, suffix) in suffixes.iter().enumerate() {
            match suffix {
                // Luau's explicit generic arguments are erased at runtime.
                Suffix::TypeInstantiation(_) => {}
                Suffix::Index(Index::Dot { name, .. }) => {
                    let slot = self.konst(format!("\"{}\"", name.token()));
                    self.emit((PUSHK, slot as i64));
                    self.emit((GETINDEX, 0));
                }
                Suffix::Index(Index::Brackets { expression, .. }) => {
                    self.expr(expression)?;
                    self.emit((GETINDEX, 0));
                }
                Suffix::Call(call) => {
                    self.loaded_call(call)?;
                    if !expand || index + 1 != suffixes.len() {
                        self.emit((FIRST, 0));
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn loaded_call(&mut self, call: &Call) -> Option<()> {
        let previous = self.source_line;
        self.source_line = luaris_ast::source_map::line(call).unwrap_or(previous);
        let result = self.loaded_call_at_line(call);
        self.source_line = previous;
        result
    }
    fn loaded_call_at_line(&mut self, call: &Call) -> Option<()> {
        let (args, method_key) = match call {
            Call::AnonymousCall(args) => (args, None),
            Call::MethodCall(method) => {
                let key = self.konst(format!("\"{}\"", method.name().token()));
                (method.args(), Some(key))
            }
            _ => return None,
        };
        if self.lua51 {
            if let Some(key) = method_key {
                self.emit((PREPARE_METHOD, key as i64));
            }
        }
        match args {
            FunctionArgs::Parentheses { arguments, .. } => {
                if method_key.is_none() && !arguments.iter().last().is_some_and(Self::expands) {
                    for expression in arguments.iter() {
                        self.expr(expression)?;
                    }
                    self.emit((CALL_FIXED, arguments.len() as i64));
                    return Some(());
                }
                self.expression_list(&arguments.iter().collect::<Vec<_>>())?;
            }
            FunctionArgs::String(token) => {
                let source = token.token().to_string();
                if !vm_codec::supported_literal(&source) {
                    return None;
                }
                let slot = self.konst(source);
                self.emit((PUSHK, slot as i64));
                self.emit((EMPTY, 0));
                self.emit((PACK, 1));
            }
            FunctionArgs::TableConstructor(constructor) => {
                self.compile_table(constructor)?;
                self.emit((EMPTY, 0));
                self.emit((PACK, 1));
            }
            _ => return None,
        }
        if let Some(key) = method_key {
            let instruction=(METHOD, if self.lua51 { 0 } else { key as i64 });
            if self.neutral { self.emit(instruction); } else { self.code.push(instruction); }
        } else {
            self.emit((CALL, 0));
        }
        Some(())
    }

    fn compile_table(&mut self, constructor: &full_moon::ast::TableConstructor) -> Option<()> {
        let predicted = self.table_shapes.get(&(constructor as *const full_moon::ast::TableConstructor as usize)).copied();
        self.emit((NEWTABLE, if self.lua51 { 0 } else { predicted.unwrap_or_else(|| table_shape(constructor)) }));
        let mut array_index = 1i64;
        let fields: Vec<_> = constructor.fields().iter().collect();
        for (index, field) in fields.iter().enumerate() {
            match field {
                Field::NoKey(value) => {
                    if index + 1 == fields.len() && Self::expands(value) {
                        self.tuple_expr(value)?;
                        self.emit((SETLIST, array_index));
                        continue;
                    }
                    let slot = self.konst(array_index.to_string());
                    self.emit((PUSHK, slot as i64));
                    self.expr(value)?;
                    self.emit((SETKEEP, 0));
                    array_index += 1;
                }
                Field::NameKey { key, value, .. } => {
                    let slot = self.konst(format!("\"{}\"", key.token()));
                    self.emit((PUSHK, slot as i64));
                    self.expr(value)?;
                    self.emit((SETKEEP, 0));
                }
                Field::ExpressionKey { key, value, .. } => {
                    self.expr(key)?;
                    self.expr(value)?;
                    self.emit((SETKEEP, 0));
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn compile_if(&mut self, if_stmt: &If) -> Option<()> {
        let mut end_jumps = Vec::new();
        self.expr(if_stmt.condition())?;
        let mut next = self.emit_jump(JMPIFNOT);
        self.block(if_stmt.block())?;
        end_jumps.push(self.emit_jump(JMP));
        if let Some(else_ifs) = if_stmt.else_if() {
            for else_if in else_ifs {
                let here = self.label();
                self.patch(next, here);
                self.expr(else_if.condition())?;
                next = self.emit_jump(JMPIFNOT);
                self.block(else_if.block())?;
                end_jumps.push(self.emit_jump(JMP));
            }
        }
        let else_label = self.label();
        self.patch(next, else_label);
        if let Some(else_block) = if_stmt.else_block() {
            self.block(else_block)?;
        }
        let end = self.label();
        for jump in end_jumps {
            self.patch(jump, end);
        }
        Some(())
    }

    fn compile_while(&mut self, while_loop: &full_moon::ast::While) -> Option<()> {
        let cond_label = self.label();
        self.expr(while_loop.condition())?;
        let exit = self.emit_jump(JMPIFNOT);
        self.loops.push(LoopCtx::default());
        self.block(while_loop.block())?;
        self.emit((JMP, cond_label as i64));
        let end = self.label();
        self.patch(exit, end);
        let ctx = self.loops.pop().expect("loop context");
        for jump in ctx.breaks {
            self.patch(jump, end);
        }
        for jump in ctx.continues {
            self.patch(jump, cond_label); // continue re-evaluates the condition
        }
        Some(())
    }

    fn compile_numeric_for(&mut self, nf: &full_moon::ast::NumericFor) -> Option<()> {
        // Three consecutive hidden slots hold the induction triple; control
        // expressions evaluate once, in source order, before the loop.
        let index = self.fresh_slot();
        let limit = self.fresh_slot();
        let step = self.fresh_slot();
        self.expr(nf.start())?;
        self.emit((STOREL, index as i64));
        self.expr(nf.end())?;
        self.emit((STOREL, limit as i64));
        if let Some(value) = nf.step() {
            self.expr(value)?;
        } else {
            let one = self.konst("1".to_owned());
            self.emit((PUSHK, one as i64));
        }
        self.emit((STOREL, step as i64));
        self.emit((FORPREP, index as i64));
        // The visible variable is a copy: writes to it must not change induction.
        let scope = self.locals.len();
        let visible = self.declare(nf.index_variable().token().to_string());
        let cond_label = self.label();
        self.emit((FORCHECK, index as i64));
        let exit = self.emit_jump(JMPIFNOT);
        self.loops.push(LoopCtx::default());
        self.emit((PUSHL, index as i64));
        self.emit((DECLARE, visible as i64));
        self.block(nf.block())?;
        let cont_label = self.label();
        self.emit((FORNEXT, index as i64));
        self.emit((JMP, cond_label as i64));
        let end = self.label();
        self.patch(exit, end);
        let ctx = self.loops.pop().expect("loop context");
        for jump in ctx.breaks {
            self.patch(jump, end);
        }
        for jump in ctx.continues {
            self.patch(jump, cont_label); // continue advances the induction var
        }
        self.locals.truncate(scope);
        Some(())
    }

    fn stmt(&mut self, stmt: &Stmt) -> Option<()> {
        let previous = self.source_line;
        self.source_line = luaris_ast::source_map::line(stmt).unwrap_or(previous);
        let result = self.stmt_at_line(stmt);
        self.source_line = previous;
        result
    }
    fn stmt_at_line(&mut self, stmt: &Stmt) -> Option<()> {
        match stmt {
            Stmt::LocalAssignment(assignment) => {
                let names: Vec<_> = assignment.names().iter().collect();
                let expressions: Vec<_> = assignment.expressions().iter().collect();
                // Preserve the allocation-free scalar path from stages 1-4.
                if names.len() == 1 && expressions.len() == 1 {
                    self.expr(expressions[0])?;
                    let slot = self.declare(names[0].token().to_string());
                    self.emit((DECLARE, slot as i64));
                    return Some(());
                }
                // Evaluate all RHS expressions before any new names enter scope.
                self.expression_list(&expressions)?;
                let tuple = self.save_top();
                for (index, name) in names.iter().enumerate() {
                    self.tuple_value(tuple, index + 1);
                    let slot = self.declare(name.token().to_string());
                    self.emit((DECLARE, slot as i64));
                }
                self.emit((PUSHNIL, 0));
                self.emit((STOREL, tuple as i64));
            }
            Stmt::Assignment(assignment) => {
                let variables: Vec<_> = assignment.variables().iter().collect();
                let expressions: Vec<_> = assignment.expressions().iter().collect();
                if let ([Var::Name(name)], [expression]) =
                    (variables.as_slice(), expressions.as_slice())
                {
                    self.expr(expression)?;
                    self.write_name(name.token().to_string());
                    return Some(());
                }
                // Freeze every indexed LHS address before RHS callbacks run.
                // A callback may replace the local table/key used by an address.
                let mut targets = Vec::new();
                for variable in variables {
                    match variable {
                        Var::Name(name) => {
                            let name = name.token().to_string();
                            let target = match self.local_slot(&name) {
                                Some(slot) => slot as i64,
                                None => -(self.capture(name) as i64),
                            };
                            targets.push((target, None));
                        }
                        Var::Expression(var) => {
                            let suffixes: Vec<_> = var.suffixes().collect();
                            let (last, rest) = suffixes.split_last()?;
                            self.read_prefix_suffixes(var.prefix(), rest)?;
                            let table = self.save_top();
                            match last {
                                Suffix::Index(Index::Dot { name, .. }) => {
                                    let slot = self.konst(format!("\"{}\"", name.token()));
                                    self.emit((PUSHK, slot as i64));
                                }
                                Suffix::Index(Index::Brackets { expression, .. }) => {
                                    self.expr(expression)?;
                                }
                                _ => return None,
                            }
                            let key = self.save_top();
                            targets.push((table as i64, Some(key)));
                        }
                        _ => return None,
                    }
                }
                self.expression_list(&expressions)?;
                let tuple = self.save_top();
                let mut writes = targets.into_iter().enumerate().collect::<Vec<_>>();
                if self.lua51 {
                    writes.reverse();
                }
                for (index, (target, key)) in writes {
                    if let Some(key) = key {
                        self.emit((PUSHL, target as i64));
                        self.emit((PUSHL, key as i64));
                        self.tuple_value(tuple, index + 1);
                        self.emit((SETINDEX, 0));
                        self.emit((PUSHNIL, 0));
                        self.emit((STOREL, target));
                        self.emit((PUSHNIL, 0));
                        self.emit((STOREL, key as i64));
                    } else {
                        self.tuple_value(tuple, index + 1);
                        self.emit(if target > 0 {
                            (STOREL, target)
                        } else {
                            (SETUP, -target)
                        });
                    }
                }
                self.emit((PUSHNIL, 0));
                self.emit((STOREL, tuple as i64));
            }
            Stmt::FunctionCall(call) => {
                self.read_chain(call.prefix(), &call.suffixes().collect::<Vec<_>>(), true)?;
                self.emit((DROP, 0));
            }
            Stmt::Do(block) => self.block(block.block())?,
            Stmt::If(if_stmt) => self.compile_if(if_stmt)?,
            Stmt::While(while_loop) => self.compile_while(while_loop)?,
            Stmt::NumericFor(nf) => self.compile_numeric_for(nf)?,
            Stmt::CompoundAssignment(assignment) => {
                use full_moon::ast::CompoundOp;
                let op = match assignment.compound_operator() {
                    CompoundOp::PlusEqual(_) => ADD,
                    CompoundOp::MinusEqual(_) => SUB,
                    CompoundOp::StarEqual(_) => MUL,
                    CompoundOp::SlashEqual(_) => DIV,
                    CompoundOp::PercentEqual(_) => MOD,
                    CompoundOp::CaretEqual(_) => POW,
                    CompoundOp::TwoDotsEqual(_) => CONCAT,
                    CompoundOp::DoubleSlashEqual(_) => IDIV,
                    _ => return None,
                };
                match assignment.lhs() {
                    Var::Name(name) => {
                        let name = name.token().to_string();
                        self.read_name(name.clone());
                        self.expr(assignment.rhs())?;
                        self.emit((op, 0));
                        self.write_name(name);
                    }
                    Var::Expression(var) => {
                        let suffixes = var.suffixes().collect::<Vec<_>>();
                        let (last, rest) = suffixes.split_last()?;
                        self.read_prefix_suffixes(var.prefix(), rest)?;
                        let table = self.save_top();
                        match last {
                            Suffix::Index(Index::Dot { name, .. }) => {
                                let slot = self.konst(format!("\"{}\"", name.token()));
                                self.emit((PUSHK, slot as i64));
                            }
                            Suffix::Index(Index::Brackets { expression, .. }) => {
                                self.expr(expression)?
                            }
                            _ => return None,
                        }
                        let key = self.save_top();
                        self.emit_many([
                            (PUSHL, table as i64),
                            (PUSHL, key as i64),
                            (PUSHL, table as i64),
                            (PUSHL, key as i64),
                            (GETINDEX, 0),
                        ]);
                        self.expr(assignment.rhs())?;
                        self.emit_many([
                            (op, 0),
                            (SETINDEX, 0),
                            (PUSHNIL, 0),
                            (STOREL, table as i64),
                            (PUSHNIL, 0),
                            (STOREL, key as i64),
                        ]);
                    }
                    _ => return None,
                }
            }
            Stmt::ConstAssignment(assignment) => {
                self.expression_list(&assignment.expressions().iter().collect::<Vec<_>>())?;
                let tuple = self.save_top();
                for (index, name) in assignment.names().iter().enumerate() {
                    self.tuple_value(tuple, index + 1);
                    let slot = self.declare(name.token().to_string());
                    self.emit((DECLARE, slot as i64));
                }
                self.emit_many([(PUSHNIL, 0), (STOREL, tuple as i64)]);
            }
            Stmt::ConstFunction(function) => {
                let slot = self.declare(function.name().token().to_string());
                self.emit_many([(PUSHNIL, 0), (DECLARE, slot as i64)]);
                self.closure(function.body())?;
                self.emit((STOREL, slot as i64));
            }
            Stmt::TypeDeclaration(_)
            | Stmt::ExportedTypeDeclaration(_)
            | Stmt::TypeFunction(_)
            | Stmt::ExportedTypeFunction(_) => {}
            Stmt::GenericFor(loop_) => {
                self.expression_list(&loop_.expressions().iter().collect::<Vec<_>>())?;
                let scope = self.locals.len();
                let entry = self.label();
                self.emit((ITERATE, loop_.names().len() as i64));
                let exit = self.emit_jump(JMP);
                let values = self.save_top();
                for (index, name) in loop_.names().iter().enumerate() {
                    self.tuple_value(values, index + 1);
                    let slot = self.declare(name.token().to_string());
                    self.emit((DECLARE, slot as i64));
                }
                self.emit_many([(PUSHNIL, 0), (STOREL, values as i64)]);
                self.loops.push(LoopCtx::default());
                self.block(loop_.block())?;
                self.emit((JMP, entry as i64));
                let after = self.label();
                self.patch(exit, after);
                let context = self.loops.pop()?;
                for jump in context.breaks {
                    self.patch(jump, after);
                }
                for jump in context.continues {
                    self.patch(jump, entry);
                }
                self.locals.truncate(scope);
            }
            Stmt::Repeat(repeat) => {
                let scope = self.locals.len();
                let top = self.label();
                self.loops.push(LoopCtx::default());
                self.block_contents(repeat.block())?;
                let condition = self.label();
                self.expr(repeat.until())?;
                self.emit((JMPIFNOT, top as i64));
                let end = self.label();
                let context = self.loops.pop()?;
                for jump in context.breaks {
                    self.patch(jump, end);
                }
                for jump in context.continues {
                    self.patch(jump, condition);
                }
                self.locals.truncate(scope);
            }
            Stmt::FunctionDeclaration(function) => {
                let name = function.name();
                let mut path = name
                    .names()
                    .iter()
                    .map(|n| n.token().to_string())
                    .collect::<Vec<_>>();
                if let Some(method) = name.method_name() {
                    path.push(method.token().to_string());
                }
                let first = path.first()?.clone();
                if path.len() > 1 {
                    self.read_name(first.clone());
                    for (i, field) in path.iter().enumerate().skip(1) {
                        let key = self.konst(format!("\"{field}\""));
                        self.emit((PUSHK, key as i64));
                        if i + 1 < path.len() {
                            self.emit((GETINDEX, 0));
                        }
                    }
                }
                self.closure_program(compile_function_with_self_mode(
                    function.body(),
                    name.method_name().is_some(),
                    self.lua51,
                    self.neutral,
                )?)?;
                if path.len() == 1 {
                    self.write_name(first);
                } else {
                    self.emit((SETINDEX, 0));
                }
            }
            Stmt::LocalFunction(function) => {
                let slot = self.declare(function.name().token().to_string());
                self.emit((PUSHNIL, 0));
                self.emit((DECLARE, slot as i64));
                self.closure(function.body())?;
                self.emit((STOREL, slot as i64));
            }
            _ => return None,
        }
        Some(())
    }

    /// Compile a block (its statements and an optional trailing `return`) in its
    /// own lexical scope. Blocks are stack-neutral, so branch merges stay sound.
    fn block(&mut self, block: &Block) -> Option<()> {
        let scope = self.locals.len();
        self.block_contents(block)?;
        self.locals.truncate(scope);
        Some(())
    }

    fn block_contents(&mut self, block: &Block) -> Option<()> {
        if !self.lua51 { predicted_table_shapes(block, &mut self.table_shapes); }
        for stmt in block.stmts() {
            self.stmt(stmt)?;
        }
        match block.last_stmt() {
            Some(LastStmt::Return(ret)) => {
                self.source_line = luaris_ast::source_map::line(ret).unwrap_or(self.source_line);
                let returns: Vec<_> = ret.returns().iter().collect();
                if returns.len() == 1 && !Self::expands(returns[0]) {
                    self.expr(returns[0])?;
                    self.emit((RETONE, 0));
                } else {
                    self.expression_list(&returns)?;
                    self.emit((RET, 0));
                }
            }
            Some(LastStmt::Break(_)) => {
                let jump = self.emit_jump(JMP);
                self.loops.last_mut()?.breaks.push(jump); // None outside a loop
            }
            Some(LastStmt::Continue(_)) => {
                let jump = self.emit_jump(JMP);
                self.loops.last_mut()?.continues.push(jump);
            }
            Some(_) => return None, // goto/unknown
            None => {}
        }
        Some(())
    }
}

/// Presized empty tables for Luau: `shape` is `array*4096+hash`. A cleared,
/// cloned template keeps both capacities, exactly like a native constructor.
pub(crate) const TABLE_SHAPE_RUNTIME: &str = "(function(clone,clear,move) if not (clone and clear and move) then return function() return {} end end local shapes,empty={},{} return function(shape) local template=shapes[shape] if not template then local hash=shape%4096 template={} for index=1,hash do template[-index-0.5]=true end clear(template) if shape>=4096 then move(empty,1,(shape-hash)/4096,1,template) end shapes[shape]=template end return clone(template) end end)(table.clone,table.clear,table.move)";

// Some(Some(n)): constant number; Some(None): arithmetic an earlier pass may
// have substituted for a literal index; None: never a literal index.
fn numeric(expression: &Expression) -> Option<Option<f64>> {
    match expression {
        Expression::Parentheses { expression, .. } => numeric(expression),
        Expression::Number(token) => {
            let digits = token.token().to_string().trim().replace('_', "").to_ascii_lowercase();
            Some(if let Some(hex) = digits.strip_prefix("0x") { u64::from_str_radix(hex, 16).ok().map(|value| value as f64) }
                else if let Some(binary) = digits.strip_prefix("0b") { u64::from_str_radix(binary, 2).ok().map(|value| value as f64) }
                else { digits.parse().ok() })
        }
        Expression::Var(Var::Name(_)) => Some(None),
        Expression::UnaryOperator { unop: UnOp::Minus(_), expression } => numeric(expression).map(|value| value.map(|value: f64| -value)),
        Expression::BinaryOperator { lhs, binop, rhs } => {
            let fold: fn(f64, f64) -> Option<f64> = match binop {
                BinOp::Plus(_) => |a, b| Some(a + b),
                BinOp::Minus(_) => |a, b| Some(a - b),
                BinOp::Star(_) => |a, b| Some(a * b),
                BinOp::Slash(_) | BinOp::Percent(_) | BinOp::Caret(_) | BinOp::DoubleSlash(_) => |_, _| None,
                _ => return None,
            };
            Some(match (numeric(lhs), numeric(rhs)) { (Some(Some(a)), Some(Some(b))) => fold(a, b), _ => None })
        }
        _ => None,
    }
}

/// Luau also sizes `local t = {}` (and `local t = setmetatable({}, mt)`) from
/// the fields and literal indices assigned to that local later in its scope
/// (`predictTableShapes`). Records the shape of each such constructor in `block`.
pub(crate) fn predicted_table_shapes(block: &Block, shapes: &mut HashMap<usize, i64>) {
    use full_moon::visitors::{Visit, Visitor};
    fn empty(expression: &Expression) -> Option<&full_moon::ast::TableConstructor> {
        match expression {
            Expression::TableConstructor(table) if table.fields().is_empty() => Some(table),
            Expression::FunctionCall(call) if matches!(call.prefix(), Prefix::Name(name) if name.token().to_string() == "setmetatable") => {
                let mut suffixes = call.suffixes();
                let (Some(Suffix::Call(Call::AnonymousCall(FunctionArgs::Parentheses { arguments, .. }))), None) = (suffixes.next(), suffixes.next()) else { return None };
                match (arguments.len(), arguments.iter().next()) {
                    (2, Some(Expression::TableConstructor(table))) if table.fields().is_empty() => Some(table),
                    _ => None,
                }
            }
            _ => None,
        }
    }
    struct Scan<'a> {
        name: &'a str,
        fields: std::collections::HashSet<String>,
        array: i64,
        // One entry per open block: the name is redeclared / a `for i=1,N` variable is live.
        shadowed: Vec<bool>,
        bounds: Vec<Option<(String, i64)>>,
        hidden: std::collections::HashSet<*const Block>,
        counted: HashMap<*const Block, (String, i64)>,
    }
    impl Scan<'_> {
        fn is(&self, token: &full_moon::tokenizer::TokenReference) -> bool { token.token().to_string() == self.name }
        fn visible(&self) -> bool { !self.shadowed.contains(&true) }
        fn assign(&mut self, variable: &Var) {
            let Var::Expression(variable) = variable else { return };
            if !matches!(variable.prefix(), Prefix::Name(token) if self.is(token)) { return; }
            let mut suffixes = variable.suffixes();
            match (suffixes.next(), suffixes.next()) {
                (Some(Suffix::Index(Index::Dot { name, .. })), None) => { self.fields.insert(name.token().to_string()); }
                (Some(Suffix::Index(Index::Brackets { expression, .. })), None) => match expression {
                    Expression::Var(Var::Name(index)) => {
                        let index = index.token().to_string();
                        let bound = self.bounds.iter().rev().flatten().find(|(variable, _)| *variable == index).map(|(_, bound)| *bound);
                        if let (0, Some(bound)) = (self.array, bound) { self.array = bound; }
                    }
                    literal => if numeric(literal) == Some(Some((self.array + 1) as f64)) { self.array += 1; },
                },
                _ => {}
            }
        }
    }
    impl Visitor for Scan<'_> {
        fn visit_block(&mut self, block: &Block) {
            let block = block as *const Block;
            self.shadowed.push(self.hidden.contains(&block));
            self.bounds.push(self.counted.get(&block).cloned());
        }
        fn visit_block_end(&mut self, _: &Block) { self.shadowed.pop(); self.bounds.pop(); }
        fn visit_function_body(&mut self, body: &FunctionBody) {
            if body.parameters().iter().any(|parameter| matches!(parameter, Parameter::Name(token) if self.is(token))) { self.hidden.insert(body.block()); }
        }
        fn visit_numeric_for(&mut self, node: &full_moon::ast::NumericFor) {
            if self.is(node.index_variable()) { self.hidden.insert(node.block()); return; }
            if let (None, Some(Some(first)), Some(Some(limit))) = (node.step(), numeric(node.start()), numeric(node.end())) {
                if first == 1.0 && (1.0..=16.0).contains(&limit) { self.counted.insert(node.block(), (node.index_variable().token().to_string(), limit as i64)); }
            }
        }
        fn visit_generic_for(&mut self, node: &full_moon::ast::GenericFor) {
            if node.names().iter().any(|name| self.is(name)) { self.hidden.insert(node.block()); }
        }
        fn visit_local_assignment(&mut self, node: &full_moon::ast::LocalAssignment) {
            if node.names().iter().any(|name| self.is(name)) { *self.shadowed.last_mut().expect("open block") = true; }
        }
        fn visit_local_function(&mut self, node: &full_moon::ast::LocalFunction) {
            if self.is(node.name()) { *self.shadowed.last_mut().expect("open block") = true; }
        }
        fn visit_assignment(&mut self, node: &full_moon::ast::Assignment) {
            if self.visible() { for variable in node.variables() { self.assign(variable); } }
        }
        fn visit_function_declaration(&mut self, node: &full_moon::ast::FunctionDeclaration) {
            let mut names = node.name().names().iter();
            if !self.visible() || !names.next().is_some_and(|first| self.is(first)) { return; }
            match (names.next(), names.next(), node.name().method_name()) {
                (Some(field), None, None) => { self.fields.insert(field.token().to_string()); }
                (None, _, Some(method)) => { self.fields.insert(method.token().to_string()); }
                _ => {}
            }
        }
    }
    let statements: Vec<&Stmt> = block.stmts().collect();
    for (position, statement) in statements.iter().enumerate() {
        let Stmt::LocalAssignment(local) = statement else { continue };
        let (mut names, mut values) = (local.names().iter(), local.expressions().iter());
        let (Some(name), None, Some(value), None) = (names.next(), names.next(), values.next(), values.next()) else { continue };
        let Some(table) = empty(value) else { continue };
        let name = name.token().to_string();
        let mut scan = Scan { name: &name, fields: Default::default(), array: 0, shadowed: vec![false], bounds: vec![None], hidden: Default::default(), counted: Default::default() };
        for following in &statements[position + 1..] { following.visit(&mut scan); }
        if let Some(last) = block.last_stmt() { last.visit(&mut scan); }
        let shape = scan.array.min(4094) * 4096 + (scan.fields.len() as i64).min(4095);
        if shape != 0 { shapes.insert(table as *const full_moon::ast::TableConstructor as usize, shape); }
    }
}

/// Luau sizes a constructor's array and hash parts before filling it
/// (`compileExprTable`); `#` across nil holes and `pairs` order both follow
/// from that. Returns `array*4096+hash`, or 0 when nothing is presized.
pub(crate) fn table_shape(constructor: &full_moon::ast::TableConstructor) -> i64 {
    let (mut array, mut keyed, mut records, mut sequence) = (0i64, 0i64, 0i64, 0i64);
    let (mut ordered, mut hashed, mut guessed, mut variable, mut trailing_vararg) = (true, false, false, false, false);
    fn bare(expression: &Expression) -> bool {
        match expression { Expression::Parentheses { expression, .. } => bare(expression), Expression::Var(Var::Name(_)) => true, _ => false }
    }
    for field in constructor.fields() {
        trailing_vararg = false;
        match field {
            Field::NoKey(value) => {
                array += 1;
                trailing_vararg = matches!(value, Expression::Symbol(token) if token.token().to_string().trim() == "...");
            }
            Field::NameKey { .. } => { keyed += 1; records += 1; }
            Field::ExpressionKey { key, .. } => {
                keyed += 1;
                match numeric(key) {
                    _ if bare(key) => variable = true,
                    Some(Some(value)) if value == (sequence + 1) as f64 => sequence += 1,
                    Some(Some(_)) => ordered = false,
                    // Earlier passes spell literal indices as arithmetic: assume the run continues.
                    Some(None) => { sequence += 1; guessed = true; }
                    None => hashed = true,
                }
            }
            _ => return 0,
        }
    }
    // Only `{[1]=a,[2]=b,name=c}` moves its bracketed keys into the array part;
    // any other bracketed key keeps every keyed field in the hash part.
    let (array, hash) = if array > 0 { (array - i64::from(trailing_vararg), keyed) }
        else if hashed || (!ordered && !guessed && !variable) { (0, keyed) }
        // A key of unknown value may be either: those keys grow as they did before.
        else if variable || !ordered { (0, records) }
        else { (sequence, records) };
    array.min(4094) * 4096 + hash.min(4095)
}

/// Compile a supported function body to an Onyx program, or `None` if any
/// construct is outside the supported subset. A chunk accepts varargs.
/// The `string.format` pattern of a Luau interpolated string: literal text
/// with `%` doubled and `%*` for each `{expression}`.
pub(crate) fn interpolation_format(string: &full_moon::ast::luau::InterpolatedString) -> Option<Vec<u8>> {
    fn literal(token: &full_moon::tokenizer::TokenReference, format: &mut Vec<u8>) -> Option<()> {
        let full_moon::tokenizer::TokenType::InterpolatedString { literal, .. } = token.token_type() else { return None; };
        for byte in crate::string_encrypt::decode_interpolated_string(literal.as_bytes())? {
            format.push(byte);
            if byte == b'%' { format.push(byte); }
        }
        Some(())
    }
    let mut format = Vec::new();
    for segment in string.segments() {
        literal(&segment.literal, &mut format)?;
        format.extend_from_slice(b"%*");
    }
    literal(string.last_string(), &mut format)?;
    Some(format)
}

pub(crate) fn compile_block(block: &Block) -> Option<OnyxProgram> {
    compile_body(block, &[], true, false)
}

/// Compile a standalone function's parameters and body. This does not resolve
/// enclosing lexical captures; production integration must supply that analysis.
pub(crate) fn compile_function(body: &FunctionBody) -> Option<OnyxProgram> {
    compile_function_target(body, false)
}
pub(crate) fn compile_function_target(body: &FunctionBody, lua51: bool) -> Option<OnyxProgram> {
    compile_function_with_self(body, false, lua51)
}

pub(crate) fn compile_function_with_self(
    body: &FunctionBody,
    method: bool,
    lua51: bool,
) -> Option<OnyxProgram> {
    compile_function_with_self_mode(body, method, lua51, false)
}

fn compile_function_with_self_mode(
    body: &FunctionBody,
    method: bool,
    lua51: bool,
    neutral: bool,
) -> Option<OnyxProgram> {
    let mut names = if method {
        vec!["self".to_owned()]
    } else {
        Vec::new()
    };
    let mut has_vararg = false;
    for parameter in body.parameters() {
        match parameter {
            Parameter::Name(name) if !has_vararg => names.push(name.token().to_string()),
            Parameter::Ellipsis(_) if !has_vararg => has_vararg = true,
            _ => return None,
        }
    }
    let selected = crate::function_profiles::selected_vm(body);
    let foreign=selected.is_some_and(|vm| if neutral {
        matches!(vm,crate::function_profiles::FunctionVm::None|crate::function_profiles::FunctionVm::Opal|crate::function_profiles::FunctionVm::Onyx|crate::function_profiles::FunctionVm::Quartz)
    } else { vm != crate::function_profiles::FunctionVm::Onyx });
    if foreign
        || luaris_ast::provenance::is_generated_kernel(body)
    {
        // Pin before capture rewriting or foreign serialization can erase an
        // origin. A probe owns this receipt but never commits it.
        let native_usage=crate::scope::native_literal_usage(body,method);
        // The enclosing Onyx frame keeps its bytecode. Only this explicit
        // boundary uses a different compiler, with live cells for free names.
        let source = if method {
            let signature = body.to_string();
            let rest = signature.strip_prefix('(')?;
            format!(
                "return function(self{}{rest}",
                if body.parameters().is_empty() {
                    ""
                } else {
                    ","
                }
            )
        } else {
            format!("return function{body}")
        };
        let ast = luaris_ast::parse(&source).ok()?;
        let info = crate::scope::analyze(&ast, 0);
        let free_names = info
            .global_reads
            .values()
            .chain(info.global_writes.values())
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut program = compile_body_mode(&Block::new(), &[], false, lua51, neutral)?;
        program.free_names = free_names;
        program.capture_access = vec![3;program.free_names.len()];
        program.external = Some(ast);
        program.literal_usage.merge(&native_usage);
        program.language_policy=selected;
        program.language_profile=crate::function_profiles::from_body(body);
        if neutral { program.parameters=names.len(); program.has_vararg=has_vararg; }
        return Some(program);
    }
    let mut program = compile_body_mode(body.block(), &names, has_vararg, lua51, neutral)?;
    program.language_policy=selected;
    program.language_profile=crate::function_profiles::from_body(body);
    if !crate::function_profiles::error_handling(body).unwrap_or(!lua51) {
        program.source_lines.fill(0);
    }
    Some(program)
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MixedAnalysis {
    pub eligible: bool,
    /// Own lowered code size only, never a hotness or elapsed-time estimate.
    /// The already compiled program is dropped immediately as before.
    pub own_work: Option<u32>,
}

fn mixed_analysis(program: Option<OnyxProgram>) -> MixedAnalysis {
    let Some(program) = program else { return MixedAnalysis::default(); };
    let eligible = !program.has_iteration();
    let own_work = if eligible && program.external.is_none() && program.external_factory.is_none() {
        u32::try_from(program.code.len()).ok().filter(|work| *work > 0)
    } else { None };
    MixedAnalysis { eligible, own_work }
}

pub(crate) fn mixed_root_analysis(block: &Block, lua51: bool) -> MixedAnalysis {
    if has_mixed_iteration(block) { return MixedAnalysis::default(); }
    mixed_analysis(compile_body(block, &[], true, lua51))
}

pub(crate) fn mixed_function_analysis(body: &FunctionBody, lua51: bool) -> MixedAnalysis {
    if has_mixed_iteration(body) { return MixedAnalysis::default(); }
    mixed_analysis(compile_function_target(body, lua51))
}

pub(crate) fn mixed_root_eligible(block: &Block, lua51: bool) -> bool {
    mixed_root_analysis(block, lua51).eligible
}

pub(crate) fn mixed_function_eligible(body: &FunctionBody, lua51: bool) -> bool {
    mixed_function_analysis(body, lua51).eligible
}

// Eligibility rejects ITERATE; detect it before allocating a recursively
// compiled program, respecting the compiler's external and erased boundaries.
fn has_mixed_iteration(node: &impl full_moon::visitors::Visit) -> bool {
    #[derive(Default)]
    struct Scan {
        excluded: usize,
        functions: Vec<bool>,
        found: bool,
    }
    impl full_moon::visitors::Visitor for Scan {
        fn visit_function_body(&mut self, body: &FunctionBody) {
            let external = self.excluded > 0
                || crate::function_profiles::selected_vm(body)
                    .is_some_and(|vm| vm != crate::function_profiles::FunctionVm::Onyx)
                || luaris_ast::provenance::is_generated_kernel(body);
            self.functions.push(external);
            self.excluded += usize::from(external);
        }
        fn visit_function_body_end(&mut self, _: &FunctionBody) {
            self.excluded -= usize::from(self.functions.pop().expect("iteration function scope"));
        }
        fn visit_stmt(&mut self, statement: &Stmt) {
            if matches!(statement, Stmt::TypeDeclaration(_) | Stmt::ExportedTypeDeclaration(_)
                | Stmt::TypeFunction(_) | Stmt::ExportedTypeFunction(_)) {
                self.excluded += 1;
            }
        }
        fn visit_stmt_end(&mut self, statement: &Stmt) {
            if matches!(statement, Stmt::TypeDeclaration(_) | Stmt::ExportedTypeDeclaration(_)
                | Stmt::TypeFunction(_) | Stmt::ExportedTypeFunction(_)) {
                self.excluded -= 1;
            }
        }
        fn visit_type_info(&mut self, _: &full_moon::ast::luau::TypeInfo) {
            self.excluded += 1;
        }
        fn visit_type_info_end(&mut self, _: &full_moon::ast::luau::TypeInfo) {
            self.excluded -= 1;
        }
        fn visit_generic_for(&mut self, _: &full_moon::ast::GenericFor) {
            self.found |= self.excluded == 0;
        }
    }
    let mut scan = Scan::default();
    node.visit(&mut scan);
    scan.found
}

fn compile_body(
    block: &Block,
    parameters: &[String],
    has_vararg: bool,
    lua51: bool,
) -> Option<OnyxProgram> {
    compile_body_mode(block, parameters, has_vararg, lua51, false)
}

fn compile_body_mode(
    block: &Block,
    parameters: &[String],
    has_vararg: bool,
    lua51: bool,
    neutral: bool,
) -> Option<OnyxProgram> {
    let mut compiler = Compiler {
        literal_usage:Default::default(),
        lua51,
        neutral,
        constants: Vec::new(),
        constant_slots: HashMap::new(),
        code: Vec::new(),
        source_lines: Vec::new(),
        source_line: 0,
        locals: Vec::new(),
        next_slot: 0,
        loops: Vec::new(),
        has_vararg,
        free_names: Vec::new(),
        capture_access: Vec::new(),
        children: Vec::new(),
        table_shapes: HashMap::new(),
    };
    for name in parameters {
        compiler.declare(name.clone());
    }
    compiler.block(block)?;
    // Falling off or a bare `return` yields zero values, not one nil.
    compiler.emit((EMPTY, 0));
    compiler.emit((RET, 0));
    let captured = compiler
        .children
        .iter()
        .flat_map(|child| child.captures.iter().copied())
        .filter(|slot| *slot > 0)
        .collect::<std::collections::HashSet<_>>();
    for (op, arg) in &mut compiler.code {
        if *op == DECLARE && !captured.contains(arg) {
            *op = STOREL;
        }
        if captured.contains(arg) {
            if *op == PUSHL {
                *op = PUSHCELL;
            } else if *op == STOREL {
                *op = STORECELL;
            }
        }
    }
    compiler.hoist_numeric_loop_constants();
    if !neutral {
        fuse_leaf_pairs(&mut compiler.code, &mut compiler.source_lines);
    }
    let mut cell_slots = captured.into_iter().collect::<Vec<_>>();
    cell_slots.sort_unstable();
    Some(OnyxProgram {
        literal_usage:compiler.literal_usage,
        constants: compiler.constants,
        locals: compiler.next_slot,
        code: compiler.code,
        source_lines: compiler.source_lines,
        parameters: parameters.len(),
        has_vararg,
        free_names: compiler.free_names,
        capture_access: compiler.capture_access,
        children: compiler.children,
        captures: Vec::new(),
        cell_slots,
        external: None,
        external_factory: None,
        intense_structure: false,
        language_policy: None,
        language_profile: None,
    })
}

// Fuse two side-effect-free source loads with their operation. The resulting
// authenticated instruction contains both complete addressing modes. Never
// consume a branch entry in the middle of a packet.
fn fuse_leaf_pairs(code: &mut Vec<(u8, i64)>, lines: &mut Vec<usize>) {
    let branch_targets = code
        .iter()
        .filter(|(op, _)| matches!(*op, JMP | JMPIFNOT | ANDJMP | ORJMP))
        .map(|(_, arg)| *arg as usize)
        .collect::<std::collections::HashSet<_>>();
    let mut targets = branch_targets.clone();
    // A fused instruction has one error location. Never fold potentially
    // failing operations from distinct original source lines into that slot.
    for index in 1..lines.len() {
        if lines[index] != lines[index - 1] { targets.insert(index + 1); }
    }
    let mut output = Vec::new();
    let mut mapping = vec![0; code.len() + 2];
    let mut index = 0;
    while index < code.len() {
        mapping[index + 1] = output.len() + 1;
        let address = |(op, slot): (u8, i64), width: i64| {
            if !(1..width).contains(&slot) { return None; }
            Some(slot + match op { PUSHL => 0, PUSHK => width, PUSHCELL => width * 2, GETUP => width * 3, _ => return None })
        };
        let available = |count: usize| index + count <= code.len()
            && (2..=count).all(|offset| !targets.contains(&(index + offset)));
        // Borrow the existing invocation tail instead of constructing call arguments.
        if available(4) && code[index]==(VARARGS,0) && code[index+1].0==PACK
            && (1..=4).contains(&code[index+1].1) && code[index+2]==(CALL,0) && code[index+3]==(FIRST,0) {
            output.push((CALL_VARARG_ONE,code[index+1].1));
            index+=4;
            continue;
        }
        // Nil is an implicit operand, never a new constant-reader lookup.
        // Keep the same branch-entry and single-source-line barriers. Runtime
        // checkpoints and transient stack writes retain all three operations.
        if available(3) && code[index + 1] == (PUSHNIL, 0)
            && matches!(code[index + 2], (EQ | NE, 0))
        {
            if let Some(source) = address(code[index], 1024) {
                output.push((NIL_COMPARE_BASE + u8::from(code[index + 2].0 == NE), source));
                index += 3;
                continue;
            }
        }
        // Combine tuple extraction and its ordered destination write.
        // Every original owner checkpoint remains in the runtime handler.
        if available(3) && code[index].0 == PUSHL && code[index + 1].0 == TUPLEGET {
            let (source, item) = (code[index].1, code[index + 1].1);
            let (write, destination) = code[index + 2];
            let mode = match write {
                STOREL => Some(0), STORECELL => Some(1),
                DECLARE => Some(2), SETUP => Some(3), _ => None,
            };
            if let Some(mode) = mode {
                if (1..512).contains(&source) && (1..=8).contains(&item)
                    && (1..1024).contains(&destination) && source != destination
                {
                    let argument = source + (item - 1) * 512
                        + destination * 4096 + mode * 4_194_304;
                    if argument < CODE_MOD as i64 {
                        output.push((TUPLE_WRITE, argument));
                        index += 3;
                        continue;
                    }
                }
            }
        }
        if available(3) && code[index].0==EMPTY && code[index+1].0==PACK
            && (0..=16).contains(&code[index+1].1) && code[index+2].0==RET {
            output.push((RETURN_FIXED_STACK,code[index+1].1));
            index+=3;
            continue;
        }
        if available(2) && code[index].0==PACK && (0..=8).contains(&code[index].1) && code[index+1].0==RET {
            output.push((RETURN_EXPANDED_STACK,code[index].1));
            index+=2;
            continue;
        }
        if available(4) && code[index + 3].0 == JMPIFNOT && (1..256).contains(&code[index + 3].1) {
            if let (Some(left), Some(right), Some(operation)) = (
                address(code[index], 64), address(code[index + 1], 64),
                [EQ, NE, LT, LE, GT, GE].iter().position(|op| *op == code[index + 2].0),
            ) {
                let argument = left + right * 256 + code[index + 3].1 * 65536;
                if argument < CODE_MOD as i64 {
                    output.push((COMPARE_BRANCH_BASE + operation as u8, argument));
                    index += 4;
                    continue;
                }
            }
        }
        if available(3) && code[index + 2].0 == JMPIFNOT && (1..4096).contains(&code[index + 2].1) {
            if let (Some(right), Some(operation)) = (address(code[index], 1024), [EQ, NE, LT, LE, GT, GE].iter().position(|op| *op == code[index + 1].0)) {
                let argument = right + code[index + 2].1 * 4096;
                if argument < CODE_MOD as i64 {
                    output.push((STACK_COMPARE_BRANCH_BASE + operation as u8, argument));
                    index += 3;
                    continue;
                }
            }
        }
        if available(2) && code[index + 1].0 == JMPIFNOT && (1..4096).contains(&code[index + 1].1) {
            if let Some(value) = address(code[index], 1024) {
                let argument = value + code[index + 1].1 * 4096;
                if argument < CODE_MOD as i64 {
                    output.push((LEAF_BRANCH, argument));
                    index += 2;
                    continue;
                }
            }
        }
        if available(3) && code[index + 1].0 == PUSHK && code[index + 2].0 == GETINDEX {
            if let Some(table) = address(code[index], 1024) {
                let argument = table + code[index + 1].1 * 4096;
                if argument < CODE_MOD as i64 {
                    output.push((INDEX_LEAF, argument));
                    index += 3;
                    continue;
                }
            }
        }
        if available(4) && code[index + 3].0 == STOREL && (1..128).contains(&code[index + 3].1) {
            if let (Some(left), Some(right), Some(operation)) = (
                address(code[index], 64), address(code[index + 1], 64),
                STORE_BINARY_OPS.iter().position(|op| *op == code[index + 2].0),
            ) {
                output.push((STORE_BINARY_BASE + operation as u8, left + right * 256 + code[index + 3].1 * 65536));
                index += 4;
                continue;
            }
        }
        if available(3) && code[index + 2].0 == STOREL && (1..1024).contains(&code[index + 2].1) {
            if let (Some(right), Some(operation)) = (address(code[index], 1024), STORE_BINARY_OPS.iter().position(|op| *op == code[index + 1].0)) {
                output.push((STORE_BINARY_BASE + operation as u8, 8388608 + right + code[index + 2].1 * 4096));
                index += 3;
                continue;
            }
        }
        if available(2) {
            let (first, second) = (code[index], code[index + 1]);
            if first.0 == PUSHL && second.0 == STOREL && (1..4096).contains(&first.1) && (1..4096).contains(&second.1) && first.1 + second.1 * 4096 < CODE_MOD as i64 {
                output.push((COPY_LOCAL, first.1 + second.1 * 4096));
                index += 2;
                continue;
            }
            if second.0 == STOREL && (1..(CODE_MOD as i64 - 12582912)).contains(&second.1) {
                if let Some(operation) = STORE_BINARY_OPS.iter().position(|op| *op == first.0) {
                    output.push((STORE_BINARY_BASE + operation as u8, 12582912 + second.1));
                    index += 2;
                    continue;
                }
            }
        }
        // Mutator closures often end with `capture = capture OP parameter`.
        // Authenticate this complete operation once; the runtime still checks
        // revocation after an arithmetic metamethod and before the write.
        if index + 5 < code.len()
            && (2..=4).all(|offset| !targets.contains(&(index + offset)))
            && (5..=6).all(|offset| !branch_targets.contains(&(index + offset)))
        {
            let (left, right, operation, write, empty, ret) = (
                code[index],
                code[index + 1],
                code[index + 2],
                code[index + 3],
                code[index + 4],
                code[index + 5],
            );
            // Empty return tails cannot fail at a separate source location.
            if left.0 == GETUP
                && right.0 == PUSHL
                && (1..256).contains(&left.1)
                && (1..256).contains(&right.1)
                && matches!(operation.0, ADD | SUB | MUL | DIV | MOD | POW)
                && write == (SETUP, left.1)
                && empty.0 == EMPTY
                && ret.0 == RET
            {
                output.push((
                    UPDATE_CAPTURE_RETURN,
                    left.1 + right.1 * 256 + i64::from(operation.0) * 65536,
                ));
                index += 6;
                continue;
            }
        }
        if index + 1 < code.len() && !targets.contains(&(index + 2)) && code[index].1 < 4096 {
            let (first, second) = (code[index], code[index + 1]);
            let fused = match (first.0, second.0) {
                (FORCHECK, JMPIFNOT) => Some(FORTEST),
                (FORNEXT, JMP) => Some(FORSTEP),
                _ => None,
            };
            if let Some(op) = fused {
                if second.1 < 4096 {
                    output.push((op, first.1 + second.1 * 4096));
                    index += 2;
                    continue;
                }
            }
        }
        if index + 2 < code.len()
            && !targets.contains(&(index + 2))
            && !targets.contains(&(index + 3))
        {
            let (left, right, operation) = (code[index], code[index + 1], code[index + 2]);
            // A delayed local read follows an effectful RHS and swaps into
            // the original operand position. Fuse the read/swap/operator
            // without moving the read across the RHS's side effects.
            if matches!(left.0, PUSHL | PUSHCELL | GETUP)
                && right.0 == SWAP
                && (1..1024).contains(&left.1)
                && matches!(
                    operation.0,
                    ADD | SUB | MUL | DIV | MOD | POW | EQ | NE | LT | LE | GT | GE | IDIV
                )
            {
                let mode = match left.0 {
                    PUSHCELL => 2048,
                    GETUP => 3072,
                    _ => 0,
                };
                output.push((operation.0 + 192, left.1 + mode));
                index += 3;
                continue;
            }
            if matches!(left.0, PUSHL | PUSHK | PUSHCELL | GETUP)
                && matches!(right.0, PUSHL | PUSHK | PUSHCELL | GETUP)
                && (1..1024).contains(&left.1)
                && (1..1024).contains(&right.1)
                && matches!(
                    operation.0,
                    ADD | SUB | MUL | DIV | MOD | POW | EQ | NE | LT | LE | GT | GE | CONCAT | IDIV
                )
            {
                let mode = |op| match op {
                    PUSHK => 1024,
                    PUSHCELL => 2048,
                    GETUP => 3072,
                    _ => 0,
                };
                let lhs = left.1 + mode(left.0);
                let rhs = right.1 + mode(right.0);
                let argument = lhs + rhs * 4096;
                if argument < CODE_MOD as i64 {
                    output.push((operation.0 + 128, argument));
                    index += 3;
                    continue;
                }
            }
        }
        if index + 1 < code.len() && !targets.contains(&(index + 2)) {
            let (right, operation) = (code[index], code[index + 1]);
            if right.0 == EMPTY && operation.0 == RET {
                output.push((RETNONE, 0));
                index += 2;
                continue;
            }
            if right.0 == CALL_FIXED && operation.0 == DROP {
                output.push((CALL_NONE, right.1));
                index += 2;
                continue;
            }
            if operation.0 == FIRST {
                let fused = match right.0 {
                    CALL_FIXED => Some(CALL_ONE),
                    CALL => Some(CALL_TUPLE_ONE),
                    METHOD => Some(METHOD_ONE),
                    _ => None,
                };
                if let Some(op) = fused {
                    output.push((op, right.1));
                    index += 2;
                    continue;
                }
            }
            if matches!(right.0, PUSHL | PUSHK | PUSHCELL | GETUP)
                && (1..1024).contains(&right.1)
                && matches!(
                    operation.0,
                    ADD | SUB | MUL | DIV | MOD | POW | EQ | NE | LT | LE | GT | GE | CONCAT | IDIV
                )
            {
                output.push((
                    operation.0 + 64,
                    right.1
                        + match right.0 {
                            PUSHK => 1024,
                            PUSHCELL => 2048,
                            GETUP => 3072,
                            _ => 0,
                        },
                ));
                index += 2;
                continue;
            }
        }
        output.push(code[index]);
        index += 1;
    }
    mapping[code.len() + 1] = output.len() + 1;
    for (op, arg) in &mut output {
        if matches!(*op, JMP | JMPIFNOT | ANDJMP | ORJMP) {
            *arg = mapping[*arg as usize] as i64;
        }
        if matches!(*op, FORTEST | FORSTEP) {
            *arg = *arg % 4096 + mapping[(*arg / 4096) as usize] as i64 * 4096;
        }
        if (COMPARE_BRANCH_BASE..COMPARE_BRANCH_BASE + 6).contains(op) {
            *arg = *arg % 65536 + mapping[(*arg / 65536) as usize] as i64 * 65536;
        }
        if (STACK_COMPARE_BRANCH_BASE..STACK_COMPARE_BRANCH_BASE + 6).contains(op) || *op == LEAF_BRANCH {
            *arg = *arg % 4096 + mapping[(*arg / 4096) as usize] as i64 * 4096;
        }
    }
    let mut output_lines = vec![0; output.len()];
    for (index, line) in lines.iter().enumerate() {
        if mapping[index + 1] > 0 { output_lines[mapping[index + 1] - 1] = *line; }
    }
    *lines = output_lines;
    *code = output;
}

// Two independent limbs bind the prototype key, position, opcode, operand and
// changing nonce. All arithmetic is exact on Lua doubles. As with the shared
// codec this is a client-side tamper check, not a secrecy guarantee on the host.
fn instruction_tag(
    key: u64,
    nonce: u64,
    pc: u64,
    op: u64,
    arg: u64,
    modulus: u64,
    a: u64,
    b: u64,
) -> u64 {
    let tag = (key + nonce + pc * 257) % modulus;
    let tag = (tag * a + op + pc) % modulus;
    (tag * b + arg) % modulus
}

/// Emit a standalone Onyx chunk that decodes its constants through the shared
/// 2-limb codec (independent key), verifies the tape checksum, and runs the
/// stack machine, binding the result to `__onyx`.
pub(crate) fn emit_chunk(program: &OnyxProgram, seed: u64) -> String {
    format!(
        "{}\nlocal __onyx=__onyx_run()\n",
        emit_function(program, seed)
    )
}

fn wire_opcodes(seed: u64) -> [u8; 256] {
    let mut wire = std::array::from_fn(|index| index as u8);
    let mut rng = crate::rng::Rng::new(seed ^ 0x4F50_434F_4445);
    // Physical family ranges have build-specific meanings and alphabets.
    rng.shuffle(&mut wire[1..48]);
    rng.shuffle(&mut wire[48..64]);
    rng.shuffle(&mut wire[112..118]);
    for base in 112..118 { wire[base + 6] = wire[base] + 6; }
    rng.shuffle(&mut wire[124..128]);
    rng.shuffle(&mut wire[240..254]);
    rng.shuffle(&mut wire[254..]);
    // This gap is outside every addressing family. Append the independent
    // shuffle after existing draws so unused programs keep their old alphabet.
    rng.shuffle(&mut wire[NIL_COMPARE_BASE as usize..NIL_COMPARE_BASE as usize + 2]);
    rng.shuffle(&mut wire[CALL_VARARG_ONE as usize..192]);
    for base in 1..48 {
        for (logical, physical) in addressing_modes(seed).iter().enumerate() {
            wire[base + (logical + 1) * 64] = wire[base] + physical;
        }
    }
    wire
}

fn addressing_modes(seed: u64) -> [u8; 3] {
    let mut modes = [64, 128, 192];
    crate::rng::Rng::new(seed ^ 0x4144_4452_4D4F_4445).shuffle(&mut modes);
    modes
}

fn addressing_dispatch(mut runtime: String, seed: u64) -> String {
    let modes = [
        "sp=sp+1 if arg>=3072 then stack[sp]=up[arg-3072][1] elseif arg>=2048 then stack[sp]=locals[arg-2048][1] elseif arg>=1024 then stack[sp]=k(arg-1024) else stack[sp]=locals[arg] end\nop=op-$OFFSET$ arg=0 oldsp=sp",
        "local lhs=arg%4096 local rhs=(arg-lhs)/4096\nsp=sp+1 if lhs>=3072 then stack[sp]=up[lhs-3072][1] elseif lhs>=2048 then stack[sp]=locals[lhs-2048][1] elseif lhs>=1024 then stack[sp]=k(lhs-1024) else stack[sp]=locals[lhs] end\nsp=sp+1 if rhs>=3072 then stack[sp]=up[rhs-3072][1] elseif rhs>=2048 then stack[sp]=locals[rhs-2048][1] elseif rhs>=1024 then stack[sp]=k(rhs-1024) else stack[sp]=locals[rhs] end\nop=op-$OFFSET$ arg=0 oldsp=sp",
        "local rhs=stack[sp]\nif arg>=3072 then stack[sp]=up[arg-3072][1] elseif arg>=2048 then stack[sp]=locals[arg-2048][1] else stack[sp]=locals[arg] end\nsp=sp+1 stack[sp]=rhs\nop=op-$OFFSET$ arg=0 oldsp=sp",
    ];
    for (body, physical) in modes.iter().zip(addressing_modes(seed)) {
        runtime = runtime.replace(&format!("$ADDRESS_{physical}$"), &body.replace("$OFFSET$", &physical.to_string()));
    }
    runtime
}

fn order_handlers(mut runtime: String, programs: &[&OnyxProgram], seed: u64) -> String {
    fn tree(items: &[(u8, String)]) -> String {
        if items.is_empty() { return "__onyx_fail(\"ONYX_OP\")".into(); }
        if items.len() <= 8 {
            let mut output = items.iter().enumerate().map(|(index, (op, body))| {
                format!("{} op==__onyx_wire_{op}__ then {body}", if index == 0 { "if" } else { "elseif" })
            }).collect::<Vec<_>>().join("\n");
            output.push_str("\nelse __onyx_fail(\"ONYX_OP\") end");
            return output;
        }
        let mid = items.len() / 2;
        format!("if op<__onyx_wire_{}__ then\n{}\nelse\n{}\nend", items[mid].0, tree(&items[..mid]), tree(&items[mid..]))
    }
    fn weights(program: &OnyxProgram, totals: &mut [u64; 256]) {
        let mut depth = vec![0i32; program.code.len() + 1];
        for (index, &(op, arg)) in program.code.iter().enumerate() {
            let target = if op == FORSTEP { arg / 4096 } else if op == JMP { arg } else { 0 };
            if target > 0 && target as usize <= index + 1 {
                depth[target as usize - 1] += 1;
                depth[index + 1] -= 1;
            }
        }
        let mut active = 0;
        for (index, &(op, _)) in program.code.iter().enumerate() {
            active += depth[index];
            let base = if (COMPARE_BRANCH_BASE..=TUPLE_WRITE).contains(&op)
                || (NIL_COMPARE_BASE..NIL_COMPARE_BASE + 2).contains(&op) || op==CALL_VARARG_ONE { op }
                else if (64..240).contains(&op) { op % 64 } else { op };
            totals[base as usize] += 1 << (active.max(0) as u32 * 5).min(20);
        }
        for child in &program.children { weights(child, totals); }
    }
    let mut totals = [0u64; 256];
    for program in programs { weights(program, &mut totals); }
    // A family unused by every authenticated prototype adds neither emitted
    // code nor comparisons to hot numeric/call/iteration dispatches.
    for (used, begin, end) in [
        (totals[LEAF_BRANCH as usize] > 0, "   elseif op==124 then", "   elseif op>=112 and op<=123 then"),
        (totals[COMPARE_BRANCH_BASE as usize..=STACK_COMPARE_BRANCH_BASE as usize + 5].iter().any(|weight| *weight > 0), "   elseif op>=112 and op<=123 then", "   elseif op==125 then"),
        (totals[RETURN_EXPANDED_STACK as usize]>0,"   elseif op==125 then","   elseif op==126 then"),
        (totals[RETURN_FIXED_STACK as usize]>0,"   elseif op==126 then","   elseif op==127 then"),
        (totals[TUPLE_WRITE as usize]>0,"   elseif op==127 then","   elseif op==176 or op==177 then"),
        (totals[NIL_COMPARE_BASE as usize..NIL_COMPARE_BASE as usize + 2].iter().any(|weight|*weight>0),"   elseif op==176 or op==177 then","   elseif op==178 then"),
        (totals[CALL_VARARG_ONE as usize]>0,"   elseif op==178 then","   elseif op>=240 then"),
    ] {
        if !used {
            let start = runtime.find(begin).expect("Onyx conditional family");
            let finish = runtime[start..].find(end).expect("Onyx conditional family boundary") + start;
            runtime.replace_range(start..finish, "");
        }
    }
    let start = runtime.find("   if op==1 then").expect("Onyx handler start");
    let end = runtime[start..].find("\n   else __onyx_fail(\"ONYX_OP\") end").unwrap() + start;
    let mut handlers = runtime[start + "   if ".len()..end]
        .split("\n   elseif ")
        .map(|handler| {
            let condition = handler.split(" then").next().unwrap();
            let weight = condition.split("op==").skip(1)
                .filter_map(|part| part.split_whitespace().next()?.parse::<usize>().ok())
                .map(|op| totals[op]).sum::<u64>();
            (handler.to_owned(), weight)
        }).collect::<Vec<_>>();
    // Only handlers absent from every authenticated prototype are omitted.
    handlers.retain(|(_, weight)| *weight > 0);
    crate::rng::Rng::new(seed ^ 0x4841_4E44_4C45).shuffle(&mut handlers);
    handlers.sort_by_key(|(_, weight)| std::cmp::Reverse(*weight));
    let mut ordered = handlers.iter().enumerate().map(|(index, (body, _))| {
        format!("   {}{body}", if index == 0 { "if " } else { "elseif " })
    }).collect::<Vec<_>>().join("\n");
    let suffix = "\n   else __onyx_fail(\"ONYX_OP\") end";
    if seed & 1 == 1 {
        let wire = wire_opcodes(seed);
        let hot = handlers.len().min(2);
        ordered = handlers[..hot].iter().enumerate().map(|(index, (body, _))| {
            format!("{}{}", if index == 0 { "if " } else { "elseif " }, body)
        }).collect::<Vec<_>>().join("\n");
        let mut cold = Vec::new();
        for (handler, _) in &handlers[hot..] {
            let (condition, body) = handler.split_once(" then").expect("Onyx handler condition");
            for op in condition.split("op==").skip(1).filter_map(|part| part.split_whitespace().next()?.parse::<usize>().ok()) {
                cold.push((wire[op], body.to_owned()));
            }
        }
        cold.sort_by_key(|(op, _)| *op);
        if hot > 0 { ordered.push_str("\nelse\n"); }
        ordered.push_str(&tree(&cold));
        if hot > 0 { ordered.push_str("\nend"); }
    } else { ordered.push_str(suffix); }
    runtime.replace_range(start..end + suffix.len(), &ordered);
    runtime
}

/// Emit a factory plus a default callable, with cleared frames per call.
/// `__onyx_factory(guard, on_revoke)` returns (callable, revoke). A supplied guard
/// must return true; denial or an error irreversibly revokes this instance. Both
/// hooks must be trusted and bounded. Notification errors never restore access.
/// The production shared-owner binding and lexical capture analysis are still
/// required before pipeline routing; the default QA instance has no outer guard.
fn instruction_fields(seed: u64) -> [usize; 5] {
    let mut fields = [1, 2, 3, 4, 5];
    crate::rng::Rng::new(seed ^ 0x4F4E_5958_4649_454C).shuffle(&mut fields);
    fields
}

fn prototype(program: &OnyxProgram, seed: u64, wire: &[u8; 256], fields: &[usize; 5]) -> String {
    assert!(
        program.external.is_none(),
        "mixed VM boundaries require production compiler binding"
    );
    let key = (0x004E_5958u64 ^ seed.rotate_left(13)) % CODE_MOD;
    let codec_seed = (0x004F_4E59u64 ^ seed.rotate_left(29)) % CODE_MOD;
    let records = vm_codec::seal_constants(&program.constants, key, codec_seed);
    let auth1 = (seed.rotate_left(19) ^ 0x4155_5448) % CODE_MOD;
    let auth2 = (seed.rotate_left(41) ^ 0x4F4E_5958) % 15_485_863;
    let c1 = auth1 % 251 + 17;
    let c2 = auth2 % 241 + 29;
    let plain = program
        .code
        .iter()
        .map(|(op, arg)| {
            let semantic = *op;
            let op = u64::from(wire[*op as usize]);
            let arg = arg.rem_euclid(CODE_MOD as i64) as u64;
            // The fused captured update's operation is an opcode too. Keep
            // logical frontend arguments intact; bind its selector at emission.
            let arg = if semantic == UPDATE_CAPTURE_RETURN {
                let kind = (arg / 65_536) as usize;
                assert!((ADD as usize..=POW as usize).contains(&kind), "captured update operation");
                arg % 65_536 + u64::from(wire[kind]) * 65_536
            } else { arg };
            vec![op as i64, arg as i64]
        }).collect::<Vec<_>>();
    let binding = format!("{key}:{codec_seed}:{auth1}:{auth2}:{c1}:{c2}");
    let compact = if plain.len() >= PACKED_CODE_MIN { crate::cell_vm::record::bootstrap_packet_bound(&plain, seed ^ 0x4F4E_5958_424F_4F54, key, &binding)
        .expect("verified Onyx words must fit bootstrap transport")
        .filter(|packet| packet.len() + 16_384 < program.code.len() * 30) } else { None };
    let tape = if let Some(packet) = compact {
        if std::env::var_os("LUARIS_PROFILE").is_some() {eprintln!("[profile] Onyx code bootstrap: {} instructions, {} packet bytes",plain.len(),packet.len());}
        packet
    } else {
    let tape = plain.iter().enumerate().map(|(i, words)| {
            let pc = i as u64 + 1;
            let nonce = vm_codec::instruction_nonce(seed ^ 0x4F4E_5958, i + 1);
            let (op,arg) = (words[0] as u64,words[1] as u64);
            let t1 = instruction_tag(auth1, nonce, pc, op, arg, CODE_MOD, 263, 269);
            let t2 = instruction_tag(auth2, nonce, pc, op, arg, 15_485_863, 271, 277);
            let logical = [(op + nonce * c1) % CODE_MOD, (arg + nonce * c2) % CODE_MOD, nonce, t1, t2];
            let mut physical = [0; 5];
            for (value, position) in logical.iter().zip(fields) { physical[*position - 1] = *value; }
            physical
        })
        .collect::<Vec<_>>();
    format!("{{{}}}",(0..5).map(|field| format!("{{{}}}", tape.iter().map(|row| row[field].to_string()).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","))
    };
    let children = program
        .children
        .iter()
        .enumerate()
        .map(|(i, p)| prototype(p, seed.rotate_left(7) ^ ((i as u64 + 1) * 7919), wire, fields))
        .collect::<Vec<_>>()
        .join(",");
    let captures = program
        .captures
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let cells = program
        .cell_slots
        .iter()
        .map(|slot| format!("[{slot}]=true"))
        .collect::<Vec<_>>()
        .join(",");
    // Native iteration is an intrinsic, not a coroutine or a source fallback.
    // The loop body remains bytecode. Native dispatch preserves protected
    // __iter/__call metatables, yield behavior and the caller's thread.
    let arities = program
        .code
        .iter()
        .filter(|(op, _)| *op == ITERATE)
        .map(|(_, arg)| *arg)
        .collect::<std::collections::BTreeSet<_>>();
    let iterators = arities.into_iter().map(|arity| {
        let names=(1..=arity).map(|i|format!("_onyx_iter_{i}")).collect::<Vec<_>>().join(",");
        let bindings=(1..=arity).map(|i|format!("values[0][{i}]=_onyx_iter_{i}")).collect::<Vec<_>>().join(" ");
        format!("[{arity}]=function(values,body) for {names} in unpack(values,1,values.n) do check() values[0].n={arity} {bindings} if body(values[0]) then return end end end")
    }).collect::<Vec<_>>().join(",");
    let external = program.external_factory.as_deref().unwrap_or("nil");
    let lines = if program.source_lines.iter().any(|line| *line > 0) {
        format!("{{{}}}", program.source_lines.iter().map(usize::to_string).collect::<Vec<_>>().join(","))
    } else { "nil".to_owned() };
    let terminal_update = program.code.first().is_some_and(|&(op, _)| op == UPDATE_CAPTURE_RETURN);
    format!("{{key={key},seed={codec_seed},auth={{{auth1},{auth2},{c1},{c2}}},constants={{{records}}},code={tape},children={{{children}}},captures={{{captures}}},cells={{{cells}}},iterators={{{iterators}}},lines={lines},external={external},parameters={},vararg={},terminal_update={terminal_update},intense={}}}",program.parameters,program.has_vararg,program.intense_structure)
}

fn emit_runtime(programs: &[&OnyxProgram], seed: u64, prototype_source: &str, free_source: &str, admission: bool) -> String {
    fn collect<'a>(program: &'a OnyxProgram, all: &mut Vec<&'a OnyxProgram>) {
        all.push(program);
        for child in &program.children { collect(child, all); }
    }
    let mut all = Vec::new();
    for program in programs { collect(program, &mut all); }
    let packed_code = all.iter().any(|p| p.code.len() >= PACKED_CODE_MIN);
    let uses = |opcode| all.iter().any(|p| p.code.iter().any(|&(op, _)| op == opcode));
    let codec = if admission { vm_codec::compact_integer_runtime("__onyx_codec", "__onyx_fail", seed ^ 0x0001_4B1D) }
        else { vm_codec::literal_runtime_for_pool("__onyx_codec", "__onyx_fail", seed ^ 0x0001_4B1D, all.iter().flat_map(|p| &p.constants)) };
    let iteration = programs.iter().any(|p| p.has_iteration());
    let expanded_return=(0..=8).map(|count| {
        let mut values=(0..count).map(|index|format!("stack[base+{index}]")).collect::<Vec<_>>();
        values.push("unpack(tail,1,tail.n)".to_owned());
        let returned=values.join(",");
        format!("{} arg=={count} then {}",if count==0{"if"}else{"elseif"},if iteration{format!("return nil,tuple({returned})")}else{format!("return {returned}")})
    }).collect::<Vec<_>>().join(" ")+" else __onyx_fail(\"ONYX_RETURN\") end";
    let fixed_return=if iteration {"return nil,tuple(unpack(stack,sp-arg+1,sp))"} else {"return unpack(stack,sp-arg+1,sp)"};
    let wire = wire_opcodes(seed);
    let sized_tables = all.iter().any(|p| p.code.iter().any(|&(op, arg)| op == NEWTABLE && arg != 0));
    let mut source = include_str!("onyx_runtime.lua").replace("\r\n", "\n")
        .replace(" $ITERATION$", if iteration { include_str!("onyx_iteration.lua") } else { "" })
        .replace("$NUMERIC_FOR$", if uses(FORPREP) { include_str!("numeric_for.lua") } else { "nil" })
        .replace("$TABLES$", if sized_tables { TABLE_SHAPE_RUNTIME } else { "nil" });
    if !sized_tables { source = source.replace("if arg==0 then stack[sp]={} else stack[sp]=newtable(arg) end", "stack[sp]={}"); }
    // Luau owns `//` and its `__idiv` metamethod; Lua 5.1 has neither, so a
    // build that never floor-divides keeps the portable spelling in dead arms.
    let floor_divides = all.iter().any(|p| p.code.iter().any(|&(op, _)| matches!(op, IDIV | 111 | 175 | 239 | 253)));
    if floor_divides && crate::cell_vm::native::native_floor_divide() { source = source.replace("math.floor(stack[sp]/b)", "stack[sp]//b").replace("math.floor(a/b)", "a//b"); }
    if !admission {
        if !uses(INTERPOLATE) {
            let start = source.find(" local interpolate=string.format\n").expect("Onyx interpolation helper");
            let finish = source[start..].find(" check()\n $CODEC$").expect("Onyx codec boundary") + start;
            source.replace_range(start..finish, "");
        }
        if !uses(UPDATE_CAPTURE_RETURN) {
            let start = source.find(" local function update_capture(").expect("Onyx capture helper");
            let finish = source[start..].find(" local function mapped_error(").expect("Onyx error helper boundary") + start;
            source.replace_range(start..finish, "");
            let start = source.find("  if policy.terminal_update then\n").expect("Onyx terminal update path");
            let finish = source[start..].find("  local frame=policy.frame\n").expect("Onyx frame boundary") + start;
            source.replace_range(start..finish, "");
        }
        if all.iter().all(|p| p.free_names.is_empty()) {
            let start = source.find(" local function roots(external)\n").expect("Onyx roots helper");
            let finish = source[start..].find(" local rootup=roots(external)\n").expect("Onyx roots boundary") + start;
            source.replace_range(start..finish, " local function roots(external) return own({}) end\n");
        }
        if all.iter().all(|p| p.cell_slots.is_empty()) && !uses(DECLARE) {
            source = source.replace(" local function cell(value) return own({value}) end\n", "")
                .replace("if policy.cells[i] then locals[i]=cell(value) else locals[i]=value end", "locals[i]=value");
        }
        if !uses(VARARGS) && !uses(CALL_VARARG_ONE) {
            source = source.replace("  if policy.vararg then varargs=tuple(select(policy.parameters+1,...)) end\n", "");
        }
        if !all.iter().any(|p| p.has_source_lines()) {
            let start = source.find(" local function mapped_error(").expect("Onyx error helper");
            let finish = source[start..].find(" local invoke\n").expect("Onyx invoke boundary") + start;
            source.replace_range(start..finish, " local function mapped_error(policy,pc,reason) raise(reason,0) end\n");
            source = source.replace(" local type_of,find,number=type,string.find,tonumber\n", if packed_code {" local type_of,number=type,tonumber\n"}else{" local number=tonumber\n"});
        }
    }
    if admission {
        // These capabilities are absent from the validated compiler-owned
        // arithmetic kernel. The common authenticated execute/invoke/revoker
        // remains intact; no customer interpreter takes this specialization.
        let start = source.find(" local interpolate=string.format\n").expect("Onyx interpolation helper");
        let finish = source[start..].find(" check()\n $CODEC$").expect("Onyx codec boundary") + start;
        source.replace_range(start..finish, "");
        let start = source.find(" local names=$FREE$\n").expect("Onyx free-name list");
        let finish = source[start..].find(" local function update_capture(").expect("Onyx capture helper boundary") + start;
        source.replace_range(start..finish, " local rootup=own({})\n");
        let start = source.find(" local function update_capture(").expect("Onyx capture helper");
        let finish = source[start..].find(" local function mapped_error(").expect("Onyx error helper boundary") + start;
        source.replace_range(start..finish, "");
        let start = source.find("  if policy.terminal_update then\n").expect("Onyx terminal update path");
        let finish = source[start..].find("  local frame=policy.frame\n").expect("Onyx frame boundary") + start;
        source.replace_range(start..finish, "");
        source = source.replace("invoke(prototypes,roots(external),...)", "invoke(prototypes,rootup,...)");
    }
    let bootstrap = if packed_code {
        include_str!("onyx_bootstrap.lua").replace("\r\n", "\n")
            .replace("__BOOTSTRAP__", &crate::cell_vm::record::bootstrap_factory())
            .replace("__FIELDS__", &instruction_fields(seed).iter().map(usize::to_string).collect::<Vec<_>>().join(","))
    } else { String::new() };
    source=source.replace("$BOOTSTRAP$",&bootstrap).replace("$UNPACK_CODE$",if packed_code {"if p.code[10]==3 then p.code=unpack_code(p) end"}else{""});
    let mut runtime = order_handlers(addressing_dispatch(source, seed), programs, seed)
        .replace("$TRACK_SOURCE_PC$", if programs.iter().any(|p| p.has_source_lines()) { "if policy.lines then frame[5]=pc end" } else { "" })
        .replace("$DISPATCH_START$", if iteration {
            "local function dispatch(start,limit)\nlocal pc,n=start,policy.n\nlocal state=policy.auth[1]\nlocal witness=(start*131+state)%16777213"
        } else {
            "local pc,n=1,policy.n\nlocal state=policy.auth[1]\nlocal witness=(131+state)%16777213"
        })
        .replace("$DISPATCH_BOUNDARY$", if iteration { "if limit and (pc<start or pc>=limit) then return pc end" } else { "" })
        .replace("$RETURN_TUPLE$", if iteration { "return nil,stack[sp]" } else { "local values=stack[sp] return unpack(values,1,values.n)" })
        .replace("$RETURN_ONE$", if iteration { "return nil,tuple(stack[sp])" } else { "return stack[sp]" })
        .replace("$RETURN_NONE$", if iteration { "return nil,tuple()" } else { "return" })
        .replace("$RETURN_EXPANDED_STACK$",&format!("local tail=stack[sp] local base=sp-arg {expanded_return}"))
        .replace("$RETURN_FIXED_STACK$",&format!("if arg<0 or arg>16 then __onyx_fail(\"ONYX_RETURN\") end {fixed_return}"))
        .replace("$READ_INSTRUCTION$", include_str!("onyx_reader.lua"))
        .replace("$INTENSE_CHECK$", if programs.iter().any(|program| program.intense_structure) { "if witnesses and witnesses[pc]~=(ins[1]*c2+ins[2]*c1+ins[4]*97+ins[5]*101+nonce*103+pc)%16776199 then __onyx_fail(\"ONYX_STRUCTURE\") end" } else { "" })
        .replace("$INTENSE_UPDATE$", if programs.iter().any(|program| program.intense_structure) { "if witnesses then witnesses[pc]=(ins[1]*c2+ins[2]*c1+ins[4]*97+ins[5]*101+fresh*103+pc)%16776199 end" } else { "" })
        .replace("$COLUMN_SETUP$", "local column1,column2,column3,column4,column5=code[1],code[2],code[3],code[4],code[5] local offset1,offset2=offsets[1],offsets[2]")
        .replace("$READER_SETUP$", if iteration { "local read=policy.read or reader(policy) policy.read=read" } else { "" })
        .replace("$DISPATCH_FINISH$", if iteration { "end\nlocal target,values=dispatch(1)\nif target then __onyx_fail(\"ONYX_FLOW\") end\nreturn unpack(values,1,values.n)" } else { "" })
        .replace("exitop~=20 ", &format!("exitop~={} ", wire[JMP as usize]));
    for (semantic, encoded) in wire.iter().enumerate() {
        runtime = runtime.replace(&format!("op=={semantic} "), &format!("op==__onyx_wire_{encoded}__ "));
    }
    for encoded in 0..256 { runtime = runtime.replace(&format!("__onyx_wire_{encoded}__"), &encoded.to_string()); }
    runtime=runtime.replace("else value=a^b end", "elseif kind==9 then value=a^b else __onyx_fail(\"LUARIS_VM_CAPTURE\") end");
    for kind in ADD..=POW {
        runtime=runtime.replace(&format!("kind=={kind} "),&format!("kind==__onyx_capture_{}__ ",wire[kind as usize]));
    }
    for encoded in 0..64 {runtime=runtime.replace(&format!("__onyx_capture_{encoded}__"),&encoded.to_string());}
    // The factory specializes every read/write to its own record schema;
    // there is no extra lookup or conversion on the dispatch hot path.
    for (logical, physical) in instruction_fields(seed).iter().enumerate() {
        runtime = runtime.replace(&format!("ins[{}]", logical + 1), &format!("column{physical}[pc]"));
        runtime = runtime.replace(&format!("boot[{}]", logical + 1), &format!("code[$FIELD_{physical}$][pc]"));
    }
    for physical in 1..=5 { runtime = runtime.replace(&format!("$FIELD_{physical}$"), &physical.to_string()); }
    runtime.replace("$UPDATE_OPCODE$", &wire[UPDATE_CAPTURE_RETURN as usize].to_string())
        .replace("$CODEC$", &codec)
        .replace("$PROTOTYPES$", prototype_source)
        .replace("$FREE$", free_source)
}

fn free_names(program: &OnyxProgram) -> String {
    assert_eq!(program.free_names.len(),program.capture_access.len(),"capture permission count");
    if program.free_names.is_empty() {return "{}".into();}
    let mut entries=program.free_names.iter().map(|name|format!("\"{name}\"")).collect::<Vec<_>>();
    entries.push(format!("[0]={{{}}}",program.capture_access.iter().map(u8::to_string).collect::<Vec<_>>().join(",")));
    format!("{{{}}}",entries.join(","))
}

pub(crate) fn emit_function(program: &OnyxProgram, seed: u64) -> String {
    emit_runtime(&[program], seed, &prototype(program, seed, &wire_opcodes(seed), &instruction_fields(seed)), &free_names(program), false)
}

/// A real Onyx interpreter with only capabilities reachable from an owned
/// admission kernel. Ineligible kernels are rejected before emitting output.
pub(crate) fn emit_admission_function(program: &OnyxProgram, seed: u64) -> Option<String> {
    let eligible = program.children.is_empty() && program.free_names.is_empty()
        && program.captures.is_empty() && program.cell_slots.is_empty()
        && program.external.is_none() && program.external_factory.is_none()
        && !program.has_vararg && !program.has_iteration() && !program.has_source_lines()
        && !program.code.iter().any(|(op, _)| matches!(*op, INTERPOLATE | UPDATE_CAPTURE_RETURN))
        && program.constants.iter().all(|literal| literal.parse::<u64>().is_ok_and(|value| value < 16_777_216));
    eligible.then(|| emit_runtime(&[program], seed, &prototype(program, seed, &wire_opcodes(seed), &instruction_fields(seed)), "{}", true))
}

/// Share compiled interpreter code while keeping each prototype's mutable
/// policies, generations, frames and revocation state private to its instance.
pub(crate) fn emit_shared_factory(programs: &[&OnyxProgram], seed: u64) -> String {
    assert!(!programs.is_empty());
    assert!(programs.iter().all(|p| p.has_iteration() == programs[0].has_iteration()));
    let source = emit_runtime(programs, seed, "__onyx_prototypes", "__onyx_names", false)
        .replace("return function(guard,on_revoke,external,registry,before_revoke,trusted_guard)",
                 "return function(guard,on_revoke,external,registry,before_revoke,trusted_guard,__onyx_build)")
        .replace("local prototypes=__onyx_prototypes", "local prototypes,names=__onyx_build(check,unpack)")
        .replace("local names=__onyx_names", "")
        .replace("local __onyx_run,__onyx_revoke=__onyx_factory()", "");
    // Prototype builders (including foreign/customer AST) are still placeholders
    // here. Only the shared compiler-owned interpreter enters this binding pass.
    luaris_ast::print(&vm_codec::bind_runtime_type_literals(
        luaris_ast::parse(&source).expect("owned Onyx shared factory"),
        seed ^ 0x4f4e_5958_5459_5045,
    ))
}

pub(crate) fn emit_prototype_builder(program: &OnyxProgram, seed: u64, factory_seed: u64) -> String {
    // Iterator drivers capture the instance's guard and portable unpack here.
    format!("function(check,unpack) return {},{} end", prototype(program,seed,&wire_opcodes(factory_seed), &instruction_fields(factory_seed)), free_names(program))
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::parse;
    use std::process::Command;

    #[test]
    fn capture_permissions_track_direct_transitive_shadowed_and_native_access_before_fusion() {
        let cases=[
            ("return outside_read",vec![("outside_read",1)]),
            ("outside_write=7",vec![("outside_write",2)]),
            ("outside_rw=outside_rw+1",vec![("outside_rw",3)]),
            ("return function() return function() outside_write=7 end end",vec![("outside_write",2)]),
            ("local before=outside local outside=0 return function() outside=outside+1 return before,outside end",vec![("outside",1)]),
            ("return function() return function(--[[!luaris:function:vm:none]]) return outside_native end end",vec![("outside_native",3)]),
            ("outside_table.value=7 return outside_table",vec![("outside_table",1)]),
        ];
        for (source,expected) in cases {
            let mut program=compile_block(parse(source).unwrap().nodes()).unwrap();
            let expected=expected.into_iter().map(|(name,access)|(name.to_owned(),access)).collect::<std::collections::BTreeMap<_,_>>();
            let actual=program.free_names.iter().cloned().zip(program.capture_access.iter().copied()).collect::<std::collections::BTreeMap<_,_>>();
            assert_eq!(actual,expected,"{source}");
            let before=program.capture_access.clone();
            program.prepare_external(&mut |_,_|"function() return function() end end".into());
            assert_eq!(program.capture_access,before,"native AST consumption must retain permissions");
        }
        let read=compile_block(parse("return outside+7").unwrap().nodes()).unwrap();
        assert!(!read.code.iter().any(|row|row.0==GETUP));assert_eq!(read.capture_access,[1]);
        let update=compile_block(parse("local function change(x) outside=outside+x end return change").unwrap().nodes()).unwrap();
        assert_eq!(update.children[0].code[0].0,UPDATE_CAPTURE_RETURN);assert_eq!(update.capture_access,[3]);
        let tuple=compile_block(parse("return function(...) outside,other=... return outside end").unwrap().nodes()).unwrap();
        assert!(tuple.children[0].code.iter().any(|row|row.0==TUPLE_WRITE));
        assert_eq!(tuple.children[0].capture_access,[3,2]);
    }

    #[test]
    fn capture_permissions_bridge_denies_ungranted_access_and_escaped_reads_after_owner_stop() {
        use super::language::tests::execute;
        let bridge=capture_bridge(&["ro".into(),"wo".into(),"rw".into()],&[1,2,3],"slot","write","value","alive");
        let guarded=capture_bridge(&["secret".into()],&[1],"slot","write","value","alive");
        let source=format!(r#"local ro,wo,rw=11,22,33 local alive=true local bridge={bridge}
assert(bridge(1,false)==11 and bridge(2,false)==nil and bridge(3,false)==33)
bridge(1,true,99) assert(ro==11)
bridge(2,true,nil) bridge(3,true,false) assert(wo==nil and rw==false and bridge(3,false)==false)
alive=false assert(bridge(1,false)==nil and bridge(3,false)==nil)
bridge(2,true,99) bridge(3,true,99) assert(ro==11 and wo==nil and rw==false)
local guarded={guarded} local calls=0
setfenv(guarded,setmetatable({{}},{{__index=function(_,key) assert(key=='secret') calls=calls+1 alive=false return 123 end}}))
alive=true assert(guarded(1,false)==nil and not alive and calls==1)
return true"#);
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn capture_permissions_root_proxies_deny_raw_shadow_and_direct_environment_escalation() {
        use super::language::tests::execute;
        let program=compile_block(parse("outside_write=outside_read outside_rw=outside_rw+1 return outside_rw").unwrap().nodes()).unwrap();
        let indices=["outside_read","outside_write","outside_rw"].map(|name|program.free_names.iter().position(|actual|actual==name).unwrap()+1);
        let code=emit_function(&program,73).replace(" local rootup=roots(external)\n"," local rootup=roots(external) exportCaptureRoots(rootup)\n");
        assert!(code.contains("exportCaptureRoots(rootup)"));
        let source=format!(r#"outside_read=11 outside_write=22 outside_rw=33 local roots
exportCaptureRoots=function(value) roots=value end
{code}
local ro,wo,rw=roots[{}],roots[{}],roots[{}]
assert(ro[1]==11 and wo[1]==nil and rw[1]==33)
ro[1]=99 assert(outside_read==11 and ro[1]==11 and rawget(ro,1)==nil)
wo[1]=nil rw[1]=false assert(outside_write==nil and outside_rw==false and rw[1]==false)
rw[1]=33 assert(__onyx_run()==34 and outside_write==11 and rw[1]==34)
__onyx_revoke('test') local ok,reason=pcall(function() return ro[1] end)
assert(not ok and reason=='ONYX_REVOKED')
ok=pcall(function() wo[1]=99 end) assert(not ok and outside_write==11 and rawget(wo,1)==nil)
return true"#,indices[0],indices[1],indices[2]);
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn functions_are_prepared_on_first_call_and_verified_before_their_first_instruction() {
        use crate::onyx_vm::language::tests::execute;
        let body="trace[#trace+1]='before' local function child(x) trace[#trace+1]='child' return x+1 end \
            local function never(x) trace[#trace+1]='never' return x end \
            local r=child(41) trace[#trace+1]='after' return r";
        let program=compile_block(luaris_ast::parse(body).unwrap().nodes()).unwrap();
        for seed in [73,334462] {
            let code=emit_function(&program,seed);
            let counted=code.replacen("local function prepare(p)\n","local function prepare(p)\n audit_prepared=audit_prepared+1\n",1);
            assert_ne!(code,counted);
            let field=instruction_fields(seed)[0];
            let tampered=code.replacen(" prepare(prototypes)\n",&format!(
                " prepare(prototypes)\n local victim=policies[prototypes].children[1] victim.code[{field}][1]=victim.code[{field}][1]+1\n"),1);
            assert_ne!(code,tampered);
            for lua51 in [false,true] {
                // Only the root and the called child are ever prepared.
                assert_eq!(execute(&format!("trace={{}} audit_prepared=0 {counted}\nlocal r=__onyx_run() return r,table.concat(trace,','),audit_prepared"),lua51),
                    execute("return 42,'before,child,after',2",lua51),"seed {seed} lua51 {lua51}");
                // A corrupted child fails closed at its first call, before any of its body runs.
                assert_eq!(execute(&format!("trace={{}} local ok,reason=pcall(function() {tampered} return __onyx_run() end) return ok,tostring(reason),table.concat(trace,',')"),lua51),
                    execute("return false,'ONYX_CODE','before'",lua51),"seed {seed} lua51 {lua51}");
            }
        }
    }

    #[test]
    fn packed_onyx_bootstrap_preserves_results_bindings_and_warm_integrity() {
        use crate::onyx_vm::language::tests::execute;
        let body=format!("local n=0 {} return n,nil,false", "n=n+1 ".repeat(1152));
        let mut program=compile_block(luaris_ast::parse(&body).unwrap().nodes()).unwrap();
        assert!(program.code.len()>=PACKED_CODE_MIN);
        for seed in [73,334462] { for intense in [false,true] {
            program.intense_structure=intense;
            let proto=prototype(&program,seed,&wire_opcodes(seed),&instruction_fields(seed));
            for lua51 in [false,true] {
                assert_eq!(execute(&format!("local p={proto} return p.code[10]==3"),lua51),execute("return true",lua51));
                let code=emit_function(&program,seed);
                assert_eq!(execute(&format!("{code}\nreturn __onyx_run()"),lua51),execute(&body,lua51));
                let field=instruction_fields(seed)[0];
                let tampered=code.replacen(" prepare(prototypes)\n",&format!(" prepare(prototypes)\n prototypes.code[{field}][1]=prototypes.code[{field}][1]+1\n"),1);
                assert_ne!(code,tampered);
                assert_eq!(execute(&format!("local ok,reason=pcall(function() {tampered} return __onyx_run() end) return ok,tostring(reason)"),lua51),execute("return false,'ONYX_CODE'",lua51));
            }
        }}
        for edit in [
            "p.key=(p.key+1)%16777213",
            "p.seed=(p.seed+1)%16777213",
            "p.auth[1]=(p.auth[1]+19)%16777213 p.auth[2]=(p.auth[2]-17)%15485863",
            "p.auth[3]=p.auth[3]+1",
            "local text=p.code[1][1] p.code[1][1]=(string.sub(text,1,1)=='!' and '#' or '!')..string.sub(text,2)",
            "p.code[15]='!'..string.sub(p.code[15],2)",
        ] {
            let seed=73;
            let proto=prototype(&program,seed,&wire_opcodes(seed),&instruction_fields(seed));
            let source=format!("(function() local p={proto} {edit} return p end)()");
            let code=emit_runtime(&[&program],seed,&source,"{}",false);
            for lua51 in [false,true] {
                assert_eq!(execute(&format!("local ok,reason=pcall(function() {code} return __onyx_run() end) return ok,tostring(reason)"),lua51),execute("return false,'ONYX_CODE'",lua51),"{edit}/{lua51}");
            }
        }
    }

    #[test]
    fn packed_onyx_bootstrap_callback_denial_cannot_repopulate_owned_state() {
        use crate::onyx_vm::language::tests::execute;
        let body=format!("local n=0 {} return n", "n=n+1 ".repeat(1152));
        let program=compile_block(luaris_ast::parse(&body).unwrap().nodes()).unwrap();
        let factory=emit_shared_factory(&[&program],73)
            .replacen("local function unpack_code(p)\n", "local function unpack_code(p)\n phase=true\n",1)
            .replacen(" check() return code\nend", " check() phase=false return code\nend",1);
        assert!(factory.contains("phase=true") && factory.contains("phase=false"));
        let prototype=emit_prototype_builder(&program,73,73);
        let source=format!(r#"local env=getfenv(0) local originalType,originalString=type,string local originalByte=string.byte
local alive,phase=true,false local registry local calls={{byte=0,type=0,own=0,guard=0}} local after=0 local stopKind,stopAt
local function observe(kind)
 if not phase then return end
 if not alive then after=after+1 error('CALLBACK_AFTER_DENIAL',0) end
 calls[kind]=calls[kind]+1
 if kind==stopKind and calls[kind]==stopAt then alive=false for object in pairs(registry) do for k in pairs(object) do object[k]=nil end end end
end
local function create(kind,at)
 alive=true phase=false after=0 calls={{byte=0,type=0,own=0,guard=0}} stopKind,stopAt=kind,at
 registry=setmetatable({{}},{{__newindex=function(t,k,v) rawset(t,k,v) observe('own') end}})
 env.type=function(value) local result=originalType(value) observe('type') return result end
 local strings={{}} for k,v in pairs(originalString) do strings[k]=v end
 strings.byte=function(text,index) local value=originalByte(text,index) observe('byte') return value end env.string=strings
 {factory}
 local ok,result=pcall(__onyx_factory,function() if alive then observe('guard') end return alive end,nil,nil,registry,nil,true,{prototype})
 env.type=originalType env.string=originalString return ok,result
end
local ok,result=create() assert(ok,tostring(result)) local maximum=calls
for _,kind in ipairs({{'byte','type','own','guard'}}) do
 assert(maximum[kind]>0,kind) local cuts={{maximum[kind]-1,maximum[kind]}}
 for at=1,math.min(32,maximum[kind]) do cuts[#cuts+1]=at end
 for part=1,16 do cuts[#cuts+1]=math.floor(maximum[kind]*part/17)+1 end
 for _,at in ipairs(cuts) do
  local ok,result=create(kind,at) assert(not ok and result=='ONYX_REVOKED',kind..'/'..at..': '..tostring(result))
  assert(after==0,'late callback') for object in pairs(registry) do assert(next(object)==nil,'republished owned state') end
 end
end return true"#);
        for lua51 in [false,true] {assert_eq!(execute(&source,lua51),execute("return true",lua51));}
    }

    #[test]
    fn routing_work_reuses_exact_eligibility_and_counts_only_own_lowered_code() {
        struct Bodies(Vec<FunctionBody>);
        impl full_moon::visitors::Visitor for Bodies {
            fn visit_function_body(&mut self,body:&FunctionBody) {self.0.push(body.clone());}
        }
        let sources=["return function() local function child(x)return ((x+1)*3-7)%13 end return child end",
            "return function(t)for _,value in ipairs(t)do print(value)end end",
            "return function(--[[!luaris:function:vm:opal]]x)return x+3 end"];
        for lua51 in [false,true] {for source in sources {
            let ast=luaris_ast::parse(source).unwrap();
            let root=mixed_root_analysis(ast.nodes(),lua51);
            assert_eq!(root.eligible,mixed_root_eligible(ast.nodes(),lua51));
            let mut bodies=Bodies(Vec::new());
            full_moon::visitors::Visitor::visit_ast(&mut bodies,&ast);
            for body in bodies.0 {
                let analysis=mixed_function_analysis(&body,lua51);
                let program=compile_function_target(&body,lua51);
                assert_eq!(analysis.eligible,program.as_ref().is_some_and(|p|!p.has_iteration()));
                if let Some(work)=analysis.own_work {
                    let program=program.unwrap();
                    assert!(program.external.is_none() && program.external_factory.is_none());
                    assert_eq!(work as usize,program.code.len());
                }
            }
        }}
    }

    #[test]
    fn constant_lookup_keeps_first_seen_slots_and_exact_literal_spellings() {
        let ast = luaris_ast::parse("return \"z\",17,\"a\",\"z\",17.0,17").unwrap();
        let program = compile_block(ast.nodes()).unwrap();
        assert_eq!(program.constants, ["\"z\"", "17", "\"a\"", "17.0"]);
        let slots = program.code.iter()
            .filter_map(|(op, slot)| (*op == PUSHK).then_some(*slot))
            .collect::<Vec<_>>();
        assert_eq!(slots, [1, 2, 3, 1, 4, 2]);
        let second = compile_block(ast.nodes()).unwrap();
        assert_eq!(second.constants, program.constants);
        assert_eq!(second.code, program.code);
    }

    #[test]
    fn mixed_iteration_precheck_matches_compiled_eligibility_at_runtime_and_type_boundaries() {
        struct Functions(bool);
        impl full_moon::visitors::Visitor for Functions {
            fn visit_function_body(&mut self, body: &FunctionBody) {
                let original = compile_function_target(body, self.0)
                    .is_some_and(|program| !program.has_iteration());
                assert_eq!(mixed_function_eligible(body, self.0), original, "{body}");
            }
        }
        let cases = [
            ("return 1", false),
            ("for i=1,3 do consume(i) end", false),
            ("for k,v in pairs(t) do consume(k,v) end", true),
            ("return function() for v in values do consume(v) end end", true),
            ("return function(--[[!luaris:function:vm:onyx]]) for v in values do end end", true),
            ("return function(--[[!luaris:function:vm:opal]]) for v in values do end end", false),
            ("return function(--[[!luaris:function:vm:quartz]]) for v in values do end end", false),
            ("return function(--[[!luaris:function:vm:none]]) for v in values do end end", false),
            ("return function(--[[!luaris:function:vm:opal]]) return function(--[[!luaris:function:vm:onyx]]) for v in values do end end end", false),
            ("if false then for v in values do end end return 1", true),
            ("type function Example(t) for v in values do end return t end return 1", false),
            ("export type function Example(t) for v in values do end return t end return 1", false),
            ("type Value = typeof(function() for v in values do end end) return 1", false),
            ("local value: typeof(function() for v in values do end end) = 1 return value", false),
            ("return (1 :: typeof(function() for v in values do end end))", false),
            ("return function(--[[!luaris:kernel:0]]) for v in values do end end", true),
        ];
        for (source, iteration) in cases {
            let ast = luaris_ast::parse(source).unwrap();
            assert_eq!(has_mixed_iteration(ast.nodes()), iteration, "{source}");
            for lua51 in [false, true] {
                let original = compile_body(ast.nodes(), &[], true, lua51)
                    .is_some_and(|program| !program.has_iteration());
                assert_eq!(mixed_root_eligible(ast.nodes(), lua51), original, "{source}");
                full_moon::visitors::Visitor::visit_ast(&mut Functions(lua51), &ast);
            }
        }
    }

    #[test]
    fn mixed_iteration_precheck_respects_issued_kernel_boundaries() {
        let source = "return function() for v in values do consume(v) end end";
        let _scope = luaris_ast::provenance::build_scope(source);
        let ast = luaris_ast::provenance::mark_generated_kernels(luaris_ast::parse(source).unwrap());
        assert!(!has_mixed_iteration(ast.nodes()));
        for lua51 in [false, true] {
            let original = compile_body(ast.nodes(), &[], true, lua51)
                .is_some_and(|program| !program.has_iteration());
            assert!(original);
            assert_eq!(mixed_root_eligible(ast.nodes(), lua51), original);
        }
    }

    fn run_luau(source: &str) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        // Unique per call: parallel tests share this process, so a fixed name
        // would let concurrent run_luau calls clobber each other's fixture.
        let path = std::env::temp_dir().join(format!(
            "luaris-onyx-{}-{}.luau",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, source).expect("write onyx fixture");
        let output = Command::new("luau.exe").arg(&path).output();
        let _ = std::fs::remove_file(&path);
        match output {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "Luau failed: {}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                String::from_utf8_lossy(&out.stdout).trim().to_string()
                    + &String::from_utf8_lossy(&out.stderr)
            }
            Err(error) => panic!("luau: {error}"),
        }
    }

    // vm_codec::runtime reserves a large parser stack (production spawns it on a
    // 32MB thread). Mirror that here so codec generation does not overflow the
    // default 2MB test stack.
    fn emit_on_big_stack(program: OnyxProgram, seed: u64) -> String {
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || emit_chunk(&program, seed))
            .expect("spawn onyx emit thread")
            .join()
            .expect("onyx emit thread")
    }

    #[test]
    fn captured_update_selectors_change_with_the_factory_without_changing_the_frontend() {
        let mut observed=std::collections::HashSet::new();
        for lua51 in [false,true] {
            for (operator,kind) in [("+",ADD),("-",SUB),("*",MUL),("/",DIV),("%",MOD),("^",POW)] {
                for seed in [1,73,991] {
                    let ast=luaris_ast::parse(&format!("local function update(x) total=total{operator}x end")).unwrap();
                    let Stmt::LocalFunction(function)=ast.nodes().stmts().next().unwrap() else {unreachable!()};
                    let program=compile_function_target(function.body(),lua51).unwrap();
                    assert_eq!(program.code[0].0,UPDATE_CAPTURE_RETURN);
                    assert_eq!(program.code[0].1/65_536,i64::from(kind),"frontend stays logical");
                    let wire=wire_opcodes(seed)[kind as usize];
                    observed.insert((kind,wire));
                    let emitted=emit_function(&program,seed).replace("local a=up[capture][1] local value","if __capture_kind then __capture_kind(kind) end local a=up[capture][1] local value");
                    let output=format!("total=9 local observed=0 local function __capture_kind(kind) observed=kind end\n{emitted}\n__onyx_run(2) __onyx_run(3) return total,observed");
                    let expected=format!("local total=9 total=total{operator}2 total=total{operator}3 return total,{wire}");
                    assert_eq!(language::tests::execute(&output,lua51),language::tests::execute(&expected,lua51),"{lua51}/{operator}/{seed}");
                }
            }
        }
        assert!(observed.len()>12,"captured selectors vary across builds");
    }

    #[test]
    fn malformed_captured_update_kind_cannot_fall_through_to_power() {
        for lua51 in [false,true] {
            let ast=luaris_ast::parse("local function update(x) total=total+x end").unwrap();
            let Stmt::LocalFunction(function)=ast.nodes().stmts().next().unwrap() else {unreachable!()};
            let program=compile_function_target(function.body(),lua51).unwrap();
            let emitted=emit_function(&program,73).replace("local kind=(rest-slot)/256","local kind=-1");
            let source=format!("total=9\n{emitted}\nlocal ok,reason=pcall(__onyx_run,2) assert(not ok and tostring(reason):find('LUARIS_VM_CAPTURE',1,true)) return total");
            assert_eq!(language::tests::execute(&source,lua51),language::tests::execute("return 9",lua51));
        }
    }

    #[test]
    fn emit_sample_for_client_qa() {
        // When ONYX_SAMPLE_OUT is set, write a real Onyx chunk there for
        // connected-client QA. A no-op in normal test runs.
        let Ok(out) = std::env::var("ONYX_SAMPLE_OUT") else {
            return;
        };
        let body = std::env::var("ONYX_SAMPLE_BODY")
            .unwrap_or_else(|_| "local a=3 local b=4 return a*b+2".to_owned());
        let ast = luaris_ast::parse(&body).unwrap();
        let program = compile_block(ast.nodes()).unwrap();
        let chunk = emit_on_big_stack(program, 1234);
        std::fs::write(out, chunk).expect("write onyx sample");
    }

    #[test]
    fn source_mapped_terminal_updates_keep_the_fast_path_and_error_location() {
        let source = "local function add(x)\n total=total+x\nend";
        let _scope = luaris_ast::source_map::Scope::enter(source);
        let marked = luaris_ast::source_map::mark_original(luaris_ast::parse(source).unwrap());
        let Stmt::LocalFunction(function) = marked.nodes().stmts().next().unwrap() else { unreachable!() };
        let program = compile_function(function.body()).unwrap();
        assert_eq!(program.code[0].0, UPDATE_CAPTURE_RETURN, "source locations must not turn the terminal update back into a full activation");
        let chunk = std::thread::Builder::new().stack_size(64 * 1024 * 1024)
            .spawn(move || emit_function(&program, 731)).unwrap().join().unwrap();
        let driver = r#"
total=1 __onyx_run(2) assert(total==3)
total={} local ok,reason=pcall(__onyx_run,2)
assert(not ok and string.find(tostring(reason),'Luaris source line 2:',1,true))
total=8 __onyx_run(4) assert(total==12)
print('mapped-terminal-ok')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "mapped-terminal-ok");
    }

    #[test]
    fn fused_index_denies_a_lookup_after_constant_materialization_revokes() {
        let chunk = callable("object", "return object.key", 734)
            .replace("local index=k(key) check()", "local index=k(key) audit_stop('constant boundary') check()");
        assert!(chunk.contains("audit_stop('constant boundary')"));
        let driver = r#"
local f,stop=__onyx_factory() audit_stop=stop
local reads=0
local object=setmetatable({}, {__index=function() reads+=1 return 7 end})
local ok,reason=pcall(f,object)
assert(not ok and reason=='ONYX_REVOKED' and reads==0)
print('index-boundary-denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "index-boundary-denied");
    }

    #[test]
    fn iterator_revocation_never_repopulates_reused_binding_tuples() {
        for result in ["7", "nil"] {
            let chunk = callable("iterator", "for value in iterator do audit_body(value) end return 7", 736)
                .replace("local function execute(frame,prototype,up,...)", "audit_owned=owned\nlocal function execute(frame,prototype,up,...)");
            let driver = format!(r#"
local f,stop=__onyx_factory()
local calls=0 local retained={{}}
audit_body=function() calls+=1 end
local function iterator()
 for t in next,audit_owned do retained[#retained+1]=t end
 stop('iterator return')
 return {result}
end
local ok,reason=pcall(f,iterator)
assert(not ok and reason=='ONYX_REVOKED' and calls==0)
assert(#retained>5)
for _,t in ipairs(retained) do assert(next(t)==nil,'iterator return revived owned state') end
assert(not pcall(f,iterator) and calls==0)
print('iterator-boundary-denied')
"#);
            assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "iterator-boundary-denied");
        }
    }

    fn differential(body: &str, seed: u64) {
        let native_src = format!("local function f()\n{body}\nend\nprint(f())");
        let native = run_luau(&native_src);
        let ast = luaris_ast::parse(body).expect("parse onyx body");
        let program = compile_block(ast.nodes()).expect("onyx must support this body");
        let chunk = emit_on_big_stack(program, seed)
            .replace("local __onyx=__onyx_run()", "local __onyx=__onyx_run");
        let onyx = run_luau(&format!("{chunk}\nprint(__onyx())"));
        assert_eq!(
            onyx,
            native,
            "onyx != native for: {body}\n--- chunk tail ---\n{}",
            &chunk[chunk.len().saturating_sub(900)..]
        );
    }

    #[test]
    fn both_dispatch_templates_preserve_cold_operators_calls_and_nil_returns() {
        let body = "local t={} local n=0 for i=1,12 do n=n+i end local function f(a) return a,nil,7 end local a,b,c=f(n) t[1]=a return t[1],b,c,3^2,7%3,9//2,not false,#'abc','a'..'b',2<3,2~=3";
        for seed in 40..48 { differential(body, seed); }
        let program = compile_block(luaris_ast::parse(body).unwrap().nodes()).unwrap();
        let has_tree=|code:String|code.lines().any(|line|line.trim().strip_prefix("if op<")
            .and_then(|line|line.strip_suffix(" then")).is_some_and(|bound|!bound.is_empty() && bound.bytes().all(|byte|byte.is_ascii_digit())));
        assert!(!has_tree(emit_function(&program, 40)));
        assert!(has_tree(emit_function(&program, 41)));
    }

    #[test]
    fn shared_factory_capabilities_include_every_prototype_and_native_child() {
        let first = compile_block(luaris_ast::parse("return 7").unwrap().nodes()).unwrap();
        let second = compile_block(luaris_ast::parse("local function child() return 'one','seven77','thirteenbytes','nineteen-byte-value!',true,0.125 end return child()").unwrap().nodes()).unwrap();
        assert!(!second.children.is_empty());
        for seed in [40, 41, 73] {
            let factory = emit_shared_factory(&[&first, &second], seed);
            let first = emit_prototype_builder(&first, seed, seed);
            let second = emit_prototype_builder(&second, seed, seed);
            let source = format!(r#"
{factory}
local first,stop1=__onyx_factory(nil,nil,nil,nil,nil,nil,{first})
local second,stop2=__onyx_factory(nil,nil,nil,nil,nil,nil,{second})
assert(first()==7)
local a,b,c,d,e,f=second()
assert(a=='one' and b=='seven77' and c=='thirteenbytes' and d=='nineteen-byte-value!' and e==true and f==0.125)
stop1('first') assert(not pcall(first)) assert(second()=='one')
stop2('second') assert(not pcall(second))
print('union-capabilities-ok')
"#);
            assert_eq!(run_luau(&source), "union-capabilities-ok");
        }
    }

    #[test]
    fn authenticated_but_absent_opcode_is_denied_and_revokes_the_specialized_factory() {
        for seed in [40, 41, 73] {
            let program=compile_block(luaris_ast::parse("return 7").unwrap().nodes()).unwrap();
            let mut forged=compile_block(luaris_ast::parse("return 7").unwrap().nodes()).unwrap();
            forged.code[0]=(INTERPOLATE,0);
            // The packet has correctly recomputed primary authentication and
            // the real wire ID, but no trusted program requested this opcode.
            let prototype=prototype(&forged,seed,&wire_opcodes(seed),&instruction_fields(seed));
            let source=emit_runtime(&[&program],seed,&prototype,"{}",false);
            assert_eq!(run_luau(&format!("{source}\nlocal ok,reason=pcall(__onyx_run) assert(not ok and reason=='ONYX_OP',tostring(reason)) local ok,reason=pcall(__onyx_run) assert(not ok and reason=='ONYX_REVOKED') print('absent-op-denied')")),"absent-op-denied");
        }
    }

    #[test]
    fn conditional_leaf_packets_preserve_every_comparison_and_nested_edges() {
        for operator in ["==", "~=", "<", "<=", ">", ">="] {
            let body = format!("local a,b=7,3 local n=0 for i=1,4 do if a{operator}b then n=n+i else n=n-i end a=a-2 end return n,a,b");
            let program = compile_block(luaris_ast::parse(&body).unwrap().nodes()).unwrap();
            assert!(program.code.iter().any(|(op, _)| (COMPARE_BRANCH_BASE..COMPARE_BRANCH_BASE + 6).contains(op)), "comparison must use a compound edge packet");
            for seed in [40, 41, 73] { differential(&body, seed); }
        }
    }

    #[test]
    fn addressing_meanings_vary_without_aliasing_any_wire_opcode() {
        let mut layouts = std::collections::HashSet::new();
        for seed in 0..128 {
            layouts.insert(addressing_modes(seed));
            let wire = wire_opcodes(seed);
            assert_eq!(wire.iter().collect::<std::collections::HashSet<_>>().len(), 256);
        }
        assert_eq!(layouts.len(), 6, "every addressing-family arrangement is emitted");
        let body = "local a,b=7,3 local n=0 for i=1,8 do local r=(a+b)*(i%3+1) n=n+r a=a-1 end return n,a,b";
        let mut checked = std::collections::HashSet::new();
        for seed in 0..128 { if checked.insert(addressing_modes(seed)) { differential(body, seed); } }
        assert_eq!(checked.len(), 6);
    }

    #[test]
    fn address_decoder_rejects_every_unassigned_physical_gap_before_loading_operands() {
        use super::language::tests::execute;
        use std::collections::HashSet;
        let mut layouts=HashSet::new();
        for seed in 0..128 {
            if !layouts.insert(addressing_modes(seed)) {continue;}
            let source=addressing_dispatch(include_str!("onyx_runtime.lua").replace("\r\n","\n"),seed);
            let start=source.find("   if op>=64 then\n").unwrap();
            let finish=source[start..].find("   if op==1 then").unwrap()+start;
            let decoder=&source[start..finish];
            let call=wire_opcodes(seed)[CALL_VARARG_ONE as usize];
            let harness=format!(r#"local function decode(op)
 local reads=0 local function touch() reads=reads+1 error('operand-access',0) end
 local stack=setmetatable({{}},{{__index=touch,__newindex=touch}})
 local locals,up,k=stack,stack,touch local sp,oldsp,arg=0,0,1025
 local function __onyx_fail(reason) error(reason,0) end
 local ok,reason=pcall(function() {decoder} end)
 return ok,reason,reads
end
local occupied={{}}
for op=112,127 do occupied[op]=true end
occupied[176]=true occupied[177]=true occupied[{call}]=true
for op=240,255 do occupied[op]=true end
for _,base in ipairs({{64,128,192}}) do
 for offset=0,63 do
  if offset==0 or offset>=48 then
   local op=base+offset
   if not occupied[op] then
    local ok,reason,reads=decode(op)
    assert(not ok and reason=='ONYX_OP' and reads==0,'gap '..op..': '..tostring(reason))
   end
  end
 end
 for offset=1,47 do
  local ok,reason,reads=decode(base+offset)
  assert(not ok and reason=='operand-access' and reads==1,'valid address '..(base+offset))
 end
end return true"#);
            for lua51 in [false,true] {
                assert!(execute(&harness,lua51).contains("boolean\ttrue"),"address layout/{seed}/{lua51}");
            }
        }
        assert_eq!(layouts.len(),6);
    }

    #[test]
    fn unused_conditional_families_add_no_dispatch_comparisons() {
        let program = compile_block(luaris_ast::parse("local a,b=3,7 return a+b").unwrap().nodes()).unwrap();
        let source = emit_function(&program, 40);
        assert!(!source.contains("elseif op>=112 and op<=123 then"));
        assert!(!source.contains("local source=arg%4096 local target="));
        let program = compile_block(luaris_ast::parse("local a=0 if a then return 7 end return 3").unwrap().nodes()).unwrap();
        let source = emit_function(&program, 40);
        assert!(source.contains("local source=arg%4096 local target="));
    }

    fn admission_program(parameters: &str, body: &str) -> OnyxProgram {
        let ast=luaris_ast::parse(&format!("local function admission({parameters})\n{body}\nend")).unwrap();
        let Some(Stmt::LocalFunction(function))=ast.nodes().stmts().next() else { unreachable!() };
        compile_function(function.body()).unwrap()
    }

    #[test]
    fn admission_numeric_specialization_preserves_native_arithmetic_and_customer_factory() {
        let body="local value=(n*17+p+29)%16777213 local previous=p for i=1,5 do value=(value*value+previous*(17+i)+29)%16777213 previous=(previous*173+value+i)%16777213 end return value,previous";
        for seed in [40,41,73] {
            let mut program=admission_program("n,p",body);
            program.set_intense_structure(true);
            let generic=emit_function(&program,seed);
            let specialized=emit_admission_function(&program,seed).unwrap();
            assert!(!generic.contains(",255 do"),"the complete numeric customer pool can omit the unused alphabet too");
            assert!(!specialized.contains(",255 do"),"numeric kernel must not create a character alphabet");
            assert!(!specialized.contains("local interpolate=string.format"));
            assert!(!specialized.contains("local function terminal_update("));
            assert!(!generic.contains("local interpolate=string.format") && !generic.contains("local function terminal_update("));
            let driver=format!("local function expected(n,p) {body} end for i=0,128 do local n,p=(i*130441)%16777213,(i*7727)%16777213 local a,b=expected(n,p) local x,y=__onyx_run(n,p) assert(a==x and b==y,'arithmetic mismatch') end local a,b=expected(16777212,16777211) local x,y=__onyx_run(16777212,16777211) assert(a==x and b==y) print('numeric-admission-ok')");
            assert_eq!(run_luau(&format!("{generic}\n{driver}")),"numeric-admission-ok");
            assert_eq!(run_luau(&format!("{specialized}\n{driver}")),"numeric-admission-ok");
            println!("ONYX_ADMISSION_BYTES seed={seed} generic={} specialized={}",generic.len(),specialized.len());
        }
    }

    #[test]
    fn negative_zero_remains_a_unary_operation_over_the_specialized_positive_literal() {
        assert!(!vm_codec::supported_literal("-0.0"), "signed source numbers are unary expressions");
        for seed in [40, 41] {
            let program=compile_block(luaris_ast::parse("return -0.0,-0x0p0").unwrap().nodes()).unwrap();
            assert!(program.code.iter().any(|&(op,_)| op==NEG));
            let source=emit_function(&program,seed);
            assert_eq!(run_luau(&format!("{source}\nlocal a,b=__onyx_run() assert(a==0 and b==0 and 1/a==-math.huge and 1/b==-math.huge) print('signed-zero-ok')")),"signed-zero-ok");
        }
    }

    #[test]
    fn admission_specialization_rejects_unproven_capabilities_and_literal_kinds() {
        for (parameters,body) in [
            ("n","return 'sensitive'"),("n","return 1e40"),("n","return 0x10"),
            ("...","return ..."),("n","local function child() return n end return child()"),
            ("n","return print(n)"),
        ] {
            assert!(emit_admission_function(&admission_program(parameters,body),40).is_none(),"{parameters}: {body}");
        }
    }

    #[test]
    fn compact_admission_constants_reject_each_tag_corruption_and_other_record_kinds() {
        for field in [2,3,4,6] {
            let source=emit_admission_function(&admission_program("n","return n+7"),40).unwrap();
            let source=source.replacen("  local code=p.code\n",&format!("  p.constants[1][{field}]=p.constants[1][{field}]+1\n  local code=p.code\n"),1);
            assert!(source.contains(&format!("p.constants[1][{field}]+1")));
            let driver=format!("local ok,reason=pcall(function()\n{source}\n__onyx_run(4)\nend) assert(not ok and reason=='LUARIS_VM_CONSTANT',tostring(reason)) print('constant-denied')");
            assert_eq!(run_luau(&driver),"constant-denied");
        }
    }

    #[test]
    fn compact_admission_reader_rejects_a_complete_old_record_and_revokes_its_interpreter() {
        let source=emit_admission_function(&admission_program("n","return n+7"),41).unwrap();
        let source=source.replacen("  p.constants=nil\n","  audit_constants=p.constants audit_read=policies[p].k\n  p.constants=nil\n",1);
        assert!(source.contains("audit_constants=p.constants"));
        let driver="local record=audit_constants[1] local saved={} for k,v in pairs(record) do saved[k]=v end assert(audit_read(1)==7) for k in pairs(record) do record[k]=nil end for k,v in pairs(saved) do record[k]=v end local ok,e=pcall(audit_read,1) assert(not ok and e=='LUARIS_VM_CONSTANT',tostring(e)) assert(next(audit_constants)==nil,'records not revoked') local ok,e=pcall(__onyx_run,3) assert(not ok and e=='ONYX_REVOKED',tostring(e)) print('stale-admission-denied')";
        assert_eq!(run_luau(&format!("{source}\n{driver}")),"stale-admission-denied");
    }

    #[test]
    fn backward_conditional_packets_never_overflow_the_authenticated_word_modulus() {
        for capture in 61..=63 {
            let mut code = vec![(PUSHNIL, 0); 255];
            code.extend([(GETUP, capture), (GETUP, 63), (EQ, 0), (JMPIFNOT, 255)]);
            let mut lines = vec![0; code.len()];
            fuse_leaf_pairs(&mut code, &mut lines);
            assert!(code.iter().all(|(_, argument)| (0..CODE_MOD as i64).contains(argument)));
            assert!(code.iter().any(|(op, target)| *op == JMPIFNOT && *target == 255), "oversized packed edges must retain their checked unfused jump");
        }
        for tail in [vec![(GETUP, 1023), (EQ, 0), (JMPIFNOT, 4095)], vec![(GETUP, 1023), (JMPIFNOT, 4095)]] {
            let mut code = vec![(PUSHNIL, 0); 4095];
            code.extend(tail);
            let mut lines = vec![0; code.len()];
            fuse_leaf_pairs(&mut code, &mut lines);
            assert!(code.iter().all(|(_, argument)| (0..CODE_MOD as i64).contains(argument)));
            assert!(code.iter().any(|(op, target)| *op == JMPIFNOT && *target == 4095));
        }
    }

    #[test]
    fn intense_structure_rejects_recomputed_public_instruction_tags() {
        for intense in [false, true] {
            let seed = 780;
            let mut program = compile_block(luaris_ast::parse("local x=7 return x").unwrap().nodes()).unwrap();
            program.set_intense_structure(intense);
            let chunk = emit_function(&program, seed).replacen("local invoke\n", "audit_policy=policies[prototypes] audit_reader=reader\nlocal invoke\n", 1);
            let fields = instruction_fields(seed);
            let driver = format!(r#"
local p=audit_policy local code=p.code
code[{op}][1]+=1
code[{tag1}][1]=(code[{tag1}][1]+269)%16777213
code[{tag2}][1]=(code[{tag2}][1]+277)%15485863
local ok,reason=pcall(audit_reader(p),1,0)
assert(ok=={allowed})
if not ok then assert(reason=='ONYX_STRUCTURE',tostring(reason)) end
print('witness-ok')
"#, op=fields[0], tag1=fields[3], tag2=fields[4], allowed=!intense);
            assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "witness-ok");
        }
    }

    fn callable(parameters: &str, body: &str, seed: u64) -> String {
        let ast = luaris_ast::parse(&format!(
            "local function fixture({parameters})\n{body}\nend"
        ))
        .expect("parse function fixture");
        let Some(Stmt::LocalFunction(function)) = ast.nodes().stmts().next() else {
            panic!("fixture must be a local function");
        };
        let program = compile_function(function.body()).expect("supported standalone function");
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(move || emit_function(&program, seed))
            .unwrap()
            .join()
            .unwrap()
    }

    fn differential_call(setup: &str, parameters: &str, body: &str, args: &str, seed: u64) {
        let native = run_luau(&format!(
            "{setup}\nlocal function f({parameters})\n{body}\nend\nlocal r=table.pack(f({args}))\nprint(r.n,table.unpack(r,1,r.n))"
        ));
        let chunk = callable(parameters, body, seed);
        let onyx = run_luau(&format!(
            "{setup}\n{chunk}\nlocal r=table.pack(__onyx_run({args}))\nprint(r.n,table.unpack(r,1,r.n))"
        ));
        assert_eq!(
            onyx, native,
            "seed {seed}, ({parameters}) {body}, args: {args}"
        );
    }

    #[test]
    fn stack_return_packets_respect_entrypoints_lines_and_arity_bounds() {
        for count in 0..=17 {
            let mut code=vec![(EMPTY,0),(PACK,count),(RET,0)];let mut lines=vec![7;3];
            fuse_leaf_pairs(&mut code,&mut lines);
            assert_eq!(code.first().map(|row|row.0)==Some(RETURN_FIXED_STACK),count<=16);
            assert_eq!(lines.len(),code.len());
        }
        for count in 0..=9 {
            let mut code=vec![(PACK,count),(RET,0)];let mut lines=vec![7;2];
            fuse_leaf_pairs(&mut code,&mut lines);
            assert_eq!(code.first().map(|row|row.0)==Some(RETURN_EXPANDED_STACK),count<=8);
        }
        let original=vec![(EMPTY,0),(PACK,2),(RET,0)];let mut code=original.clone();let mut lines=vec![1,2,3];
        fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,original);assert_eq!(lines,vec![1,2,3]);
        let mut code=vec![(JMP,4),(PUSHK,1),(EMPTY,0),(PACK,2),(RET,0)];let mut lines=vec![0;5];
        fuse_leaf_pairs(&mut code,&mut lines);
        assert_eq!(code,vec![(JMP,4),(PUSHK,1),(EMPTY,0),(RETURN_EXPANDED_STACK,2)]);
    }

    #[test]
    fn stack_fixed_returns_preserve_every_nil_hole_and_empty_arity() {
        for count in 0..=18 {
            let values=(0..count).map(|index|if index%3==0{"nil".to_owned()}else if index%3==1{"false".to_owned()}else{index.to_string()}).collect::<Vec<_>>().join(",");
            for seed in [40,41] { differential_call("","",&format!("return {values}"),"",seed); }
        }
    }

    #[test]
    fn stack_expanded_returns_preserve_prefix_and_borrowed_varargs() {
        for count in 0..=10 {
            let mut values=(0..count).map(|index|if index%2==0{"nil".to_owned()}else{index.to_string()}).collect::<Vec<_>>();
            values.push("...".to_owned());
            for seed in [40,41] { differential_call("","...",&format!("return {}",values.join(",")),"7,nil,false,nil",seed); }
        }
    }

    #[test]
    fn stack_return_packets_preserve_native_iteration_protocol() {
        for seed in [40,41] {
            differential_call("","...","for _,value in ipairs({1,2}) do if value==2 then return value,nil,false,7 end end","8,nil,false,nil",seed);
            differential_call("","...","for _,value in ipairs({1,2}) do if value==2 then return value,nil,false,... end end","8,nil,false,nil",seed);
        }
    }

    #[test]
    fn explicit_generic_calls_preserve_returns_and_side_effects() {
        differential("local calls=0 local function identity<T>(value:T) calls=calls+1 return value,nil,9 end local a,b,c=identity<<number>>(7) return a,b,c,calls", 761);
        differential("local function values<T>(value:T) return value,nil,9 end return values<<number>>(7)", 762);
    }
    #[test]
    fn calls_and_methods_match_native() {
        let setup = r#"
function values() return 3,nil,5,nil end
function none() end
function identity(...) return ... end
function factory() return identity,99 end
obj={x=7}
function obj:method(...) return self.x,select('#',...),... end
function receiver() return obj end
"#;
        for seed in [1, 42, 12345] {
            for body in [
                "return math.max(3,7,4)",
                "local f=math.min return f(3,7,4)",
                "return identity(values())",
                "return identity(1,values())",
                "return identity(values(),9)",
                "return identity((values()))",
                "return none()",
                "return (none())",
                "return identity(none())",
                "return identity((none()))",
                "return identity(none(),1)",
                "return 1,values()",
                "return values(),1",
                "return factory()(values())",
                "return (factory())(values())",
                "return receiver():method(1,values())",
                "return receiver():method(none())",
                "return ('abcd'):sub(2,3)",
                "return string.len 'abc'",
                "return identity {x=7}.x",
                "local t={} table.insert(t,7) table.insert(t,9) return t[1],t[2]",
                "local t={0,values()} return t[1],t[2],t[3],t[4],t[5]",
                "local t={values(),x=9} return t[1],t[2],t.x",
                "local t={(values())} return t[1],t[2]",
                "return true and values()",
                "return false or values()",
                "return false and error('must not execute')",
                "return true or error('must not execute')",
            ] {
                differential_call(setup, "", body, "", seed);
            }
        }
    }

    #[test]
    fn parameters_varargs_and_exact_returns_match_native() {
        for seed in [7, 424242] {
            for (parameters, body, args) in [
                ("", "return", ""),
                ("", "local x=1", ""),
                ("", "return nil", ""),
                ("", "return nil,1,nil", ""),
                ("a,b", "return a,b", "7,nil,9"),
                ("a,b", "return a,b", ""),
                ("a,a", "return a", "1,2"),
                ("...", "return ...", ""),
                ("...", "return ...", "nil,1,nil"),
                ("...", "return (...) ", ""),
                ("...", "return (...) ", "nil,1,nil"),
                ("a,b,...", "return a,b,select('#',...),...", "1,nil,3,nil"),
                ("a,b,...", "return select('#',...),a,b", "1"),
                ("...", "return select('#',...),(...),...", "nil,2,nil"),
                ("...", "return select('#',...) + 1", "nil,2,nil"),
                ("...", "local t={...} return t[1],t[2],t[3]", "nil,2,nil"),
                ("...", "local a,b,c,d=... return a,b,c,d", "1,nil,3"),
                (
                    "...",
                    "local a=1 local b=2 a,b=b,a return a,b,...",
                    "nil,4,nil",
                ),
            ] {
                differential_call("", parameters, body, args, seed);
            }
        }
    }

    #[test]
    fn numeric_for_controls_and_fault_prefixes_match_native() {
        let setup = r#"
trace=''
local marker=setmetatable({}, {
 __le=function() trace=trace..'L' return true end,
 __lt=function() trace=trace..'T' return false end,
 __add=function(a) trace=trace..'A' return a end,
 __tostring=function() trace=trace..'S' return '1' end,
})
function control(label,value) trace=trace..label return value end
bad=marker
"#;
        let body = r#"
local count,total=0,0
for i=control('I',initial),control('L',limit),control('S',step) do
 count+=1 total+=i i=9000
 if count==3 then break end
 if count==1 then continue end
end
return count,total,trace
"#;
        for seed in [19, 31337] {
            for args in ["'1','3','1'", "3,1,-0.5", "1,2,0", "2,1,0", "2,1,0/0", "0/0,1,1", "1,0/0,1", "1,2,0/0"] {
                differential_call(setup, "initial,limit,step", body, args, seed);
            }
            let chunk = callable("initial,limit,step", body, seed);
            // All controls run before validation; invalid controls must never
            // invoke arithmetic/comparison metamethods or poison the next call.
            let driver = r#"
for _,args in ipairs({{bad,1,1},{1,bad,1},{1,2,bad},{false,1,1},{'invalid',1,1}}) do
 trace=''
 local ok=pcall(__onyx_run,table.unpack(args))
 assert(not ok and trace=='ILS',trace)
 trace=''
 local n,total,events=__onyx_run('1','3','1')
 assert(n==3 and total==6 and events=='ILS')
end
print('loop-faults-ok')
"#;
            assert_eq!(run_luau(&format!("{setup}\n{chunk}\n{driver}")), "loop-faults-ok");
        }
    }

    #[test]
    fn assignments_and_evaluation_order_match_native() {
        let setup = r#"
trace={}
function mark(n,...) table.insert(trace,n) return ... end
function values() return 1,nil,3,nil end
obj={method=function(self,...) return self.x,select('#',...),... end,x=8}
function receiver() table.insert(trace,1) return obj end
function mutate() table.insert(trace,2) obj.method=function(self,...) return self.x+10,select('#',...),... end return 9,nil end
"#;
        for seed in [2, 99] {
            for body in [
                "local a,b,c,d=values() return a,b,c,d",
                "local a,b,c,d,e=7,values() return a,b,c,d,e",
                "local a,b,c=values(),9 return a,b,c",
                "local a,b,c return a,b,c",
                "local a=3 local a,b=a,a+1 return a,b",
                "local a=mark(1,7),mark(2,8) return a,table.concat(trace,',')",
                "local a=0 a=mark(1,7),mark(2,8) return a,table.concat(trace,',')",
                "local a,b=1,2 a,b=b,a return a,b",
                "local n=2 local function f() n=n+1 return n end local a=n+f() return a,n",
                "local n=2 local function f() n=n+1 return n end local function g() return n+f() end return g()",
                "local n='a' local function f() n='b' return 'c' end return n..f()",
                "local n=2 local function f() n=n+1 return n end return n<f(),n",
                "local n=2 local function f() n=n+1 return n end return n-f(),n",
                "local a=1 a,a=2,3 return a",
                "local t={1,2} local i=1 i,t[i]=2,9 return i,t[1],t[2]",
                "local t={1,2} local old=t t,t[1]={3,4},9 return t[1],old[1]",
                "local t={} t[mark(1,1)],t[mark(2,2)]=mark(3,7),mark(4,8) return t[1],t[2],table.concat(trace,',')",
                "local t={} t[1],t[1]=2,3 return t[1]",
                "local a,b,c=receiver():method(mutate()) return a,b,c,table.concat(trace,',')",
                "local f=mark(1,math.max) return f(mark(2,3),mark(3,5)),table.concat(trace,',')",
                "local s=0 for i=1,3 do s=s+i i=99 end return s",
                "local s=0 for i=1,3 do i=99 s=s+1 continue end return s",
            ] {
                differential_call(setup, "", body, "", seed);
            }
        }
    }

    #[test]
    fn calls_propagate_errors_and_isolate_reentrant_and_yielding_frames() {
        let body = "local saved=n if n>0 then return bounce(n-1)+saved end return 0";
        let chunk = callable("n", body, 200);
        assert_eq!(
            run_luau(&format!(
                "{chunk}\nbounce=__onyx_run\nprint(__onyx_run(5),__onyx_run(3))"
            )),
            "15\t6"
        );
        let body = "local saved=x local a,b=coroutine.yield(x,nil) return saved,a,b";
        let chunk = callable("x", body, 201);
        let driver = r#"
local a=coroutine.create(f)
local b=coroutine.create(f)
local function show(...) local r=table.pack(...) print(r.n,table.unpack(r,1,r.n)) end
show(coroutine.resume(a,7))
show(coroutine.resume(b,9))
show(coroutine.resume(a,nil,3))
show(coroutine.resume(b,4,nil))
"#;
        assert_eq!(
            run_luau(&format!("{chunk}\nlocal f=__onyx_run\n{driver}")),
            run_luau(&format!("local function f(x) {body} end\n{driver}"))
        );
        let chunk = callable("", "error('host failure') return 99", 202);
        assert_eq!(
            run_luau(&format!("{chunk}\nlocal ok,err=pcall(__onyx_run) print(ok,string.find(err,'host failure',1,true)~=nil)")),
            "false\ttrue"
        );
    }

    #[test]
    fn revocation_denies_initialization_entry_and_reentry() {
        let chunk = callable("", "return target()", 301);
        let driver = r#"
local calls,notifications=0,0
target=function() calls=calls+1 return 7 end
local ok,err=pcall(function() return __onyx_factory(function() return false end) end)
assert(not ok and err=='ONYX_REVOKED')
local f,stop
f,stop=__onyx_factory(nil,function()
 notifications=notifications+1
 local entered,why=pcall(f)
 assert(not entered and why=='ONYX_REVOKED')
 error('notification errors do not restore execution')
end)
assert(stop('test')==true)
assert(stop('again')==false)
ok,err=pcall(f)
assert(not ok and err=='ONYX_REVOKED')
assert(calls==0 and notifications==1)
print('entry denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "entry denied");
    }

    #[test]
    fn revocation_during_arguments_or_host_return_denies_results() {
        for body in [
            "return target(trigger())",
            "local a,b,c=trigger() return a,b,c",
            "return trigger()",
            "return (trigger())",
        ] {
            let chunk = callable("", body, 302);
            let driver = r#"
local calls=0
local f,stop=__onyx_factory()
target=function(...) calls=calls+1 return ... end
trigger=function() stop('inside host') return 'discard',nil,9 end
local ok,err=pcall(f)
assert(not ok and err=='ONYX_REVOKED')
assert(calls==0)
ok,err=pcall(f)
assert(not ok and err=='ONYX_REVOKED')
print('host denied')
"#;
            assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "host denied");
        }
    }

    #[test]
    fn external_guard_failure_denies_method_lookup_and_return() {
        for body in ["return obj:m(trigger())", "return trigger()"] {
            let chunk = callable("", body, 303);
            let driver = r#"
local allowed=true
local lookups,notifications=0,0
local f=__onyx_factory(function() return allowed end,function() notifications=notifications+1 end)
obj=setmetatable({}, {__index=function() lookups=lookups+1 return error end})
trigger=function() allowed=false return 7,nil end
local ok,err=pcall(f)
assert(not ok and err=='ONYX_REVOKED')
assert(lookups==0 and notifications==1)
allowed=true
ok,err=pcall(f)
assert(not ok and err=='ONYX_REVOKED')
local broken=false
local g=__onyx_factory(function() if broken then error('guard broke') end return true end)
broken=true
ok,err=pcall(g)
assert(not ok and err=='ONYX_REVOKED')
print('guard denied')
"#;
            assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "guard denied");
        }
    }

    #[test]
    fn revocation_purges_suspended_frames_and_preserves_customer_tables() {
        let chunk = callable(
            "input",
            "local saved=input local a,b=target(input) return saved,a,b",
            304,
        )
        .replacen(
            "local function execute(frame,prototype,up,...)",
            "audit_owned=owned\n local function execute(frame,prototype,up,...)",
            1,
        );
        let driver = r#"
local f,stop=__onyx_factory()
target=coroutine.yield
local customer={value=37}
local a,b=coroutine.create(f),coroutine.create(f)
assert(coroutine.resume(a,customer))
assert(coroutine.resume(b,customer))
local retained={}
for t in next,audit_owned do retained[#retained+1]=t end
assert(#retained>5)
assert(stop('suspended'))
for _,t in ipairs(retained) do assert(next(t)==nil,'owned data survived') end
local ok,err=coroutine.resume(a,'discard',nil)
assert(not ok and err=='ONYX_REVOKED')
ok,err=coroutine.resume(b,nil,'discard')
assert(not ok and err=='ONYX_REVOKED')
for _,t in ipairs(retained) do assert(next(t)==nil,'resume repopulated owned data') end
assert(customer.value==37)
assert(next(audit_owned)==nil)
print('suspended denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "suspended denied");
    }

    #[test]
    fn ordinary_host_errors_do_not_revoke_future_calls() {
        let chunk = callable("", "return target()", 305);
        let driver = r#"
local f=__onyx_factory()
local marker={}
target=function() error(marker) end
local ok,err=pcall(f)
assert(not ok and err==marker)
target=function() return 7,nil,9 end
local values=table.pack(f())
assert(values.n==3 and values[1]==7 and values[2]==nil and values[3]==9)
print('host error isolated')
"#;
        assert_eq!(
            run_luau(&format!("{chunk}\n{driver}")),
            "host error isolated"
        );
    }

    #[test]
    fn corrupt_call_tape_revokes_before_any_host_dispatch() {
        let chunk = callable("", "return target()", 306);
        let tampered = chunk.replacen(
            "prepare(prototypes)",
            "prepare(prototypes) prototypes.code[4][1]=0",
            1,
        );
        assert_ne!(tampered, chunk);
        let driver = r#"
local calls=0
target=function() calls=calls+1 end
local ok,err=pcall(__onyx_run)
assert(not ok and err=='ONYX_CODE')
ok,err=pcall(__onyx_run)
assert(not ok and err=='ONYX_REVOKED')
assert(calls==0)
print('tape denied')
"#;
        assert_eq!(run_luau(&format!("{tampered}\n{driver}")), "tape denied");
    }

    #[test]
    fn corrupt_constants_revoke_and_purge_owned_state() {
        // Instrument the emitted fixture only: retain registry members, then
        // corrupt a sealed numeric record before the first protected read.
        let chunk = callable("", "return 17", 307).replacen(
            "local function execute(frame,prototype,up,...)",
            r#"audit_owned=owned
audit_retained={}
local changed=false
for t in next,owned do
 audit_retained[#audit_retained+1]=t
if not changed and rawget(t,3)==5 and type(rawget(t,6))=='number' then
  t[4]=t[4]+1 changed=true
 end
end
assert(changed,'fixture must corrupt a sealed record')
local function execute(frame,prototype,up,...)"#,
            1,
        );
        let driver = r#"
local ok,err=pcall(__onyx_run)
assert(not ok and string.find(tostring(err),'LUARIS_VM_CONSTANT',1,true))
for _,t in ipairs(audit_retained) do assert(next(t)==nil,'owned data survived codec failure') end
assert(next(audit_owned)==nil)
ok,err=pcall(__onyx_run)
assert(not ok and err=='ONYX_REVOKED')
print('codec denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "codec denied");
    }

    #[test]
    fn nested_closures_share_cells_and_escape_frames() {
        for seed in [1, 42, 98765] {
            for body in [
                "local n=3 local function f(x) n=n+x return n end return f(2),f(4),n",
                "local function f(n) if n<=1 then return 1 end return n*f(n-1) end return f(6)",
                "local function factory(n) return function(x) n=n+x return n end end local a,b=factory(1),factory(10) return a(2),b(3),a(4)",
                "local x=1 local function a() return function() x=x+1 return x end end local f=a() return f(),f(),x",
                "local functions={} for i=1,3 do local x=i functions[i]=function() x=x+1 return i,x end end return functions[1](),functions[2](),functions[3]()",
                "local x=1 local f=function() return x end do local x=99 x=x+1 end x=7 return f()",
                "local function f(...) return function(...) return select('#',...),... end end return f(8)(1,nil,3,nil)",
                "local a,b local f=function() return a,b end a,b=3,7 return f()",
                "local m={__add=function(a,b) return a.x+b.x end,__index=function(t,k) return 9 end} local a=setmetatable({x=3},m) local b=setmetatable({x=4},m) return a+b,a.missing",
                "return 'left'..':'..'right',-7//3",
            ] {
                differential_call("", "", body, "", seed);
            }
        }
    }

    #[test]
    fn escaped_closures_are_revoked_with_their_owner() {
        let chunk = callable("", "local n=1 return function(x) n=n+x return n end", 501);
        let driver = r#"
local f,stop=__onyx_factory()
local a,b=f(),f()
assert(a(2)==3 and b(4)==5 and a(1)==4)
stop('closed')
local ok,err=pcall(a,2)
assert(not ok and err=='ONYX_REVOKED')
ok,err=pcall(b,2)
assert(not ok and err=='ONYX_REVOKED')
print('closures denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "closures denied");
    }
    #[test]
    fn fused_mutator_checks_revocation_after_a_metamethod_before_writing() {
        let chunk = callable(
            "",
            "local value=initial return function(x) value=value+x end,function() return value end",
            507,
        );
        let driver = r#"
local stop
local original=setmetatable({}, {__add=function() stop('during arithmetic') return 42 end})
initial=original
local create
create,stop=__onyx_factory()
local add,read=create()
assert(read()==original)
local ok,why=pcall(add,3)
assert(not ok and why=='ONYX_REVOKED',tostring(why))
assert(not pcall(read))
print('fused mutation denied')
"#;
        assert_eq!(
            run_luau(&format!("{chunk}\n{driver}")),
            "fused mutation denied"
        );
    }

    #[test]
    fn instruction_generations_bind_context_and_wrap_without_changing_operands() {
        let chunk = callable("x", "return x+7", 778).replacen(
            "local invoke\n",
            "audit_policy=policies[prototypes] audit_reader=reader\n local invoke\n",
            1,
        );
        let driver = r#"
local p=audit_policy
local stale
local function copy()
 local q={n=p.n,code={},auth=table.clone(p.auth),offsets=p.offsets,generations=table.clone(p.generations)}
 for i,row in ipairs(p.code) do q.code[i]=table.clone(row) end
 return q
end
for pc=1,p.n do
 local a,b=copy(),copy()
 local op,arg=audit_reader(a)(pc,0)
 local other,value=audit_reader(b)(pc,15)
 assert(op==other and arg==value and a.generations[pc]~=b.generations[pc])
 for _,nonce in ipairs({1,255,511,16777205,16777212}) do
  for _,context in ipairs({0,1,15,16,16777212}) do
   local q=copy() local old=q.generations[pc] local auth=q.auth
   local function phase(value) return value%512>=256 and 256 or 0 end
   local shift=phase(nonce)-phase(old)
   row[1],row[2]=op+phase(nonce)+nonce*auth[3],arg+nonce*auth[4]
   row[4]=(row[4]+(nonce-old)*70747+shift*269)%16777213
   row[5]=(row[5]+(nonce-old)*75067+shift*277)%15485863
   q.generations[pc]=nonce
   local read=audit_reader(q)
   local decoded,operand=read(pc,context)
   assert(decoded==op and operand==arg)
   assert(row[3]==nil and q.generations[pc]>=1 and q.generations[pc]<16777213)
   decoded,operand=read(pc,context)
   assert(decoded==op and operand==arg,'warm read changed operands')
   assert(row[1]-q.generations[pc]*auth[3]==op+phase(q.generations[pc]))
   if context==0 and (nonce==255 or nonce==511 or nonce==16777212) then
    assert(phase(q.generations[pc])~=phase(nonce),'resident opcode did not change')
    if pc==p.n and nonce==16777212 then
     stale=function()
      row[1]=op+phase(nonce)+nonce*auth[3]
      return read(pc,0)
     end
    end
   end
  end
 end
end
assert(__onyx_run(3)==10 and __onyx_run(4)==11)
assert(stale)
local ok,reason=pcall(stale)
assert(not ok and reason=='ONYX_CODE','stale resident opcode accepted')
print('context-reseal-ok')
"#;
        let mut driver = driver.to_owned();
        for (logical, physical) in instruction_fields(778).iter().enumerate() {
            driver = driver.replace(&format!("row[{}]", logical + 1), &format!("q.code[$FIELD_{physical}$][pc]"));
        }
        for physical in 1..=5 { driver = driver.replace(&format!("$FIELD_{physical}$"), &physical.to_string()); }
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "context-reseal-ok");
    }

    #[test]
    fn revocation_purges_private_policy_and_generation_tables() {
        let chunk = callable("x", "return x+7", 779).replacen(
            "local invoke\n",
            "audit_policy=policies[prototypes]\n local invoke\n",
            1,
        );
        let driver = r#"
local p=audit_policy
local retained={p,p.auth,p.offsets,p.offsets[1],p.offsets[2],p.generations,p.children,p.captures,p.cells,p.iterators}
local f,stop=__onyx_factory()
assert(__onyx_run(3)==10 and f(4)==11)
__onyx_revoke('private metadata')
for _,record in ipairs(retained) do assert(next(record)==nil,'private VM metadata survived revocation') end
print('private-policy-purged')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "private-policy-purged");
    }

    #[test]
    fn replayed_instruction_records_are_rejected_after_valid_reads() {
        let chunk = callable("x", "return x+7", 777).replacen(
            "prepare(prototypes)",
            "prepare(prototypes) audit_code=prototypes.code",
            1,
        );
        let driver = r#"
local saved={}
for i,row in ipairs(audit_code) do saved[i]=table.clone(row) end
assert(__onyx_run(3)==10)
for i,column in ipairs(saved) do for j,value in pairs(column) do audit_code[i][j]=value end end
local ok,err=pcall(__onyx_run,4)
assert(not ok and err=='ONYX_CODE')
print('replay denied')
"#;
        assert_eq!(run_luau(&format!("{chunk}\n{driver}")), "replay denied");
    }

    #[test]
    fn declarations_repeat_and_closure_capture_match_native() {
        for seed in [1, 73, 991] {
            for body in [
                "local o={value=7} function o:add(x) self.value=self.value+x return self.value end return o:add(3),o:add(9)",
                "local f function f(x) if x==0 then return 1 end return f(x-1)*x end return f(6)",
                "local i=0 repeat local x=i+1 i=x until x==4 return i",
                "local i=0 local f repeat i=i+1 local x=i f=function() return x end until x==3 return f()",
                "local n=0 repeat n=n+1 if n==3 then break end until false return n",
                "local n=0 repeat n=n+1 if n<3 then continue end until n==4 return n",
            ] { differential_call("","",body,"",seed); }
        }
    }

    #[test]
    fn instruction_changes_after_yield_fail_before_dispatch() {
        for field in 1..=5 {
            let chunk = callable("", "coroutine.yield(7) return target()", 502).replacen(
                "prepare(prototypes)",
                "prepare(prototypes) audit_code=prototypes.code audit_count=policies[prototypes].n",
                1,
            );
            let driver = format!(
                r#"
local calls=0
target=function() calls=calls+1 return 9 end
local thread=coroutine.create(__onyx_run)
assert(coroutine.resume(thread))
for pc=1,audit_count do audit_code[{field}][pc]=(audit_code[{field}][pc] or 0)+1 end
local ok,err=coroutine.resume(thread)
assert(not ok and err=='ONYX_CODE')
assert(calls==0)
ok,err=pcall(__onyx_run)
assert(not ok and err=='ONYX_REVOKED')
print('yield mutation denied')
"#
            );
            assert_eq!(
                run_luau(&format!("{chunk}\n{driver}")),
                "yield mutation denied"
            );
        }
    }

    #[test]
    fn arithmetic_matches_native() {
        for (body, seed) in [
            ("return 3*4+2", 1u64),
            ("local a=3 local b=4 return a*b+2", 2),
            ("local a=10 local b=3 return a%b", 3),
            ("local x=2 return x^10", 4),
            ("local a=5 local b=2 return -a+b*3-1", 5),
            ("local a=7 return (a+1)*(a-1)", 6),
            ("local a=100 local b=7 return a/b", 7),
            ("local a=1 local b=a+1 local c=b+1 return a+b+c", 8),
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn comparisons_and_logic_match_native() {
        for (body, seed) in [
            ("return 3<4", 11u64),
            ("return 3>4", 12),
            ("local a=5 return a>=5 and a<=5", 13),
            ("return 1==1 and 2~=3", 14),
            ("return false or 7", 15),
            ("return nil and 1", 16),
            ("return not (3>4)", 17),
            ("local a=2 local b=3 return a<b and b or a", 18),
            ("return 5 and nil", 19),
            ("local x=0 return x==0 or 1/x", 20),
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn conditionals_match_native() {
        for (body, seed) in [
            ("local a=5 if a>3 then return 1 else return 2 end", 21u64),
            ("local a=1 if a>3 then return 1 else return 2 end", 22),
            (
                "local a=2 local r=0 if a==1 then r=10 elseif a==2 then r=20 else r=30 end return r",
                23,
            ),
            (
                "local a=9 if a<0 then return -1 elseif a==0 then return 0 else return 1 end",
                24,
            ),
            (
                "local n=4 local s=0 if n>0 then local t=n*n s=t+1 end return s",
                25,
            ),
            ("local a=3 if a>10 then return 99 end return a*2", 26),
            (
                "local x=5 local y=x if x>3 then y=x+100 end return y",
                27,
            ),
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn loops_match_native() {
        for (body, seed) in [
            ("local s=0 for i=1,10 do s=s+i end return s", 31u64), // 55
            ("local s=0 for i=1,10,2 do s=s+i end return s", 32),  // 25
            ("local s=0 for i=10,1,-1 do s=s+i end return s", 33), // 55
            (
                "local n=5 local f=1 while n>1 do f=f*n n=n-1 end return f",
                34,
            ), // 120
            (
                "local s=0 for i=1,10 do if i>5 then break end s=s+i end return s",
                35,
            ), // 15
            (
                "local s=0 for i=1,10 do if i%2==0 then continue end s=s+i end return s",
                36,
            ), // 25
            (
                "local s=0 for i=1,3 do for j=1,3 do s=s+i*j end end return s",
                37,
            ), // 36
            (
                "local i=0 while true do i=i+1 if i==7 then break end end return i",
                38,
            ), // 7
            ("local n=4 local s=0 for i=1,n*2 do s=s+1 end return s", 39), // 8
            (
                "local a=3 local s=0 while a>0 do s=s+a a=a-1 end return s",
                40,
            ), // 6
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn tables_and_strings_match_native() {
        for (body, seed) in [
            ("local t={10,20,30} return t[2]", 41u64),         // 20
            ("local t={} t[1]=5 t[2]=7 return t[1]+t[2]", 42), // 12
            ("local t={a=1,b=2} return t.a+t.b", 43),          // 3
            ("local t={x={y=9}} return t.x.y", 44),            // 9
            ("local t={1,2,3,4} return #t", 45),               // 4
            ("return #\"hello\"", 46),                         // 5
            ("local s=\"ab\" return s", 47),                   // ab
            ("local t={} t.name=\"hi\" return t.name", 48),    // hi
            (
                "local t={} for i=1,5 do t[i]=i*i end local s=0 for i=1,5 do s=s+t[i] end return s",
                49,
            ), // 55
            ("local k=\"key\" local t={} t[k]=42 return t[k]", 50), // 42
            ("local t={[1+1]=99} return t[2]", 51),            // 99
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn generic_iteration_matches_native() {
        for (body,seed) in [
            ("local s=0 for k,v in ipairs({2,4,6}) do s+=k*v end return s",701),
            ("local f={} for k,v in {2,4,6} do f[k]=function() return k,v end end return f[1](),f[2](),f[3]()",702),
            ("local t=setmetatable({}, {__metatable=false,__iter=function() return next,{7,8,9},nil end}) local s=0 for k,v in t do if k==2 then continue end s+=v if k==3 then break end end return s",703),
            ("local s=0 for k,v in {2,3} do for a,b in {4,5} do s+=v*b if a==2 and k==2 then return s,nil,8 end end end return -1",704),
            ("local thread=coroutine.running() local s=0 local t=setmetatable({}, {__iter=function() assert(coroutine.running()==thread) return function(_,k) assert(coroutine.running()==thread) k=(k or 0)+1 if k<=3 then return k,k*2 end end end}) for k,v in t do s+=v end return s",705),
            ("local t=setmetatable({}, {__call=function(_,state,k) k=(k or 0)+1 if k<=3 then return k,false,nil,7 end end}) local n=0 for k,a,b,c in t do assert(a==false and b==nil and c==7) n+=1 end return n",706),
        ] { differential(body,seed); }
    }

    #[test]
    fn luau_expressions_assignments_and_types_match_native() {
        for (body, seed) in [
            ("local n=0 local function hit(v) n+=1 return v end local x=if hit(false) then hit(1) elseif hit(true) then hit(nil) else hit(3) return x,n", 601),
            ("local n=0 local t={x=4} local function obj() n+=1 return t end local function key() n+=2 return 'x' end local function rhs() n+=4 return 3 end obj()[key()]+=rhs() t.x//=2 return t.x,n", 602),
            ("local n=0 local t=setmetatable({}, {__index=function() n+=1 return 5 end,__newindex=function(_,k,v) n+=10 end}) t.x*=3 return n", 603),
            ("local events='' local t=setmetatable({}, {__tostring=function() events..='s' return 'T' end}) local function f() events..='f' return nil end local s=`100% {t} {f()} \\{ok\\} \\` \\n` return s,events", 604),
            ("local string={format=function() return 'shadow' end} local x=5 return `value={x}`", 605),
            ("type Pair<T> = {first:T,second:T} type N=number local x:N=2 local function add(a:N,b:N):N return a+b end return add(x,3)", 606),
        ] {
            differential(body, seed);
        }
    }

    #[test]
    fn tampered_tape_fails_closed() {
        let ast = luaris_ast::parse("local a=3 local b=4 return a*b").unwrap();
        let program = compile_block(ast.nodes()).unwrap();
        let chunk = emit_on_big_stack(program, 42);
        let tampered = chunk.replacen(
            "prepare(prototypes)",
            "prepare(prototypes) prototypes.code[4][1]=0",
            1,
        );
        assert_ne!(tampered, chunk, "test must actually mutate the tape");
        let out = run_luau(&format!(
            "local ok,err=pcall(function()\n{tampered}\nreturn __onyx end)\nprint(ok,tostring(err):find('ONYX_CODE')~=nil)"
        ));
        assert!(out.starts_with("false\ttrue"), "tamper not rejected: {out}");
    }
    fn tuple_protected_fixture(source: &str, implementation: crate::bytecode_vm::VmImplementation, lua51: bool) -> String {
        use luaris_ast::Transform;
        let source=source.to_owned();
        std::thread::Builder::new().stack_size(256*1024*1024).spawn(move||{
            let _scope=luaris_ast::source_map::Scope::enter(&source);
            let ast=luaris_ast::source_map::mark_original(luaris_ast::parse(&source).unwrap());
            luaris_ast::print(&crate::bytecode_vm::BytecodeVm::with_config(73,crate::bytecode_vm::BytecodeVmConfig{implementation,lua51,..Default::default()}).apply(ast))
        }).unwrap().join().unwrap()
    }

    #[test]
    fn sole_expanding_tail_avoids_one_pack_per_multi_result_assignment() {
        use crate::bytecode_vm::VmImplementation::*;
        use super::language::tests::execute;
        let source="return function(n) local total=0 for i=1,n do local a,b,c,d=values() assert(a==7 and b==nil and c==false and d==nil) total=total+a end return total end";
        for implementation in [Onyx,Mica,Garnet,Spinel,Iolite,Beryl] {
            for lua51 in [false,true] {
                let output=tuple_protected_fixture(source,implementation,lua51);
                let harness=format!("local packs=0 table=setmetatable({{pack=function(...) packs=packs+1 return {{n=select('#',...),...}} end}},{{__index=table}}) values=function() return 7,nil,false,nil end local function boot(...)\n{output}\nend local work=boot() packs=0 assert(work(1)==7) local once=packs packs=0 assert(work(7)==49) local seven=packs assert(seven-once==6,'one='..once..', seven='..seven) return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"),"{implementation:?}/{lua51}");
            }
        }
    }

    #[test]
    fn exact_tail_reuse_preserves_arity_iteration_methods_and_suspension() {
        use crate::bytecode_vm::VmImplementation::*;
        use super::language::tests::execute;
        let cases=[
            "local function values() return nil,7,nil,false,nil end local a,b,c,d,e=values() return a,b,c,d,e",
            "local function none() end local function count(...) return select('#',...),... end return count(none()),count((none())),count(1,none())",
            "local function values() return nil,false,7,nil end local function count(...) return select('#',...),... end return count(values()),count(1,values())",
            "local function read(...) local a,b,c,d=... local t={...} return a,b,c,d,t[1],t[2],t[3],t[4],select('#',...) end return read(7,nil,false,nil)",
            "local function step(_,last) local n=(last or 0)+1 if n<=2 then return n end end local function drive(...) local sum=0 for i in ... do for j in ... do sum=sum+i*j end end return sum,select('#',...),select(2,...)==nil,select(3,...)==nil end return drive(step,nil,nil)",
            "local log='' local object=setmetatable({},{__index=function() log=log..'i' return function(self,...) return select('#',...),... end end}) local function args() log=log..'a' return nil,false,nil end local a,b,c,d=object:read(args()) return log,a,b,c,d",
            "local order='' local object=setmetatable({},{__newindex=function(self,key,value) order=order..key rawset(self,key,value) end}) local function values() return 7,false end object.a,object.b=values() return order,object.a,object.b",
            "local function pack(...) return {n=select('#',...),...} end local function work(...) local a,b,c,d=... coroutine.yield(a,b,c,d) local e,f,g,h=... return e,f,g,h end local c=coroutine.create(work) local start=pack(coroutine.resume(c,7,nil,false,nil)) assert(start.n==5 and start[1] and start[2]==7 and start[3]==nil and start[4]==false and start[5]==nil) local finish=pack(coroutine.resume(c)) return finish.n,finish[1],finish[2],finish[3],finish[4],finish[5]",
        ];
        for implementation in [Onyx,Mica,Garnet,Spinel,Iolite,Beryl] {
            for lua51 in [false,true] {
                for source in cases {
                    let output=tuple_protected_fixture(source,implementation,lua51);
                    assert_eq!(execute(&output,lua51),execute(source,lua51),"{implementation:?}/{lua51}: {source}");
                }
            }
        }
    }

    #[test]
    fn tail_copy_elision_does_not_erase_empty_returns_or_arbitrary_pack_zero() {
        let tail=luaris_ast::parse("local a,b=values() return a,b").unwrap();
        let program=compile_body_mode(tail.nodes(),&[],true,false,true).unwrap();
        assert!(!program.code.contains(&(PACK,0)));
        let empty=luaris_ast::parse("return").unwrap();
        let unfused=compile_body_mode(empty.nodes(),&[],true,false,true).unwrap();
        assert!(unfused.code.contains(&(EMPTY,0))&&unfused.code.contains(&(PACK,0)));
        let fused=compile_body(empty.nodes(),&[],true,false).unwrap();
        assert_eq!(fused.code[0],(RETURN_FIXED_STACK,0));
        let mut arbitrary=vec![(PACK,0),(DROP,0)];
        let mut lines=vec![1,1];
        fuse_leaf_pairs(&mut arbitrary,&mut lines);
        assert_eq!(arbitrary,vec![(PACK,0),(DROP,0)]);
    }

    #[test]
    fn scalar_vararg_call_fusion_requires_the_canonical_packet_and_preserves_line_and_jump_entries() {
        let packet=|count|vec![(VARARGS,0),(PACK,count),(CALL,0),(FIRST,0)];
        for count in 1..=4 {
            let mut code=packet(count);let mut lines=vec![41;4];
            fuse_leaf_pairs(&mut code,&mut lines);
            assert_eq!(code,vec![(CALL_VARARG_ONE,count)]);assert_eq!(lines,vec![41]);
        }
        for count in [-1,0,5,CODE_MOD as i64-1] {
            let mut code=packet(count);let mut lines=vec![41;4];fuse_leaf_pairs(&mut code,&mut lines);
            assert_eq!(code,vec![(VARARGS,0),(PACK,count),(CALL_TUPLE_ONE,0)]);
        }
        for at in [0,2,3] {
            let mut code=packet(1);code[at].1=1;let mut lines=vec![41;4];fuse_leaf_pairs(&mut code,&mut lines);
            assert!(!code.iter().any(|row|row.0==CALL_VARARG_ONE));
        }
        for boundary in 1..4 {
            let mut code=packet(1);let mut lines=(0..4).map(|i|if i<boundary {41}else{42}).collect::<Vec<_>>();
            fuse_leaf_pairs(&mut code,&mut lines);
            let expected=if boundary==3 {packet(1)}else{vec![(VARARGS,0),(PACK,1),(CALL_TUPLE_ONE,0)]};
            assert_eq!(code,expected);
            assert_eq!(lines,if boundary==1 {vec![41,42,42]}else if boundary==2 {vec![41,41,42]}else{vec![41,41,41,42]});
        }
        for target in 2..=6 {
            let mut code=vec![(JMP,target)];code.extend(packet(1));code.push((RETONE,0));let mut lines=vec![41;6];
            fuse_leaf_pairs(&mut code,&mut lines);
            let expected=match target {
                2=>vec![(JMP,2),(CALL_VARARG_ONE,1),(RETONE,0)],
                3|4=>vec![(JMP,target),(VARARGS,0),(PACK,1),(CALL_TUPLE_ONE,0),(RETONE,0)],
                5=>vec![(JMP,5),(VARARGS,0),(PACK,1),(CALL,0),(FIRST,0),(RETONE,0)],
                _=>vec![(JMP,3),(CALL_VARARG_ONE,1),(RETONE,0)],
            };
            assert_eq!(code,expected,"target {target}");
        }
        let ast=luaris_ast::parse("return function(callee,prefix,...) local first=callee(prefix,...) return first end").unwrap();
        for lua51 in [false,true] {
            let raw=compile_body_mode(ast.nodes(),&[],true,lua51,true).unwrap();
            let compiled=compile_body_mode(ast.nodes(),&[],true,lua51,false).unwrap();
            assert!(raw.children[0].code.windows(4).any(|rows|rows==packet(1).as_slice()));
            assert!(!raw.children[0].code.iter().any(|row|row.0==CALL_VARARG_ONE));
            assert!(compiled.children[0].code.contains(&(CALL_VARARG_ONE,1)));
            assert_eq!(raw.children[0].constants,compiled.children[0].constants,"neutral graph input and constants stay unchanged");
        }
    }

    #[test]
    fn cached_frame_finish_forwards_exact_scalars_without_result_packets_even_after_errors() {
        let program=compile_block(luaris_ast::parse("return function(value,fail) if fail then error(value,0) end return value end").unwrap().nodes()).unwrap();
        for seed in [40,41,73,334462] {for lua51 in [false,true] {
            let output=emit_function(&program,seed);
            let script=format!(r#"local standardTable=table
local original=standardTable.pack or function(...) return {{n=select('#',...),...}} end
local table=setmetatable({{}},{{__index=standardTable}})
local packets=0 table.pack=function(...) packets=packets+1 return original(...) end
local function boot(...) {output} return __onyx_run(...) end local work=boot() work(7)
local function arity(...) return select('#',...),... end
packets=0
for i=1,8 do assert(work(i)==i) local n,value=arity(work(nil)) assert(n==1 and value==nil) end
assert(packets==0,'scalar result packet')
for _,marker in ipairs({{{{}},function() end}}) do
 local ok,reason=pcall(work,marker,true) assert(not ok and rawequal(reason,marker),'error identity')
 packets=0 local n,value=arity(work(nil)) assert(n==1 and value==nil and packets==0,'fresh frame after error')
end return true"#);
            assert_eq!(language::tests::execute(&script,lua51),language::tests::execute("return true",lua51),"{seed}/{lua51}");
        }}
    }

    fn scalar_vararg_physical_probe(fixed:usize,fused:bool,lua51:bool,line:usize)->OnyxProgram {
        let mut program=compile_body_mode(&Block::new(),&[],true,lua51,true).unwrap();
        program.parameters=fixed+1;program.locals=fixed+1;
        program.code=(1..=fixed+1).map(|slot|(PUSHL,slot as i64)).collect();
        program.code.extend([(VARARGS,0),(PACK,fixed as i64)]);
        if fused {program.code.extend([(CALL,0),(FIRST,0)]);} else {program.code.push((CALL_TUPLE_ONE,0));}
        program.code.push((RETONE,0));program.source_lines=vec![line;program.code.len()];
        if fused {
            fuse_leaf_pairs(&mut program.code,&mut program.source_lines);
            assert_eq!(program.code.iter().filter(|row|row.0==CALL_VARARG_ONE).count(),1);
            assert!(!program.code.iter().any(|row|row.0==VARARGS));
        }
        program
    }

    fn scalar_vararg_physical_source(fixed:usize,fused:bool,lua51:bool)->String {
        let source=emit_function(&scalar_vararg_physical_probe(fixed,fused,lua51,0),7331);
        if lua51 {
            // Match production's source-error-free ABI so stock Lua5.1 can yield.
            let protected="return finish(protect(execute,frame,prototype,up,...))";
            assert!(source.contains(protected));
            source.replace(protected,"if policy.lines then return finish(protect(execute,frame,prototype,up,...)) else return finish(true,execute(frame,prototype,up,...)) end")
        }else{source}
    }

    #[test]
    fn scalar_vararg_call_retains_all_guard_cutoffs_and_effect_order() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for fixed in 1..=4 {
            let before=scalar_vararg_physical_source(fixed,false,lua51);
            let after=scalar_vararg_physical_source(fixed,true,lua51);
            let prefix=["false","nil","17","'prefix'"][..fixed].join(",");
            let source=format!(r#"local function before_factory() {before} return __onyx_factory end
local function after_factory() {after} return __onyx_factory end
local before,after=before_factory(),after_factory()
local pack=table.pack or function(...)return {{n=select('#',...),...}}end
local function attempt(factory,cutoff,value)
 local armed,checks,effects=false,0,0 local trace={{}}
 local f=factory(function() if armed then checks=checks+1 trace[#trace+1]=effects if checks==cutoff then return false end end return true end)
 local function callee(...) effects=effects+1 assert(select('#',...)=={fixed}+3) return value,nil,'ignored' end
 armed=true local result=pack(pcall(f,callee,{prefix},nil,false,nil))
 if not result[1] then local ok,err=pcall(f,callee,{prefix}) assert(not ok and err=='ONYX_REVOKED') end
 return checks,result.n,result[1],result[2],effects,table.concat(trace,',')
end
for item=1,3 do
 local value=17 if item==2 then value=false elseif item==3 then value=nil end
 local a,b,c,d,e,f=attempt(before,0,value) local p,q,r,s,t,u=attempt(after,0,value)
 assert(a==p and b==q and c==r and d==s and e==t and f==u and c and d==value and e==1,'unguarded scalar call')
 for cutoff=1,a+1 do
  local a,b,c,d,e,f=attempt(before,cutoff,value) local p,q,r,s,t,u=attempt(after,cutoff,value)
  assert(a==p and b==q and c==r and d==s and e==t and f==u,'call checkpoint '..cutoff)
 end
end return true"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"fixed={fixed}/lua51={lua51}");
        }}
    }

    #[test]
    fn scalar_vararg_call_keeps_nil_holes_callable_values_errors_reentry_yields_and_revocation() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for fixed in 1..=4 {
            let before=scalar_vararg_physical_source(fixed,false,lua51);
            let after=scalar_vararg_physical_source(fixed,true,lua51);
            let prefix=["false","nil","17","'prefix'"][..fixed].join(",");
            let source=format!(r#"local function before_factory() {before} return __onyx_factory end
local function after_factory() {after} return __onyx_factory end
local pack=table.pack or function(...)return {{n=select('#',...),...}}end
for _,factory in ipairs({{before_factory(),after_factory()}}) do
 local f=factory()
 local function inspect(...)
  local args=pack(...) assert(args.n=={fixed}+3 and args[1]==false)
  if {fixed}>=2 then assert(args[2]==nil) end if {fixed}>=3 then assert(args[3]==17) end if {fixed}>=4 then assert(args[4]=='prefix') end
  assert(args[{fixed}+1]==nil and args[{fixed}+2]==false and args[{fixed}+3]==nil)
 end
 local first={{}} local value=pack(f(function(...) inspect(...) return first,nil,false end,{prefix},nil,false,nil))
 assert(value.n==1 and rawequal(value[1],first))
 value=pack(f(function(...) inspect(...) end,{prefix},nil,false,nil)) assert(value.n==1 and value[1]==nil)
 local callable=setmetatable({{}},{{__call=function(self,...) inspect(...) return false,nil,17 end}})
 value=pack(f(callable,{prefix},nil,false,nil)) assert(value.n==1 and value[1]==false)
 assert(f(function(...) assert(select('#',...)=={fixed}) return 7 end,{prefix})==7,'empty tail')
 for _,marker in ipairs({{{{}},function()end}}) do
  local ok,reason=pcall(f,function()error(marker,0)end,{prefix},nil,false,nil) assert(not ok and rawequal(reason,marker))
 end
 local depth,seen=0,0 local reenter
 reenter=function(...) inspect(...) seen=seen+1 if depth==0 then depth=1 local result=f(reenter,...) depth=0 return result+1 end return 23,nil,false end
 assert(f(reenter,{prefix},nil,false,nil)==24 and seen==2,'reentrant activation')
 local co=coroutine.create(function()return f(function(...)inspect(...) return coroutine.yield('paused',nil,false)end,{prefix},nil,false,nil)end)
 local ok,label,hole,flag=coroutine.resume(co) assert(ok and label=='paused' and hole==nil and flag==false)
 value=pack(coroutine.resume(co,nil,false,17)) assert(value.n==2 and value[1] and value[2]==nil and coroutine.status(co)=='dead','first yielded result')
 local g,stop=factory() local co=coroutine.create(function()return g(function(...)inspect(...) coroutine.yield('paused') return 99 end,{prefix},nil,false,nil)end)
 local ok,label=coroutine.resume(co) assert(ok and label=='paused') assert(stop('test'))
 local ok,reason=coroutine.resume(co) assert(not ok and reason=='ONYX_REVOKED' and coroutine.status(co)=='dead')
 local ok,reason=pcall(g,function()return 99 end,{prefix}) assert(not ok and reason=='ONYX_REVOKED')
end return true"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"fixed={fixed}/lua51={lua51}");
        }}
    }

    #[test]
    fn scalar_vararg_call_bounds_arguments_preserves_original_lines_and_rejects_absent_gap_wires() {
        use super::language::tests::execute;
        use std::collections::HashSet;
        let mut alphabets=HashSet::new();
        for seed in 0..128 {
            let wire=wire_opcodes(seed);assert_eq!(wire.iter().collect::<HashSet<_>>().len(),256);
            assert!((178..192).contains(&wire[CALL_VARARG_ONE as usize]));alphabets.insert(wire[CALL_VARARG_ONE as usize]);
        }
        assert!(alphabets.len()>1);
        let alias_seed=(0..4096).find(|&seed|{let wire=wire_opcodes(seed);wire[CALL_VARARG_ONE as usize]==wire[FORSTEP as usize]+128}).unwrap();
        for lua51 in [false,true] {
            for fused in [false,true] {
                let emitted=emit_function(&scalar_vararg_physical_probe(1,fused,lua51,41),7331);
                let harness=format!("{emitted} local ok,reason=pcall(__onyx_run,function()error('scalar-call-error',0)end,false,nil) assert(not ok and reason=='scalar-call-error',tostring(reason)) return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"));
            }
            // Without line maps the runtime drops its error-mapping helpers
            // (type_of/find); it must still load and keep level-0 text.
            for fused in [false,true] {
                let emitted=emit_function(&scalar_vararg_physical_probe(1,fused,lua51,0),7331);
                let harness=format!("{emitted} local ok,reason=pcall(__onyx_run,function()error('unmapped-error',0)end,false,nil) assert(not ok and reason=='unmapped-error',tostring(reason)) return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"));
            }
            for argument in [0,5,CODE_MOD as i64-1] {
                let mut program=scalar_vararg_physical_probe(1,true,lua51,0);
                program.code.iter_mut().find(|row|row.0==CALL_VARARG_ONE).unwrap().1=argument;
                let emitted=emit_function(&program,7331);
                let harness=format!("{emitted} local called=false local ok,reason=pcall(__onyx_run,function()called=true end,false,nil) assert(not ok and reason=='ONYX_CALL' and not called,tostring(reason)) return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"));
            }
            for seed in [40,41,alias_seed] {
                let program=compile_block(luaris_ast::parse("local total=0 for i=1,3 do total=total+i end return total").unwrap().nodes()).unwrap();
                assert!(program.code.iter().any(|row|row.0==FORSTEP));
                let mut forged=scalar_vararg_physical_probe(1,true,lua51,0);forged.code[0]=(CALL_VARARG_ONE,1);
                let prototype=prototype(&forged,seed,&wire_opcodes(seed),&instruction_fields(seed));
                let source=emit_runtime(&[&program],seed,&prototype,"{}",false);
                assert!(!source.contains("stack[base+4],unpack(varargs,1,varargs.n)"),"unused call body must prune");
                let harness=format!("{source} local ok,reason=pcall(__onyx_run) assert(not ok and reason=='ONYX_OP',tostring(reason)) local ok,reason=pcall(__onyx_run) assert(not ok and reason=='ONYX_REVOKED') return true");
                assert!(execute(&harness,lua51).contains("boolean\ttrue"),"absent gap/{seed}/{lua51}");
            }
        }
    }

    #[test]
    fn tuple_write_fusion_checks_modes_word_domain_edges_and_source_lines() {
        let packet=|source,item,destination,write| vec![(PUSHL,source),(TUPLEGET,item),(write,destination)];
        for (write,mode) in [(STOREL,0),(STORECELL,1),(DECLARE,2),(SETUP,3)] {
            let mut code=packet(17,6,19,write); let mut lines=vec![41;3];
            fuse_leaf_pairs(&mut code,&mut lines);
            assert_eq!(code,vec![(TUPLE_WRITE,17+5*512+19*4096+mode*4_194_304)]);
            assert_eq!(lines,vec![41]);
        }
        for (source,item,destination,write) in [
            (0,1,2,STOREL),(512,1,2,STOREL),(1,0,2,STOREL),(1,9,2,STOREL),
            (1,1,0,STOREL),(1,1,1024,STOREL),(2,1,2,STOREL),
            (509,8,1023,SETUP),(510,8,1023,SETUP),(511,8,1023,SETUP),
        ] {
            let original=packet(source,item,destination,write);
            let mut code=original.clone(); let mut lines=vec![41;3];
            fuse_leaf_pairs(&mut code,&mut lines); assert_eq!(code,original);
        }
        let mut maximum=packet(508,8,1023,SETUP); let mut lines=vec![41;3];
        fuse_leaf_pairs(&mut maximum,&mut lines);
        assert_eq!(maximum,vec![(TUPLE_WRITE,CODE_MOD as i64-1)]);
        for target in [3,4] {
            let mut code=vec![(JMP,target)]; code.extend(packet(17,6,19,STOREL));
            let original=code.clone(); let mut lines=vec![41;4];
            fuse_leaf_pairs(&mut code,&mut lines); assert_eq!(code,original);
        }
        for mut lines in [vec![41,42,42],vec![41,41,42]] {
            let original=packet(17,6,19,STOREL); let mut code=original.clone();
            fuse_leaf_pairs(&mut code,&mut lines); assert_eq!(code,original);
        }
    }

    #[test]
    fn tuple_write_keeps_neutral_raw_triples_and_live_cell_modes() {
        let raw=luaris_ast::parse("local a,b=... return a,b").unwrap();
        let expected=vec![(VARARGS,0),(STOREL,1),(PUSHL,1),(TUPLEGET,1),(STOREL,2),
            (PUSHL,1),(TUPLEGET,2),(STOREL,3),(PUSHNIL,0),(STOREL,1),
            (PUSHL,2),(PUSHL,3),(EMPTY,0),(PACK,2),(RET,0),(EMPTY,0),(RET,0)];
        for lua51 in [false,true] {
            assert_eq!(compile_body_mode(raw.nodes(),&[],true,lua51,true).unwrap().code,expected);
        }
        let source="local a,b,c,d=values() local function update() a,b=values() return a,b,c end return update";
        let ast=luaris_ast::parse(source).unwrap();
        for lua51 in [false,true] {
            let neutral=compile_body_mode(ast.nodes(),&[],true,lua51,true).unwrap();
            fn check(program:&OnyxProgram) {
                assert!(!program.code.iter().any(|row|row.0==TUPLE_WRITE));
                for child in &program.children {check(child);}
            }
            check(&neutral);
            assert!(neutral.code.iter().any(|row|row.0==TUPLEGET));
            let legacy=compile_body_mode(ast.nodes(),&[],true,lua51,false).unwrap();
            fn modes(program:&OnyxProgram,out:&mut Vec<i64>) {
                out.extend(program.code.iter().filter_map(|&(op,arg)|(op==TUPLE_WRITE).then_some(arg/4_194_304)));
                for child in &program.children {modes(child,out);}
            }
            let mut found=Vec::new(); modes(&legacy,&mut found);
            for mode in [0,2,3] {assert!(found.contains(&mode),"{found:?}");}
        }
    }

    fn tuple_write_physical_probe(write:u8,fused:bool,lua51:bool,source_table:bool,line:usize)->OnyxProgram {
        let mut program=compile_body_mode(&Block::new(),&[],true,lua51,true).unwrap();
        let mut code=Vec::new();
        if write==STORECELL {code.extend([(PUSHNIL,0),(DECLARE,2)]);}
        if source_table {code.push((GETUP,1));} else {code.push((VARARGS,0));}
        code.extend([(STOREL,1),(PUSHL,1),(TUPLEGET,1),(write,2)]);
        code.push((match write {STORECELL|DECLARE=>PUSHCELL,SETUP=>GETUP,_=>PUSHL},2));
        code.push((RETONE,0));
        program.code=code; program.source_lines=vec![line;program.code.len()];
        program.locals=2;
        if matches!(write,STORECELL|DECLARE) {program.cell_slots=vec![2];}
        if source_table || write==SETUP {
            program.free_names=vec!["__TUPLE_SOURCE".into(),"__TUPLE_TARGET".into()];
            program.capture_access=vec![u8::from(source_table),if write==SETUP {3}else{0}];
        }
        if fused {
            let before=program.code.len();
            fuse_leaf_pairs(&mut program.code,&mut program.source_lines);
            assert_eq!(program.code.len(),before-2);
            assert_eq!(program.code.iter().filter(|row|row.0==TUPLE_WRITE).count(),1);
        }
        program
    }

    #[test]
    fn tuple_write_retains_all_owner_checkpoints_order_and_denial() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for write in [STOREL,STORECELL,DECLARE,SETUP] {
            let before=emit_function(&tuple_write_physical_probe(write,false,lua51,false,0),7331);
            let after=emit_function(&tuple_write_physical_probe(write,true,lua51,false,0),7331);
            let source=format!(r#"
local function before_factory() {before} return __onyx_factory end
local function after_factory() {after} return __onyx_factory end
local before,after=before_factory(),after_factory()
local pack=table.pack or function(...) return {{n=select('#',...),...}} end
local function attempt(factory,cutoff,value)
 __TUPLE_TARGET='unset'
 local armed,calls,trace=false,0,{{}}
 local f=factory(function()
  if armed then calls=calls+1 trace[#trace+1]=type(__TUPLE_TARGET)..':'..tostring(__TUPLE_TARGET)
   if calls==cutoff then return false end
  end
  return true
 end)
 armed=true
 local result=pack(pcall(f,value))
 if not result[1] then local ok,err=pcall(f,99) assert(not ok and err=='ONYX_REVOKED') end
 return calls,result.n,result[1],result[2],__TUPLE_TARGET,table.concat(trace,'|')
end
for item=1,3 do
 local value=17 if item==2 then value=false elseif item==3 then value=nil end
 local calls,n,ok,result,target,trace=attempt(before,0,value)
 local b,c,d,e,f,g=attempt(after,0,value)
 assert(calls==b and n==c and ok==d and result==e and target==f and trace==g)
 assert(ok and result==value)
 for cutoff=1,calls+1 do
  local a,b,c,d,e,f=attempt(before,cutoff,value)
  local p,q,r,s,t,u=attempt(after,cutoff,value)
  assert(a==p and b==q and c==r and d==s and e==t and f==u,'checkpoint '..cutoff)
 end
end
return true
"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"write={write}/lua51={lua51}");
        }}
    }

    #[test]
    fn tuple_write_metatable_read_denial_errors_reentry_and_original_lines() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for fused in [false,true] {
            // A direct physical fixture deliberately generalizes the private
            // tuple to an indexed object, checking the post-read boundary.
            let emitted=emit_function(&tuple_write_physical_probe(SETUP,fused,lua51,true,41),7331);
            let source=format!(r#"
{emitted}
local allowed=true local f=__onyx_factory(function() return allowed end)
__TUPLE_TARGET='unchanged'
__TUPLE_SOURCE=setmetatable({{}},{{__index=function() allowed=false return 17 end}})
local ok,err=pcall(f)
assert(not ok and tostring(err):find('ONYX_REVOKED',1,true))
assert(__TUPLE_TARGET=='unchanged')
allowed=true local g=__onyx_factory(function() return allowed end)
local reason={{}}
__TUPLE_SOURCE=setmetatable({{}},{{__index=function() error(reason,0) end}})
local ok,err=pcall(g) assert(not ok and err==reason)
__TUPLE_SOURCE=setmetatable({{}},{{__index=function() error('lookup-error',0) end}})
local ok,err=pcall(g) assert(not ok and err=='lookup-error',tostring(err))
local depth=0
__TUPLE_SOURCE=setmetatable({{}},{{__index=function()
 if depth==0 then depth=1 local n=g() depth=0 return n+1 end
 return 19
end}})
assert(g()==20 and __TUPLE_TARGET==20)
return true
"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"fused={fused}/lua51={lua51}");
        }}
    }

    #[test]
    fn tuple_write_actual_pipeline_preserves_tuple_cells_effects_and_yields() {
        use super::language::tests::execute;
        let cases=[
            "local function values() return nil,7,false,nil,9,nil end local a,b,c,d,e,f=values() return a,b,c,d,e,f",
            "local function values() end local a,b,c=values() local d,e,f=(values()),false,nil return a,b,c,d,e,f",
            "local function make(...) local a,b,c,d=... return function() a,b,c,d=d,c,b,a return a,b,c,d end end local f=make(7,nil,false,nil) return f(),f()",
            "local a,b=1,2 local function write(...) a,b=... return a,b end return write(nil,false),write(7,nil)",
            "local callbacks={} local function iter(_,i) i=(i or 0)+1 if i<=3 then return i,nil,false end end for i,a,b in iter do callbacks[i]=function() return i,a,b end end return callbacks[1](),callbacks[2](),callbacks[3]()",
            "local events='' local object=setmetatable({},{__index=function() events=events..'i' return function(self,...) return select('#',...),... end end}) local function args() events=events..'a' return nil,false,nil end local a,b,c,d=object:read(args()) return events,a,b,c,d",
            "local events='' local t=setmetatable({},{__newindex=function(_,k,v) events=events..k..tostring(v) end}) local function rhs() events=events..'r' return 7,false end t.a,t.b=rhs() return events",
            "local function work(...) local a,b,c,d=... coroutine.yield(a,b,c,d) local e,f,g,h=... return e,f,g,h end local co=coroutine.create(work) local a,b,c,d,e=coroutine.resume(co,7,nil,false,nil) assert(a and b==7 and c==nil and d==false and e==nil) return coroutine.resume(co)",
        ];
        for lua51 in [false,true] {for source in cases {
            let output=tuple_protected_fixture(source,crate::bytecode_vm::VmImplementation::Onyx,lua51);
            assert_eq!(execute(&output,lua51),execute(source,lua51),"{lua51}: {source}");
        }}
        let source="local sum=0 local function iter(_,i) i=(i or 0)+1 if i<=4 then return i,nil,false end end for i,a,b in iter do if i==2 then continue end if i==4 then break end sum=sum+i end return sum";
        let output=tuple_protected_fixture(source,crate::bytecode_vm::VmImplementation::Onyx,false);
        assert_eq!(execute(&output,false),execute(source,false));
    }

    #[test]
    fn tuple_write_seeded_family_has_unique_wires_and_prunes_when_unused() {
        use std::collections::HashSet;
        use super::language::tests::execute;
        let ast=luaris_ast::parse("local a,b=... return a,b").unwrap();
        let tuple=compile_block(ast.nodes()).unwrap();
        let scalar=compile_block(luaris_ast::parse("return 7").unwrap().nodes()).unwrap();
        for seed in 0..128 {
            let wire=wire_opcodes(seed);
            assert_eq!(wire[112..128].iter().collect::<HashSet<_>>().len(),16);
            let source=emit_function(&scalar,seed);
            assert!(!source.contains("local item=rest%8+1"));
        }
        for seed in 0..24 {
            let source=emit_function(&tuple,seed);
            assert!(source.contains("local item=rest%8+1"));
            let harness=format!("{source}\nlocal a,b=__onyx_run(7,nil) assert(a==7 and b==nil) return true");
            for lua51 in [false,true] {
                assert!(execute(&harness,lua51).contains("boolean\ttrue"),"{seed}/{lua51}");
            }
        }
    }


    #[test]
    fn nil_test_modes_bounds_canonical_words_and_barriers() {
        let packet=|load,slot,comparison|vec![(load,slot),(PUSHNIL,0),(comparison,0)];
        for (load,mode) in [(PUSHL,0),(PUSHK,1024),(PUSHCELL,2048),(GETUP,3072)] {
            for comparison in [EQ,NE] {for slot in [1,1023] {
                let mut code=packet(load,slot,comparison);let mut lines=vec![41;3];
                fuse_leaf_pairs(&mut code,&mut lines);
                assert_eq!(code,vec![(NIL_COMPARE_BASE+u8::from(comparison==NE),mode+slot)]);
                assert_eq!(lines,vec![41]);
            }}
            for slot in [-1,0,1024,CODE_MOD as i64] {
                let original=packet(load,slot,EQ);let mut code=original.clone();let mut lines=vec![41;3];
                fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,original);
            }
        }
        for original in [vec![(PUSHL,1),(PUSHNIL,7),(EQ,0)],vec![(PUSHL,1),(PUSHNIL,0),(NE,7)]] {
            let mut code=original.clone();let mut lines=vec![41;3];fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,original);
        }
        for mut lines in [vec![41,42,42],vec![41,41,42]] {
            let original=packet(PUSHL,1,EQ);let mut code=original.clone();fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,original);
        }
        for target in [3,4] {
            let mut original=vec![(JMP,target)];original.extend(packet(PUSHL,1,EQ));
            let mut code=original.clone();let mut lines=vec![41;4];fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,original);
        }
        let mut code=vec![(JMP,2),(PUSHL,1),(PUSHNIL,0),(EQ,0)];let mut lines=vec![41;4];
        fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,vec![(JMP,2),(NIL_COMPARE_BASE,1)]);
        let mut code=vec![(PUSHL,1),(PUSHNIL,0),(EQ,0),(ANDJMP,6),(RETONE,0),(RETNONE,0)];let mut lines=vec![41;6];
        fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,vec![(NIL_COMPARE_BASE,1),(ANDJMP,4),(RETONE,0),(RETNONE,0)]);
        let mut code=vec![(PUSHNIL,0),(PUSHL,1),(EQ,0)];let mut lines=vec![41;3];
        fuse_leaf_pairs(&mut code,&mut lines);assert_eq!(code,vec![(PUSHNIL,0),(EQ+64,1)],"nil-left retains the existing RHS-address form");
    }

    #[test]
    fn nil_test_keeps_neutral_ir_constants_and_exact_owned_corpus_incidence() {
        let source="return function(n) local function values(x,...) return x,nil,false,select('#',...),... end local total=0 for i=1,n do local a,b,c,d,e,f=values(i,nil,3) assert(a==i and b==nil and c==false and d==2 and e==nil and f==3) total=total+a end return total end";
        fn inspect(program:&OnyxProgram)->(usize,usize) {
            let mut raw=program.code.windows(3).filter(|rows|matches!(rows[0].0,PUSHL|PUSHK|PUSHCELL|GETUP)&&rows[1]==(PUSHNIL,0)&&matches!(rows[2],(EQ|NE,0))).count();
            let mut fused=program.code.iter().filter(|row|(NIL_COMPARE_BASE..NIL_COMPARE_BASE+2).contains(&row.0)).count();
            for child in &program.children {let (a,b)=inspect(child);raw+=a;fused+=b;}
            (raw,fused)
        }
        let ast=luaris_ast::parse(source).unwrap();
        for lua51 in [false,true] {
            let raw=compile_body_mode(ast.nodes(),&[],true,lua51,true).unwrap();
            let fused=compile_body_mode(ast.nodes(),&[],true,lua51,false).unwrap();
            assert_eq!(inspect(&raw),(2,0));assert_eq!(inspect(&fused),(0,2));
            assert_eq!(raw.constants,fused.constants,"nil adds no constant reader entry");
        }
    }

    fn nil_test_physical_probe(load:u8,comparison:u8,fused:bool,lua51:bool)->OnyxProgram {
        let mut program=compile_body_mode(&Block::new(),&[],false,lua51,true).unwrap();
        program.parameters=1;program.locals=1;
        program.code=vec![(load,1),(PUSHNIL,0),(comparison,0),(RETONE,0)];
        program.source_lines=vec![41;4];
        if load==PUSHCELL {program.cell_slots=vec![1];}
        if load==GETUP {program.free_names=vec!["__NIL_VALUE".into()];program.capture_access=vec![1];}
        if load==PUSHK {program.constants=vec!["17".into()];}
        if fused {fuse_leaf_pairs(&mut program.code,&mut program.source_lines);assert_eq!(program.code.len(),2);}
        program
    }

    #[test]
    fn nil_test_retains_every_guard_cutoff_order_and_irreversible_denial() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for load in [PUSHL,PUSHK,PUSHCELL,GETUP] {for comparison in [EQ,NE] {
            let before=emit_function(&nil_test_physical_probe(load,comparison,false,lua51),7331);
            let after=emit_function(&nil_test_physical_probe(load,comparison,true,lua51),7331);
            let constant=load==PUSHK;let equality=comparison==EQ;
            let source=format!(r#"
local function before_factory() {before} return __onyx_factory end
local function after_factory() {after} return __onyx_factory end
local before,after=before_factory(),after_factory()
local pack=table.pack or function(...)return {{n=select('#',...),...}}end
local function attempt(factory,cutoff,value)
 __NIL_VALUE=value
 local armed,calls,trace=false,0,{{}}
 local f=factory(function()
  if armed then calls=calls+1 trace[#trace+1]=type(__NIL_VALUE)..':'..tostring(__NIL_VALUE) if calls==cutoff then return false end end
  return true
 end)
 armed=true local result=pack(pcall(f,value))
 if not result[1]then local ok,err=pcall(f,99)assert(not ok and err=='ONYX_REVOKED')end
 return calls,result.n,result[1],result[2],table.concat(trace,'|')
end
for item=1,3 do
 local value=17 if item==2 then value=false elseif item==3 then value=nil end
 local a,b,c,d,e=attempt(before,0,value) local p,q,r,s,t=attempt(after,0,value)
 assert(a==p and b==q and c==r and d==s and e==t)
 local expected=value if {constant} then expected=17 end
 if {equality} then expected=expected==nil else expected=expected~=nil end assert(c and d==expected)
 for cutoff=1,a+1 do
  local a,b,c,d,e=attempt(before,cutoff,value) local p,q,r,s,t=attempt(after,cutoff,value)
  assert(a==p and b==q and c==r and d==s and e==t,'checkpoint '..cutoff)
 end
end
return true
"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"load={load}/comparison={comparison}/lua51={lua51}");
        }}}
    }

    #[test]
    fn nil_test_actual_pipeline_preserves_boolean_flow_cells_effects_and_yields() {
        use super::language::tests::execute;
        let cases=[
            "local function f(x) return x==nil,x~=nil end return f(nil),f(false),f(0)",
            "local function f(x,y) return x==nil and y or false,x~=nil or y end return f(nil,7),f(false,9)",
            "local value local function f()return value==nil end local function write(x)value=x end local a=f() write(false) return a,f()",
            "local function f(x)return nil==x,nil~=x end return f(nil),f(false)",
            "local n=0 local function value()n=n+1 return nil end local function f(x)local v=value()return v==nil and x end return f(7),n",
            "local n=0 local t=setmetatable({},{__index=function()n=n+1 return nil end})local function f()local v=t.x return v==nil end return f(),n",
            "local reason={} local t=setmetatable({},{__index=function()error(reason,0)end})local function f()local v=t.x return v==nil end local ok,e=pcall(f)return ok,e==reason",
            "local function f(x)local v=coroutine.yield(x) return v==nil,v~=nil end local co=coroutine.create(f)local a,b=coroutine.resume(co,7)local c,d,e=coroutine.resume(co,nil)return a,b,c,d,e",
        ];
        for lua51 in [false,true] {for source in cases {
            let output=tuple_protected_fixture(source,crate::bytecode_vm::VmImplementation::Onyx,lua51);
            assert_eq!(execute(&output,lua51),execute(source,lua51),"{lua51}: {source}");
        }}
    }

    #[test]
    fn nil_test_wires_are_unique_and_unused_dispatch_fully_prunes() {
        use std::collections::HashSet;
        let scalar=compile_block(luaris_ast::parse("return 7").unwrap().nodes()).unwrap();
        let nil=compile_block(luaris_ast::parse("local value=... return value==nil").unwrap().nodes()).unwrap();
        for seed in 0..128 {
            let wire=wire_opcodes(seed);assert_eq!(wire.iter().collect::<HashSet<_>>().len(),256);
            assert_eq!(wire[176..178].iter().copied().collect::<HashSet<_>>(),HashSet::from([176,177]));
            let normalize=|source:String|source.split_whitespace().collect::<String>();
            assert!(!normalize(emit_function(&scalar,seed)).contains("localb=stack[sp]oldsp=spsp=sp-1"));
            assert!(normalize(emit_function(&nil,seed)).contains("localb=stack[sp]oldsp=spsp=sp-1"));
        }
    }

    #[test]
    fn nil_test_live_source_keeps_original_error_line_reentry_and_post_read_denial() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for fused in [false,true] {
            let emitted=emit_function(&nil_test_physical_probe(GETUP,EQ,fused,lua51),7331);
            let source=format!(r#"
local function build() {emitted} return __onyx_factory end
local base=getfenv() local getter=function()return nil end
local env=setmetatable({{}},{{__index=function(_,name)if name=='__NIL_VALUE'then return getter()end return base[name]end}})
setfenv(build,env) local factory=build()
local reason={{}} getter=function()error(reason,0)end
local f=factory() local ok,err=pcall(f)assert(not ok and err==reason)
getter=function()error('nil-source-error',0)end
local ok,err=pcall(f)assert(not ok and err=='nil-source-error',tostring(err))
local depth=0
getter=function()
 if depth==0 then depth=1 assert(f()==true) depth=0 return false end
 return nil
end
assert(f()==false,'reentrant source gets independent stack')
local allowed=true local g=factory(function()return allowed end)
getter=function()allowed=false return nil end
local ok,err=pcall(g)assert(not ok and tostring(err):find('ONYX_REVOKED',1,true))
local ok,err=pcall(g)assert(not ok and err=='ONYX_REVOKED')
return true
"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"fused={fused}/lua51={lua51}");
        }}
    }

    #[test]
    fn nil_test_clears_popped_slot_after_final_guard_with_existing_registry_hook() {
        use super::language::tests::execute;
        for lua51 in [false,true] {for fused in [false,true] {
            let emitted=emit_function(&nil_test_physical_probe(PUSHL,EQ,fused,lua51),7331);
            let source=format!(r#"
{emitted}
local registry={{}} local armed=false local stack local planted=false local checked=false local secret={{}}
local f=__onyx_factory(function()
 if armed then
  if not stack then for candidate in pairs(registry)do
   if type(candidate)=='table'and type(rawget(candidate,1))=='table'and type(rawget(candidate,2))=='table'and type(rawget(candidate,5))=='number'and rawget(rawget(candidate,1),1)==false then stack=rawget(candidate,1)break end
  end end
  if stack and not planted then rawset(stack,2,secret)planted=true
  elseif planted and not checked then assert(rawget(stack,2)==nil,'popped nil slot must clear after the preceding final guard')checked=true end
 end
 return true
end,nil,nil,registry)
armed=true assert(f(17)==false)assert(planted and checked)assert(rawget(stack,2)==nil)
return true
"#);
            assert!(execute(&source,lua51).contains("boolean\ttrue"),"fused={fused}/lua51={lua51}");
        }}
    }

}
