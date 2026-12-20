//! Typed language semantics for independent VM lowerings. This module consumes
//! the unfused frontend; no operand stack or executable Onyx tape is exported.
use super::*;
mod calls;
mod fusion;
mod normalize;
mod local_values;
mod constant_pool;
mod recipes;
pub(crate) use recipes::specialize as specialize_recipes;
#[cfg(test)]
pub(crate) use recipes::RecipeStep;
pub(crate) use recipes::{ArithmeticRecipe, RecipeBudget, RecipeCode, RecipeOp};
#[cfg(test)]
pub(crate) mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ValueId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SlotId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ConstantId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CaptureId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ChildId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct BlockId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RegionId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TupleId(pub ValueId);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Storage {
    Local,
    Cell,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaptureRoute {
    ParentCell(SlotId),
    ParentUpvalue(CaptureId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Binary {
    Add,
    Subtract,
    Multiply,
    Divide,
    Modulo,
    Power,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
    Concat,
    FloorDivide,
    Index,
}
/// Sources read inside one native arithmetic operation. Indices remain sealed
/// target operands; small integers may travel in the authenticated instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOperand {
    Value(ValueId),
    Constant(ConstantId),
    Integer(i64),
    Local(SlotId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOperandKind {
    Value,
    Constant,
    Integer,
    Local,
}
impl BinaryOperand {
    pub(crate) fn kind(self) -> BinaryOperandKind {
        match self {
            Self::Value(_) => BinaryOperandKind::Value,
            Self::Constant(_) => BinaryOperandKind::Constant,
            Self::Integer(_) => BinaryOperandKind::Integer,
            Self::Local(_) => BinaryOperandKind::Local,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOrder {
    LeftFirst,
    RightFirst,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unary {
    Negate,
    Not,
    Length,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallResults {
    Tuple,
    One,
    None,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Effects {
    pub may_raise: bool,
    pub may_call: bool,
    pub may_yield: bool,
    pub writes: bool,
    pub allocates: bool,
}

#[derive(Debug)]
pub(crate) struct Program {
    pub(crate) literal_usage:luaris_ast::provenance::LiteralUsage,
    pub root: Prototype,
    pub lua51: bool,
}
#[derive(Debug)]
pub(crate) struct Prototype {
    pub parameters: usize,
    pub has_vararg: bool,
    pub locals: usize,
    pub cells: Vec<SlotId>,
    pub constants: Vec<String>,
    pub free_names: Vec<String>,
    pub capture_access: Vec<u8>,
    pub captures: Vec<CaptureRoute>,
    pub requested_vm: Option<crate::function_profiles::FunctionVm>,
    pub language_profile: Option<crate::function_profiles::FunctionPreset>,
    pub children: Vec<Prototype>,
    pub body: Body,
}
#[derive(Debug)]
pub(crate) enum Body {
    Graph(Graph),
    External(full_moon::ast::Ast),
}
#[derive(Debug)]
pub(crate) struct Graph {
    pub entry: BlockId,
    pub blocks: Vec<Block>,
    pub regions: Vec<IterRegion>,
    pub value_count: usize,
}
#[derive(Debug)]
pub(crate) struct Block {
    pub parameters: Vec<ValueId>,
    pub instructions: Vec<Instruction>,
    pub terminator: Terminator,
    /// Terminator origin; each preceding instruction retains its own origin.
    pub source_line: usize,
    pub region: Option<RegionId>,
}
#[derive(Debug)]
pub(crate) struct Instruction {
    pub result: Option<ValueId>,
    pub operation: Operation,
    pub source_line: usize,
}
#[derive(Debug)]
pub(crate) enum Operation {
    Constant(ConstantId),
    Nil,
    ReadSlot {
        slot: SlotId,
        storage: Storage,
    },
    WriteSlot {
        slot: SlotId,
        storage: Storage,
        value: ValueId,
    },
    DeclareCell {
        slot: SlotId,
        value: ValueId,
    },
    ConstantWriteSlot {
        slot: SlotId,
        storage: Storage,
        constant: ConstantId,
    },
    ConstantDeclareCell {
        slot: SlotId,
        constant: ConstantId,
    },
    TupleWriteSlot {
        slot: SlotId,
        storage: Storage,
        tuple: TupleId,
        index: usize,
    },
    TupleDeclareCell {
        slot: SlotId,
        tuple: TupleId,
        index: usize,
    },
    ReadCapture(CaptureId),
    WriteCapture {
        capture: CaptureId,
        value: ValueId,
    },
    ReadGlobal(ConstantId),
    Binary {
        operator: Binary,
        left: ValueId,
        right: ValueId,
    },
    BinaryFused {
        operator: Binary,
        left: BinaryOperand,
        right: BinaryOperand,
        order: BinaryOrder,
    },
    ArithmeticRecipe(Box<ArithmeticRecipe>),
    Unary {
        operator: Unary,
        value: ValueId,
    },
    NewTable(i64),
    Index {
        table: ValueId,
        key: ValueId,
    },
    SetIndex {
        table: ValueId,
        key: ValueId,
        value: ValueId,
    },
    SetIndexFused {
        table: ValueId,
        key: BinaryOperand,
        value: BinaryOperand,
        order: BinaryOrder,
    },
    EmptyTuple,
    Pack {
        fixed: Vec<ValueId>,
        tail: TupleId,
    },
    TupleGet {
        tuple: TupleId,
        index: usize,
    },
    Varargs,
    AppendTuple {
        table: ValueId,
        first: usize,
        tuple: TupleId,
    },
    Call {
        callee: ValueId,
        arguments: Arguments,
        results: CallResults,
    },
    BoundCall {
        callee: CallBinding,
        leading: Option<CallBinding>,
        arguments: Vec<ConstantId>,
        results: CallResults,
    },
    PrepareMethod {
        receiver: ValueId,
        key: ConstantId,
    },
    MethodCall {
        receiver: ValueId,
        key: Option<ConstantId>,
        arguments: TupleId,
        results: CallResults,
    },
    Closure(ChildId),
    Interpolate {
        format: ValueId,
        arguments: Vec<ValueId>,
    },
    ForPrepare(SlotId),
    ForCheck(SlotId),
    ForAdvance(SlotId),
}
#[derive(Debug)]
pub(crate) enum Arguments {
    Fixed(Vec<ValueId>),
    Tuple(TupleId),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallBinding {
    Value(ValueId),
    Slot(SlotId,Storage),
    Capture(CaptureId),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Block(BlockId),
    Continue(RegionId),
    Break(RegionId),
}
#[derive(Clone, Debug)]
pub(crate) struct Edge {
    pub target: Target,
    pub arguments: Vec<ValueId>,
    pub unwind: Vec<RegionId>,
}
#[derive(Debug)]
pub(crate) enum Terminator {
    Jump(Edge),
    Branch {
        condition: ValueId,
        truthy: Edge,
        falsy: Edge,
    },
    Return(ReturnValues),
    Iterate {
        region: RegionId,
        iterator: TupleId,
        bindings: ValueId,
        body: Edge,
        after: Edge,
    },
}
#[derive(Debug)]
pub(crate) enum ReturnValues {
    None,
    One(ValueId),
    Tuple(TupleId),
}
#[derive(Clone, Debug)]
pub(crate) struct IterRegion {
    pub arity: usize,
    pub entry: BlockId,
    pub body: BlockId,
    pub after: BlockId,
    pub parent: Option<RegionId>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompileError {
    pub instruction: Option<usize>,
    pub reason: String,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "language IR at {:?}: {}", self.instruction, self.reason)
    }
}
impl std::error::Error for CompileError {}

pub(crate) fn compile_block(
    block: &full_moon::ast::Block,
    lua51: bool,
) -> Result<Program, CompileError> {
    let source = compile_body_mode(block, &[], true, lua51, true).ok_or_else(|| CompileError {
        instruction: None,
        reason: "unsupported language construct".into(),
    })?;
    let literal_usage=source.literal_usage();
    Ok(Program {
        literal_usage,
        root: normalize::prototype(source)?,
        lua51,
    })
}
pub(crate) fn compile_function(
    body: &FunctionBody,
    method: bool,
    lua51: bool,
) -> Result<Program, CompileError> {
    let source =
        compile_function_with_self_mode(body, method, lua51, true).ok_or_else(|| CompileError {
            instruction: None,
            reason: "unsupported language construct or signature".into(),
        })?;
    let literal_usage=source.literal_usage();
    Ok(Program {
        literal_usage,
        root: normalize::prototype(source)?,
        lua51,
    })
}

impl Operation {
    /// Conservative barriers for scheduling and guarded result commitment.
    pub(crate) fn effects(&self) -> Effects {
        use Operation::*;
        match self {
            Constant(_) => Effects {
                may_raise: true,
                ..Default::default()
            },
            TupleWriteSlot { .. } | TupleDeclareCell { .. }
            | ConstantWriteSlot { .. } | ConstantDeclareCell { .. } => Effects {
                may_raise: true,
                may_call: true,
                may_yield: true,
                writes: true,
                allocates: matches!(self, TupleDeclareCell { .. } | ConstantDeclareCell { .. }),
            },
            ReadCapture(_)
            | WriteCapture { .. }
            | ReadGlobal(_)
            | Binary { .. }
            | BinaryFused { .. }
            | ArithmeticRecipe(_)
            | Unary { .. }
            | Index { .. }
            | SetIndex { .. } | SetIndexFused { .. } | BoundCall { .. }
            | Call { .. }
            | PrepareMethod { .. }
            | MethodCall { .. }
            | Interpolate { .. } => Effects {
                may_raise: true,
                may_call: true,
                may_yield: true,
                writes: matches!(
                    self,
                    WriteCapture { .. } | SetIndex { .. } | SetIndexFused { .. } | Call { .. } | BoundCall { .. } | MethodCall { .. }
                ),
                allocates: matches!(
                    self,
                    Call { .. } | BoundCall { .. } | PrepareMethod { .. } | MethodCall { .. } | Interpolate { .. }
                ),
            },
            NewTable(_) | EmptyTuple | Pack { .. } | Varargs | Closure(_) | DeclareCell { .. } => {
                Effects {
                    may_raise: true,
                    allocates: true,
                    writes: matches!(self, DeclareCell { .. }),
                    ..Default::default()
                }
            }
            WriteSlot { .. } | ForAdvance(_) => Effects {
                writes: true,
                ..Default::default()
            },
            ForPrepare(_) => Effects {
                may_raise: true,
                writes: true,
                ..Default::default()
            },
            AppendTuple { .. } => Effects {
                may_raise: true,
                writes: true,
                ..Default::default()
            },
            _ => Effects::default(),
        }
    }
}
