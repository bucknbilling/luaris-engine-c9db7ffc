//! Bounded, ordered arithmetic superinstructions. These are compile-time native
//! recipes, never an exported interpreter, block, or arbitrary source string.
use super::*;
use std::collections::{HashMap, HashSet};

pub(crate) const MAX_STEPS: usize = 12;
const MAX_INPUTS: usize = 2;
const MAX_IMMEDIATES: usize = 12;
const MAX_SHAPES: usize = 32;
const MAX_SHARED_STEPS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecipeOp {
    Constant,
    Integer,
    Local,
    Capture,
    Unary(Unary),
    Binary(Binary),
}
impl RecipeOp {
    fn encode(self) -> u16 {
        match self {
            Self::Constant => 1,
            Self::Integer => 21,
            Self::Binary(Binary::Index) => 22,
            Self::Local => 2,
            Self::Capture => 3,
            Self::Unary(Unary::Negate) => 4,
            Self::Unary(Unary::Not) => 5,
            Self::Unary(Unary::Length) => 6,
            Self::Binary(operator) => 7 + operator as u16,
        }
    }
    fn decode(value: u16) -> Result<Self, String> {
        Ok(match value {
            1 => Self::Constant,
            2 => Self::Local,
            3 => Self::Capture,
            4 => Self::Unary(Unary::Negate),
            5 => Self::Unary(Unary::Not),
            6 => Self::Unary(Unary::Length),
            7 => Self::Binary(Binary::Add),
            8 => Self::Binary(Binary::Subtract),
            9 => Self::Binary(Binary::Multiply),
            10 => Self::Binary(Binary::Divide),
            11 => Self::Binary(Binary::Modulo),
            12 => Self::Binary(Binary::Power),
            13 => Self::Binary(Binary::Equal),
            14 => Self::Binary(Binary::NotEqual),
            15 => Self::Binary(Binary::Less),
            16 => Self::Binary(Binary::LessEqual),
            17 => Self::Binary(Binary::Greater),
            18 => Self::Binary(Binary::GreaterEqual),
            19 => Self::Binary(Binary::Concat),
            20 => Self::Binary(Binary::FloorDivide),
            21 => Self::Integer,
            22 => Self::Binary(Binary::Index),
            _ => return Err("unknown arithmetic recipe operation".into()),
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecipeStep {
    pub operation: RecipeOp,
    pub left: u8,
    pub right: u8,
}
/// Twelve 15-bit instructions and twelve metadata bits. Keeping the shape in
/// three words preserves Copy KernelKind without inflating every kernel with
/// a heap object or a large fixed array. No local/capture/constant ID is here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RecipeCode([u64; 3]);
impl RecipeCode {
    pub(crate) const MAX_IMMEDIATES: usize = MAX_IMMEDIATES;
    pub(crate) fn new(
        steps: &[RecipeStep],
        inputs: usize,
        immediates: usize,
    ) -> Result<Self, String> {
        if steps.is_empty()
            || steps.len() > MAX_STEPS
            || inputs > MAX_INPUTS
            || immediates > MAX_IMMEDIATES
        {
            return Err("arithmetic recipe exceeds its bounded shape".into());
        }
        let mut code = Self([0; 3]);
        code.0[2] =
            ((steps.len() as u64) | ((inputs as u64) << 4) | ((immediates as u64) << 6)) << 52;
        for (index, step) in steps.iter().enumerate() {
            if step.left > 31 || step.right > 31 {
                return Err("recipe operand exceeds five bits".into());
            }
            let packed = step.operation.encode() as u64
                | ((step.left as u64) << 5)
                | ((step.right as u64) << 10);
            let bit = index * 15;
            let word = bit / 64;
            let offset = bit % 64;
            code.0[word] |= packed << offset;
            if offset > 49 {
                code.0[word + 1] |= packed >> (64 - offset);
            }
        }
        code.validate()?;
        Ok(code)
    }
    pub(crate) fn step_count(self) -> usize {
        ((self.0[2] >> 52) & 15) as usize
    }
    pub(crate) fn input_count(self) -> usize {
        ((self.0[2] >> 56) & 3) as usize
    }
    pub(crate) fn immediate_count(self) -> usize {
        ((self.0[2] >> 58) & 15) as usize
    }
    pub(crate) fn step(self, index: usize) -> Result<RecipeStep, String> {
        if index >= self.step_count() || index >= MAX_STEPS {
            return Err("recipe step index out of bounds".into());
        }
        let bit = index * 15;
        let word = bit / 64;
        let offset = bit % 64;
        let mut value = self.0[word] >> offset;
        if offset > 49 {
            value |= self.0[word + 1] << (64 - offset);
        }
        Ok(RecipeStep {
            operation: RecipeOp::decode((value & 31) as u16)?,
            left: ((value >> 5) & 31) as u8,
            right: ((value >> 10) & 31) as u8,
        })
    }
    pub(crate) fn validate(self) -> Result<(), String> {
        let n = self.step_count();
        let inputs = self.input_count();
        let immediates = self.immediate_count();
        if n == 0
            || n > MAX_STEPS
            || inputs > MAX_INPUTS
            || immediates > MAX_IMMEDIATES
            || self.0[2] >> 62 != 0
        {
            return Err("invalid arithmetic recipe metadata".into());
        }
        let mut used_immediates = 0u16;
        for index in 0..n {
            let step = self.step(index)?;
            match step.operation {
                RecipeOp::Constant | RecipeOp::Integer | RecipeOp::Local | RecipeOp::Capture => {
                    if step.left as usize >= immediates || step.right != 0 {
                        return Err("invalid recipe source operand".into());
                    }
                    used_immediates |= 1 << step.left;
                }
                RecipeOp::Unary(_) => {
                    if step.left as usize >= inputs + index || step.right != 0 {
                        return Err("invalid recipe unary dependency".into());
                    }
                }
                RecipeOp::Binary(_) => {
                    if step.left as usize >= inputs + index || step.right as usize >= inputs + index
                    {
                        return Err("invalid recipe binary dependency".into());
                    }
                }
            }
        }
        if used_immediates != (1u16 << immediates) - 1 {
            return Err("unused recipe immediate operand".into());
        }
        // Unused instruction bits must remain zero, giving equal shapes one
        // canonical key and preventing accidental handler-budget inflation.
        let mut canonical = self;
        for index in n..MAX_STEPS {
            let bit = index * 15;
            let word = bit / 64;
            let offset = bit % 64;
            canonical.0[word] &= !(0x7fffu64 << offset);
            if offset > 49 {
                canonical.0[word + 1] &= !(0x7fffu64 >> (64 - offset));
            }
        }
        if canonical != self {
            return Err("noncanonical unused recipe steps".into());
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct ArithmeticRecipe {
    pub code: RecipeCode,
    pub inputs: [ValueId; MAX_INPUTS],
    pub immediates: [i64; MAX_IMMEDIATES],
}
/// One budget per family+policy batch, shared by every customer prototype.
/// Overflow retains the ordinary verified operations; it never fails a build.
#[derive(Default)]
pub(crate) struct RecipeBudget {
    shapes: HashSet<RecipeCode>,
    steps: usize,
}
impl RecipeBudget {
    fn admit(&mut self, code: RecipeCode) -> bool {
        if self.shapes.contains(&code) {
            return true;
        }
        if self.shapes.len() >= MAX_SHAPES || self.steps + code.step_count() > MAX_SHARED_STEPS {
            return false;
        }
        self.steps += code.step_count();
        self.shapes.insert(code);
        true
    }
}

fn error(reason: impl Into<String>) -> CompileError {
    CompileError {
        instruction: None,
        reason: reason.into(),
    }
}
fn inputs(operation: &Operation, mut visit: impl FnMut(ValueId)) {
    match operation {
        Operation::Binary { left, right, .. } => {
            visit(*left);
            visit(*right);
        }
        Operation::BinaryFused { left, right, .. } => {
            for operand in [left, right] {
                if let BinaryOperand::Value(value) = operand {
                    visit(*value);
                }
            }
        }
        Operation::Unary { value, .. } => visit(*value),
        _ => {}
    }
}
fn width(operation: &Operation) -> Option<(usize, usize)> {
    match operation {
        Operation::BinaryFused { left, right, .. } => Some((
            1 + usize::from(!matches!(left, BinaryOperand::Value(_)))
                + usize::from(!matches!(right, BinaryOperand::Value(_))),
            1,
        )),
        Operation::Binary { .. } | Operation::Unary { .. } => Some((1, 1)),
        Operation::ReadSlot {
            storage: Storage::Local,
            ..
        }
        | Operation::ReadCapture(_) => Some((1, 0)),
        _ => None,
    }
}

fn build(instructions: &[Instruction]) -> Result<ArithmeticRecipe, CompileError> {
    let defined = instructions
        .iter()
        .filter_map(|i| i.result)
        .collect::<HashSet<_>>();
    let mut external = Vec::new();
    for instruction in instructions {
        inputs(&instruction.operation, |id| {
            if !defined.contains(&id) && !external.contains(&id) {
                external.push(id)
            }
        });
    }
    if external.len() > MAX_INPUTS {
        return Err(error("recipe external input bound exceeded"));
    }
    let mut refs = external
        .iter()
        .enumerate()
        .map(|(index, id)| (*id, index as u8))
        .collect::<HashMap<_, _>>();
    let mut steps = Vec::new();
    let mut immediates = Vec::new();
    let mut source = |op: RecipeOp, id: i64, steps: &mut Vec<RecipeStep>| -> u8 {
        let index = immediates.len() as u8;
        immediates.push(id);
        let result = (external.len() + steps.len()) as u8;
        steps.push(RecipeStep {
            operation: op,
            left: index,
            right: 0,
        });
        result
    };
    for instruction in instructions {
        let resolve = |id: ValueId| {
            refs.get(&id)
                .copied()
                .ok_or_else(|| error("recipe operand has no prior definition"))
        };
        match &instruction.operation {
            Operation::ReadSlot {
                slot,
                storage: Storage::Local,
            } => {
                source(RecipeOp::Local, slot.0 as i64, &mut steps);
            }
            Operation::ReadCapture(id) => {
                source(RecipeOp::Capture, id.0 as i64, &mut steps);
            }
            Operation::Binary {
                operator,
                left,
                right,
            } => steps.push(RecipeStep {
                operation: RecipeOp::Binary(*operator),
                left: resolve(*left)?,
                right: resolve(*right)?,
            }),
            Operation::Unary { operator, value } => steps.push(RecipeStep {
                operation: RecipeOp::Unary(*operator),
                left: resolve(*value)?,
                right: 0,
            }),
            Operation::BinaryFused {
                operator,
                left,
                right,
                order,
            } => {
                let mut operands = [0u8; 2];
                let items = [left, right];
                let order = match order {
                    BinaryOrder::LeftFirst => [0, 1],
                    BinaryOrder::RightFirst => [1, 0],
                };
                for index in order {
                    operands[index] = match *items[index] {
                        BinaryOperand::Value(value) => resolve(value)?,
                        BinaryOperand::Constant(id) => {
                            source(RecipeOp::Constant, id.0 as i64, &mut steps)
                        }
                        BinaryOperand::Integer(value)=>source(RecipeOp::Integer,value,&mut steps),
                        BinaryOperand::Local(slot) => {
                            source(RecipeOp::Local, slot.0 as i64, &mut steps)
                        }
                    };
                }
                steps.push(RecipeStep {
                    operation: RecipeOp::Binary(*operator),
                    left: operands[0],
                    right: operands[1],
                });
            }
            _ => return Err(error("ineligible arithmetic recipe operation")),
        }
        let result = instruction
            .result
            .ok_or_else(|| error("recipe operation has no result"))?;
        refs.insert(result, (external.len() + steps.len() - 1) as u8);
    }
    let code = RecipeCode::new(&steps, external.len(), immediates.len()).map_err(error)?;
    let mut input_slots = [ValueId(0); MAX_INPUTS];
    input_slots[..external.len()].copy_from_slice(&external);
    let mut immediate_slots = [0; MAX_IMMEDIATES];
    immediate_slots[..immediates.len()].copy_from_slice(&immediates);
    Ok(ArithmeticRecipe {
        code,
        inputs: input_slots,
        immediates: immediate_slots,
    })
}

pub(crate) fn specialize(graph: &mut Graph, budget: &mut RecipeBudget) -> Result<(), CompileError> {
    let mut counts = vec![0usize; graph.value_count];
    let mut invalid = false;
    let mut count = |id: &mut ValueId| {
        if let Some(n) = counts.get_mut(id.0) {
            *n += 1
        } else {
            invalid = true
        }
    };
    for block in &mut graph.blocks {
        for instruction in &mut block.instructions {
            super::calls::operation_inputs(&mut instruction.operation, &mut count);
        }
        super::calls::terminator_inputs(&mut block.terminator, &mut count);
    }
    if invalid {
        return Err(error("recipe operand is out of bounds"));
    }
    let mut changed = false;
    for block in &mut graph.blocks {
        let mut remove = vec![false; block.instructions.len()];
        let mut end = block.instructions.len();
        while end > 0 {
            end -= 1;
            let last = &block.instructions[end];
            let Some((mut steps, mut maths)) = width(&last.operation).filter(|(_, m)| *m > 0)
            else {
                continue;
            };
            let line = last.source_line;
            let mut needed = HashMap::<ValueId, usize>::new();
            inputs(&last.operation, |id| *needed.entry(id).or_default() += 1);
            let mut start = end;
            let mut best = None;
            while start > 0 {
                let prior = &block.instructions[start - 1];
                let Some((n, m)) = width(&prior.operation) else {
                    break;
                };
                let Some(result) = prior.result else { break };
                // A forwarded local snapshot may feed several steps, all inside this recipe.
                let uses=needed.get(&result).copied().unwrap_or(0);
                let shared_local=uses>1 && counts.get(result.0)==Some(&uses)
                    && matches!(prior.operation,Operation::ReadSlot {storage:Storage::Local,..});
                if prior.source_line != line
                    || (!shared_local && (counts.get(result.0) != Some(&1) || uses!=1))
                    || steps + n > MAX_STEPS
                {
                    break;
                }
                needed.remove(&result);
                inputs(&prior.operation, |id| *needed.entry(id).or_default() += 1);
                steps += n;
                maths += m;
                start -= 1;
                if maths >= 2 && needed.len() <= MAX_INPUTS {
                    best = Some(start);
                }
            }
            if let Some(start) = best {
                let recipe = build(&block.instructions[start..=end])?;
                if budget.admit(recipe.code) {
                    block.instructions[end].operation =
                        Operation::ArithmeticRecipe(Box::new(recipe));
                    remove[start..end].fill(true);
                    changed = true;
                    end = start;
                }
            }
        }
        let mut index = 0;
        block.instructions.retain(|_| {
            let keep = !remove[index];
            index += 1;
            keep
        });
    }
    if changed {
        super::calls::compact(graph)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
