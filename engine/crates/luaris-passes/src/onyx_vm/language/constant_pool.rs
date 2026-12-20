//! Retire frontend constants whose uses were consumed by verified instruction fusion.
use super::*;

pub(super) fn compact(graph: &mut Graph, constants: &mut Vec<String>) -> Result<(), CompileError> {
    let mut live = vec![false; constants.len()];
    let mut invalid = false;
    visit(
        graph,
        &mut |id| match id.0.checked_sub(1).and_then(|index| live.get_mut(index)) {
            Some(used) => *used = true,
            None => invalid = true,
        },
    )?;
    if invalid {
        return Err(error("constant reference is out of bounds"));
    }
    let mut next = 0;
    let map = live
        .iter()
        .map(|&used| {
            if used {
                next += 1;
                next
            } else {
                0
            }
        })
        .collect::<Vec<_>>();
    visit(graph, &mut |id| {
        id.0 = map[id.0 - 1];
    })?;
    let mut index = 0;
    constants.retain(|_| {
        let keep = live[index];
        index += 1;
        keep
    });
    Ok(())
}

fn error(reason: &str) -> CompileError {
    CompileError {
        instruction: None,
        reason: reason.into(),
    }
}

fn visit(graph: &mut Graph, visitor: &mut impl FnMut(&mut ConstantId)) -> Result<(), CompileError> {
    for instruction in graph
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.instructions)
    {
        match &mut instruction.operation {
            Operation::Constant(id) | Operation::ReadGlobal(id) => visitor(id),
            Operation::ConstantWriteSlot {constant,..} | Operation::ConstantDeclareCell {constant,..} => visitor(constant),
            Operation::PrepareMethod { key, .. } => visitor(key),
            Operation::BoundCall {arguments,..} => {for id in arguments {visitor(id);}},
            Operation::SetIndexFused {key,value,..} => {
                for operand in [key,value] {if let BinaryOperand::Constant(id)=operand {visitor(id);}}
            }
            Operation::MethodCall { key: Some(key), .. } => visitor(key),
            Operation::BinaryFused { left, right, .. } => {
                for operand in [left, right] {
                    if let BinaryOperand::Constant(id) = operand {
                        visitor(id);
                    }
                }
            }
            Operation::ArithmeticRecipe(recipe) => {
                let mut seen = [false; RecipeCode::MAX_IMMEDIATES];
                for index in 0..recipe.code.step_count() {
                    let step = recipe.code.step(index).map_err(|reason| error(&reason))?;
                    if !matches!(step.operation, RecipeOp::Constant) {
                        continue;
                    }
                    let slot = usize::from(step.left);
                    if slot >= recipe.code.immediate_count() || slot >= seen.len() {
                        return Err(error("recipe constant metadata is out of bounds"));
                    }
                    if seen[slot] {
                        continue;
                    }
                    seen[slot] = true;
                    let mut id = ConstantId(
                        usize::try_from(recipe.immediates[slot])
                            .map_err(|_| error("recipe constant is negative"))?,
                    );
                    visitor(&mut id);
                    recipe.immediates[slot] = i64::try_from(id.0)
                        .map_err(|_| error("recipe constant exceeds its metadata width"))?;
                }
            }
            Operation::Nil
            | Operation::ReadSlot { .. }
            | Operation::WriteSlot { .. }
            | Operation::DeclareCell { .. }
            | Operation::TupleWriteSlot { .. }
            | Operation::TupleDeclareCell { .. }
            | Operation::ReadCapture(_)
            | Operation::WriteCapture { .. }
            | Operation::Binary { .. }
            | Operation::Unary { .. }
            | Operation::NewTable(_)
            | Operation::Index { .. }
            | Operation::SetIndex { .. }
            | Operation::EmptyTuple
            | Operation::Pack { .. }
            | Operation::TupleGet { .. }
            | Operation::Varargs
            | Operation::AppendTuple { .. }
            | Operation::Call { .. }
            | Operation::MethodCall { key: None, .. }
            | Operation::Closure(_)
            | Operation::Interpolate { .. }
            | Operation::ForPrepare(_)
            | Operation::ForCheck(_)
            | Operation::ForAdvance(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
