//! Forward uncaptured local snapshots within one block, retaining their GC roots.
use super::*;
use std::collections::HashMap;

pub(super) fn forward(graph: &mut Graph, cells: &[SlotId]) -> Result<(), CompileError> {
    let mut aliases = vec![None; graph.value_count];
    let mut changed = false;
    let mut invalid = false;
    for block in &mut graph.blocks {
        let mut locals = HashMap::<SlotId, ValueId>::new();
        let mut remove = vec![false; block.instructions.len()];
        for (index, instruction) in block.instructions.iter_mut().enumerate() {
            super::calls::operation_inputs(&mut instruction.operation, |id| {
                resolve(&aliases, id, &mut invalid);
            });
            match instruction.operation {
                Operation::ReadSlot {
                    slot,
                    storage: Storage::Local,
                } if !cells.contains(&slot) => {
                    let Some(result) = instruction.result else {
                        invalid = true;
                        continue;
                    };
                    if let Some(&value) = locals.get(&slot) {
                        if let Some(alias) = aliases.get_mut(result.0) {
                            *alias = Some(value);
                        } else {
                            invalid = true;
                        }
                        remove[index] = true;
                        changed = true;
                    } else {
                        locals.insert(slot, result);
                    }
                }
                Operation::WriteSlot {
                    slot,
                    storage: Storage::Local,
                    value,
                } if !cells.contains(&slot) => {
                    locals.insert(slot, value);
                }
                Operation::WriteSlot { slot, .. }
                | Operation::TupleWriteSlot { slot, .. }
                | Operation::DeclareCell { slot, .. }
                | Operation::TupleDeclareCell { slot, .. }
                | Operation::ConstantWriteSlot {slot,..}
                | Operation::ConstantDeclareCell {slot,..} => {
                    locals.remove(&slot);
                }
                Operation::ForPrepare(_) | Operation::ForCheck(_) | Operation::ForAdvance(_) => {
                    locals.clear();
                }
                // Calls can mutate captured cells and objects, but cannot replace
                // an uncaptured lexical binding. Keep every write for GC lifetime.
                _ => {}
            }
        }
        super::calls::terminator_inputs(&mut block.terminator, |id| {
            resolve(&aliases, id, &mut invalid);
        });
        let mut index = 0;
        block.instructions.retain(|_| {
            let keep = !remove[index];
            index += 1;
            keep
        });
    }
    if invalid {
        return Err(CompileError {
            instruction: None,
            reason: "local forwarding references an invalid value".into(),
        });
    }
    if changed {
        super::calls::compact(graph)?;
    }
    Ok(())
}

fn resolve(aliases: &[Option<ValueId>], id: &mut ValueId, invalid: &mut bool) {
    for _ in 0..=aliases.len() {
        match aliases.get(id.0) {
            Some(Some(value)) => *id = *value,
            Some(None) => return,
            None => break,
        }
    }
    *invalid = true;
}

#[cfg(test)]
mod tests;
