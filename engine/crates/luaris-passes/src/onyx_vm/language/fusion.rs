//! Remove redundant physical transfers without combining observable arithmetic
//! operations. Only a contiguous, single-use producer suffix may be consumed.
use super::*;
use std::collections::HashSet;

fn error(reason: &str) -> CompileError {
    CompileError {
        instruction: None,
        reason: reason.into(),
    }
}

fn numeric_literal(source: &str) -> bool {
    let source = source.trim();
    // Deliberately conservative: other Lua/Luau numeric spellings keep the
    // ordinary constant operation. Never parse strings/identifiers as numbers.
    source
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_digit() || *b == b'.')
        && source.parse::<f64>().is_ok()
}

pub(super) fn specialize(
    graph: &mut Graph,
    constants: &[String],
    locals: usize,
    cells: &[SlotId],
) -> Result<(), CompileError> {
    let mut counts = vec![0usize; graph.value_count];
    let mut invalid = false;
    let mut count = |id: &mut ValueId| {
        if let Some(uses) = counts.get_mut(id.0) {
            *uses += 1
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
        return Err(error("binary fusion operand is out of bounds"));
    }
    let cells = cells.iter().copied().collect::<HashSet<_>>();
    let mut changed = false;
    for block in &mut graph.blocks {
        // Mark/retain in place: a large straight-line block must not need a
        // second full Instruction allocation just to eliminate transfers.
        let mut remove = vec![false; block.instructions.len()];
        for index in 0..block.instructions.len() {
            if let Operation::Call {callee,arguments:Arguments::Fixed(arguments),results}=&block.instructions[index].operation {
                // Bound handler locals; retain wide and non-contiguous calls.
                if arguments.len()<=16 {
                    let mut replacement=None;
                    for existing_leading in [false,true] {
                        if existing_leading && arguments.is_empty() {continue;}
                        let consumed=arguments.len()-usize::from(existing_leading);
                        let Some(start)=index.checked_sub(consumed) else{continue;};
                        let mut constants_used=Vec::with_capacity(consumed);
                        let mut leading=existing_leading.then(||CallBinding::Value(arguments[0]));
                        for (offset,value) in arguments.iter().skip(usize::from(existing_leading)).enumerate() {
                            let at=start+offset;let input=&block.instructions[at];
                            if remove[at] || input.result!=Some(*value) || counts.get(value.0)!=Some(&1) || input.source_line!=block.instructions[index].source_line {break;}
                            if offset==0 && !existing_leading {
                                leading=match input.operation {
                                    Operation::ReadSlot {slot,storage} if slot.0>0 && slot.0<=locals=>Some(CallBinding::Slot(slot,storage)),
                                    Operation::ReadCapture(capture) if capture.0>0=>Some(CallBinding::Capture(capture)),_=>None,
                                };
                                if leading.is_some() {continue;}
                            }
                            let Operation::Constant(id)=input.operation else{break;};
                            if id.0==0 || id.0>constants.len() {return Err(error("captured call constant is out of bounds"));}
                            constants_used.push(id);
                        }
                        if constants_used.len()+usize::from(leading.is_some())==arguments.len() {
                            // Only move a callee read when it immediately precedes
                            // the consumed argument suffix. Otherwise its existing
                            // SSA value remains the earlier, immutable snapshot.
                            let mut first=start;let mut binding=CallBinding::Value(*callee);
                            if let Some(at)=start.checked_sub(1) {
                                let producer=&block.instructions[at];
                                if !remove[at] && producer.result==Some(*callee) && counts.get(callee.0)==Some(&1) && producer.source_line==block.instructions[index].source_line {
                                    let bound=match producer.operation {
                                        Operation::ReadCapture(capture) if capture.0>0=>Some(CallBinding::Capture(capture)),
                                        Operation::ReadSlot {slot,storage} if slot.0>0 && slot.0<=locals=>Some(CallBinding::Slot(slot,storage)),
                                        _=>None,
                                    };
                                    if let Some(bound)=bound {binding=bound;first=at;}
                                }
                            }
                            replacement=Some((first,Operation::BoundCall {callee:binding,leading,arguments:constants_used,results:*results}));break;
                        }
                    }
                    if let Some((first,operation))=replacement {block.instructions[index].operation=operation;remove[first..index].fill(true);changed=true;}
                }
            }
            if let Operation::SetIndex {table,key,value}=block.instructions[index].operation {
                let (mut a,mut b,mut order)=(BinaryOperand::Value(key),BinaryOperand::Value(value),BinaryOrder::LeftFirst);
                let mut previous=index.checked_sub(1);
                for _ in 0..2 {
                    let Some(at)=previous else{break;};let producer=&block.instructions[at];
                    let (Some(result),Operation::Constant(id))=(producer.result,&producer.operation) else{break;};
                    let uses=usize::from(a==BinaryOperand::Value(result))+usize::from(b==BinaryOperand::Value(result));
                    if remove[at] || producer.source_line!=block.instructions[index].source_line || uses!=1 || counts.get(result.0)!=Some(&1) {break;}
                    if id.0==0 || id.0>constants.len() {return Err(error("table write constant is out of bounds"));}
                    if a==BinaryOperand::Value(result) {a=BinaryOperand::Constant(*id);order=BinaryOrder::LeftFirst;}
                    else {b=BinaryOperand::Constant(*id);order=BinaryOrder::RightFirst;}
                    remove[at]=true;changed=true;previous=at.checked_sub(1);
                }
                if a!=BinaryOperand::Value(key) || b!=BinaryOperand::Value(value) {block.instructions[index].operation=Operation::SetIndexFused {table,key:a,value:b,order};}
            }
            // Only the scalar extraction result must be single-use; the
            // original exact tuple remains available to its other consumers.
            let binding = match block.instructions[index].operation {
                Operation::WriteSlot { slot, storage, value } => Some((slot, Some(storage), value)),
                Operation::DeclareCell { slot, value } => Some((slot, None, value)),
                _ => None,
            };
            if let (Some((slot, storage, value)), Some(previous)) = (binding, index.checked_sub(1)) {
                let producer = &block.instructions[previous];
                if !remove[previous]
                    && block.instructions[index].result.is_none()
                    && producer.result == Some(value)
                    && counts.get(value.0) == Some(&1)
                    && producer.source_line == block.instructions[index].source_line
                    && slot.0 > 0 && slot.0 <= locals
                {
                    let constant=match producer.operation {Operation::Constant(id)=>Some(id),_=>None};
                    if let Operation::TupleGet { tuple, index: element } = producer.operation {
                        if element > 0 {
                            block.instructions[index].operation = match storage {
                                Some(storage) => Operation::TupleWriteSlot { slot, storage, tuple, index: element },
                                None => Operation::TupleDeclareCell { slot, tuple, index: element },
                            };
                            remove[previous] = true;
                            changed = true;
                        }
                    }
                    if let Some(constant)=constant {
                        if constant.0==0 || constant.0>constants.len() {return Err(error("binding constant is out of bounds"));}
                        block.instructions[index].operation=match storage {
                            Some(storage)=>Operation::ConstantWriteSlot {slot,storage,constant},
                            None=>Operation::ConstantDeclareCell {slot,constant},
                        };
                        remove[previous]=true;changed=true;
                    }
                }
            }
            if let Operation::Binary {
                operator,
                left,
                right,
            } = block.instructions[index].operation
            {
                let mut a = BinaryOperand::Value(left);
                let mut b = BinaryOperand::Value(right);
                let mut order = BinaryOrder::LeftFirst;
                let mut previous = index.checked_sub(1);
                for _ in 0..2 {
                    let Some(producer_index) = previous else {
                        break;
                    };
                    let producer = &block.instructions[producer_index];
                    let Some(result) = producer.result else { break };
                    let uses_here = usize::from(a == BinaryOperand::Value(result)) + usize::from(b == BinaryOperand::Value(result));
                    if remove[producer_index]
                        || producer.source_line != block.instructions[index].source_line
                        || uses_here == 0
                        || counts.get(result.0) != Some(&uses_here)
                    {
                        break;
                    }
                    let replacement = match producer.operation {
                        Operation::Constant(id) => {
                            let Some(literal) =
                                id.0.checked_sub(1).and_then(|index| constants.get(index))
                            else {
                                return Err(error("binary fusion constant is out of bounds"));
                            };
                            if operator!=Binary::Index && !numeric_literal(literal) {
                                break;
                            }
                            // Keep float spellings and wide integers in the typed K reader.
                            match literal.parse::<i64>().ok().filter(|value|(0..=1_000_000_000).contains(value)) {
                                Some(value) if literal.bytes().all(|byte|byte.is_ascii_digit())=>BinaryOperand::Integer(value),
                                _=>BinaryOperand::Constant(id),
                            }
                        }
                        Operation::ReadSlot {
                            slot,
                            storage: Storage::Local,
                        } if slot.0 > 0 && slot.0 <= locals && !cells.contains(&slot) => {
                            BinaryOperand::Local(slot)
                        }
                        _ => break,
                    };
                    // A shared typed constant must still invoke its reader only once.
                    if uses_here > 1 && matches!(replacement, BinaryOperand::Constant(_)) { break; }
                    // Walking backward means the most recently removed source
                    // is the earliest source and must execute first.
                    if a == BinaryOperand::Value(result) {
                        a = replacement;
                        order = BinaryOrder::LeftFirst;
                    }
                    if b == BinaryOperand::Value(result) {
                        b = replacement;
                        order = BinaryOrder::RightFirst;
                    }
                    remove[producer_index] = true;
                    previous = producer_index.checked_sub(1);
                    changed = true;
                }
                block.instructions[index].operation =
                    if a == BinaryOperand::Value(left) && b == BinaryOperand::Value(right) {
                        Operation::Binary {
                            operator,
                            left,
                            right,
                        }
                    } else {
                        Operation::BinaryFused {
                            operator,
                            left: a,
                            right: b,
                            order,
                        }
                    };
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
