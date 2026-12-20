//! Preserve exact tuples only where a semantic consumer needs them. Scalar
//! extraction and discarded calls use Lua's native result arity directly.
use super::*;
use std::collections::HashMap;

fn error(reason: &str) -> CompileError {
    CompileError {
        instruction: None,
        reason: reason.into(),
    }
}
pub(super) fn operation_inputs(operation: &mut Operation, mut visit: impl FnMut(&mut ValueId)) {
    use Operation::*;
    match operation {
        WriteSlot { value, .. }
        | DeclareCell { value, .. }
        | WriteCapture { value, .. }
        | Unary { value, .. } => visit(value),
        Binary { left, right, .. } => {
            visit(left);
            visit(right)
        }
        BinaryFused { left, right, .. } => {
            for operand in [left, right] {
                if let BinaryOperand::Value(value) = operand {
                    visit(value)
                }
            }
        }
        ArithmeticRecipe(recipe) => {
            for value in &mut recipe.inputs[..recipe.code.input_count()] {
                visit(value)
            }
        }
        Index { table, key } => {
            visit(table);
            visit(key)
        }
        SetIndex { table, key, value } => {
            visit(table);
            visit(key);
            visit(value)
        }
        SetIndexFused {table,key,value,..} => {
            visit(table);
            for operand in [key,value] {if let BinaryOperand::Value(value)=operand {visit(value);}}
        }
        BoundCall {callee,leading,..} => {for binding in std::iter::once(callee).chain(leading.iter_mut()) {if let CallBinding::Value(value)=binding {visit(value);}}},
        Pack { fixed, tail } => {
            for value in fixed {
                visit(value)
            }
            visit(&mut tail.0)
        }
        TupleGet { tuple, .. }
        | TupleWriteSlot { tuple, .. }
        | TupleDeclareCell { tuple, .. } => visit(&mut tuple.0),
        AppendTuple { table, tuple, .. } => {
            visit(table);
            visit(&mut tuple.0)
        }
        Call {
            callee, arguments, ..
        } => {
            visit(callee);
            match arguments {
                Arguments::Fixed(values) => {
                    for value in values {
                        visit(value)
                    }
                }
                Arguments::Tuple(tuple) => visit(&mut tuple.0),
            }
        }
        PrepareMethod { receiver, .. } => visit(receiver),
        MethodCall {
            receiver,
            arguments,
            ..
        } => {
            visit(receiver);
            visit(&mut arguments.0)
        }
        Interpolate { format, arguments } => {
            visit(format);
            for value in arguments {
                visit(value)
            }
        }
        Constant(_)
        | ConstantWriteSlot { .. }
        | ConstantDeclareCell { .. }
        | Nil
        | ReadSlot { .. }
        | ReadCapture(_)
        | ReadGlobal(_)
        | NewTable(_)
        | EmptyTuple
        | Varargs
        | Closure(_)
        | ForPrepare(_)
        | ForCheck(_)
        | ForAdvance(_) => {}
    }
}
pub(super) fn terminator_inputs(terminator: &mut Terminator, mut visit: impl FnMut(&mut ValueId)) {
    fn edge(edge: &mut Edge, visit: &mut impl FnMut(&mut ValueId)) {
        for value in &mut edge.arguments {
            visit(value)
        }
    }
    match terminator {
        Terminator::Jump(target) => edge(target, &mut visit),
        Terminator::Branch {
            condition,
            truthy,
            falsy,
        } => {
            visit(condition);
            edge(truthy, &mut visit);
            edge(falsy, &mut visit)
        }
        Terminator::Return(ReturnValues::One(value)) => visit(value),
        Terminator::Return(ReturnValues::Tuple(tuple)) => visit(&mut tuple.0),
        Terminator::Iterate {
            iterator,
            body,
            after,
            ..
        } => {
            visit(&mut iterator.0);
            edge(body, &mut visit);
            edge(after, &mut visit)
        }
        Terminator::Return(ReturnValues::None) => {}
    }
}
fn call_mode(operation: &mut Operation) -> Option<&mut CallResults> {
    match operation {
        Operation::Call { results, .. } | Operation::BoundCall { results, .. } | Operation::MethodCall { results, .. } => Some(results),
        _ => None,
    }
}

pub(super) fn specialize(graph: &mut Graph) -> Result<(), CompileError> {
    if !graph.blocks.iter().flat_map(|b| &b.instructions).any(|i| {
        matches!(
            i.operation,
            Operation::Call {
                results: CallResults::Tuple,
                ..
            } | Operation::BoundCall {results:CallResults::Tuple,..} | Operation::MethodCall {
                results: CallResults::Tuple,
                ..
            }
        )
    }) {
        return Ok(());
    }
    let mut counts = vec![0usize; graph.value_count];
    let mut invalid = false;
    let mut count = |id: &mut ValueId| {
        if let Some(value) = counts.get_mut(id.0) {
            *value += 1
        } else {
            invalid = true
        }
    };
    for block in &mut graph.blocks {
        for instruction in &mut block.instructions {
            operation_inputs(&mut instruction.operation, &mut count)
        }
        terminator_inputs(&mut block.terminator, &mut count)
    }
    if invalid {
        return Err(error("call specialization operand is out of bounds"));
    }
    let mut changed = false;
    for block in &mut graph.blocks {
        let getters = block
            .instructions
            .iter()
            .enumerate()
            .filter_map(
                |(index, instruction)| match (&instruction.operation, instruction.result) {
                    (Operation::TupleGet { tuple, index: 1 }, Some(result))
                        if counts[tuple.0 .0] == 1 =>
                    {
                        Some((tuple.0, (index, result)))
                    }
                    _ => None,
                },
            )
            .collect::<HashMap<_, _>>();
        let mut remove = vec![false; block.instructions.len()];
        for (index, instruction) in block.instructions.iter_mut().enumerate() {
            let Some(result) = instruction.result else {
                continue;
            };
            let Some(mode) = call_mode(&mut instruction.operation) else {
                continue;
            };
            if *mode != CallResults::Tuple {
                continue;
            }
            let uses = *counts
                .get(result.0)
                .ok_or_else(|| error("call result is out of bounds"))?;
            if uses == 0 {
                *mode = CallResults::None;
                instruction.result = None;
                changed = true;
            } else if let Some(&(consumer, scalar)) = getters.get(&result) {
                if consumer > index {
                    *mode = if *counts
                        .get(scalar.0)
                        .ok_or_else(|| error("scalar call result is out of bounds"))?
                        == 0
                    {
                        CallResults::None
                    } else {
                        CallResults::One
                    };
                    instruction.result = (*mode == CallResults::One).then_some(scalar);
                    remove[consumer] = true;
                    changed = true;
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
        compact(graph)?;
    }
    Ok(())
}

/// Compact once, preserving original ID order and all true phi definitions.
/// ITERATE's callback binding is a definition even though it is a terminator.
pub(super) fn compact(graph: &mut Graph) -> Result<(), CompileError> {
    let mut map = vec![usize::MAX; graph.value_count];
    let mut invalid = false;
    let mut define = |id: ValueId| {
        if let Some(slot) = map.get_mut(id.0) {
            if *slot != usize::MAX {
                invalid = true
            } else {
                *slot = 0
            }
        } else {
            invalid = true
        }
    };
    for block in &graph.blocks {
        for &parameter in &block.parameters {
            define(parameter)
        }
        for instruction in &block.instructions {
            if let Some(result) = instruction.result {
                define(result)
            }
        }
        if let Terminator::Iterate { bindings, .. } = block.terminator {
            define(bindings)
        }
    }
    if invalid {
        return Err(error(
            "call specialization has an invalid or duplicate value definition",
        ));
    }
    let mut count = 0;
    for value in &mut map {
        if *value != usize::MAX {
            *value = count;
            count += 1;
        }
    }
    let mut replace = |id: &mut ValueId| match map.get(id.0) {
        Some(&mapped) if mapped != usize::MAX => id.0 = mapped,
        _ => invalid = true,
    };
    for block in &mut graph.blocks {
        for parameter in &mut block.parameters {
            replace(parameter)
        }
        for instruction in &mut block.instructions {
            if let Some(result) = &mut instruction.result {
                replace(result)
            }
            operation_inputs(&mut instruction.operation, &mut replace)
        }
        if let Terminator::Iterate { bindings, .. } = &mut block.terminator {
            replace(bindings)
        }
        terminator_inputs(&mut block.terminator, &mut replace);
    }
    if invalid {
        return Err(error("call specialization removed a live value"));
    }
    graph.value_count = count;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn graph(source: &str, lua51: bool) -> Graph {
        let ast = luaris_ast::parse(source).unwrap();
        match compile_block(ast.nodes(), lua51).unwrap().root.body {
            Body::Graph(g) => g,
            _ => panic!(),
        }
    }
    fn modes(graph: &Graph) -> Vec<CallResults> {
        graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .filter_map(|i| match i.operation {
                Operation::Call { results, .. }
                | Operation::BoundCall { results, .. }
                | Operation::MethodCall { results, .. } => Some(results),
                _ => None,
            })
            .collect()
    }
    #[test]
    fn scalar_ignored_and_multiret_calls_have_distinct_proven_result_modes() {
        for lua51 in [false, true] {
            assert_eq!(
                modes(&graph(
                    "local function f() return 7,nil,false end local n=f() f() return n",
                    lua51
                )),
                vec![CallResults::One, CallResults::None]
            );
            assert_eq!(
                modes(&graph(
                    "local function f() return nil,false end local a,b=f() return a,b",
                    lua51
                )),
                vec![CallResults::Tuple]
            );
            assert_eq!(
                modes(&graph(
                    "local function f() return nil,false end return f()",
                    lua51
                )),
                vec![CallResults::Tuple]
            );
            assert_eq!(
                modes(&graph(
                    "local function f() return nil,false end return (f())",
                    lua51
                )),
                vec![CallResults::One]
            );
            assert_eq!(
                modes(&graph(
                    "local t={f=function() return 7 end} local n=t:f() t:f() return n",
                    lua51
                )),
                vec![CallResults::One, CallResults::None]
            );
        }
    }
    #[test]
    fn removed_tuple_values_are_compacted_including_native_region_bindings() {
        let mut graph=graph("local function f(n) return n end local a=f(7) f(8) for k,v in ipairs({1,2}) do f(v) end return a",false);
        let mut definitions = vec![false; graph.value_count];
        let mut define = |id: ValueId| {
            assert!(!definitions[id.0]);
            definitions[id.0] = true;
        };
        for block in &graph.blocks {
            for &id in &block.parameters {
                define(id)
            }
            for instruction in &block.instructions {
                if let Some(id) = instruction.result {
                    define(id)
                }
            }
            if let Terminator::Iterate { bindings, .. } = block.terminator {
                define(bindings)
            }
        }
        assert!(definitions.into_iter().all(|v| v));
        let original = format!("{graph:?}");
        specialize(&mut graph).unwrap();
        assert_eq!(format!("{graph:?}"), original);
    }
    #[test]
    fn a_tuple_transferred_through_a_phi_edge_is_kept_exact() {
        let instruction = |id, operation| Instruction {
            result: Some(ValueId(id)),
            operation,
            source_line: 1,
        };
        let mut graph = Graph {
            entry: BlockId(0),
            regions: vec![],
            value_count: 5,
            blocks: vec![
                Block {
                    parameters: vec![],
                    instructions: vec![
                        instruction(0, Operation::Nil),
                        instruction(1, Operation::EmptyTuple),
                        instruction(
                            2,
                            Operation::Call {
                                callee: ValueId(0),
                                arguments: Arguments::Tuple(TupleId(ValueId(1))),
                                results: CallResults::Tuple,
                            },
                        ),
                    ],
                    terminator: Terminator::Jump(Edge {
                        target: Target::Block(BlockId(1)),
                        arguments: vec![ValueId(2)],
                        unwind: vec![],
                    }),
                    source_line: 1,
                    region: None,
                },
                Block {
                    parameters: vec![ValueId(3)],
                    instructions: vec![instruction(
                        4,
                        Operation::TupleGet {
                            tuple: TupleId(ValueId(3)),
                            index: 1,
                        },
                    )],
                    terminator: Terminator::Return(ReturnValues::One(ValueId(4))),
                    source_line: 1,
                    region: None,
                },
            ],
        };
        specialize(&mut graph).unwrap();
        assert_eq!(modes(&graph), vec![CallResults::Tuple]);
    }
}
