use super::*;

fn graph(operations: Vec<Operation>) -> Graph {
    let count = operations.len();
    Graph {
        entry: BlockId(0),
        regions: vec![],
        value_count: count,
        blocks: vec![Block {
            parameters: vec![],
            instructions: operations
                .into_iter()
                .enumerate()
                .map(|(index, operation)| Instruction {
                    result: Some(ValueId(index)),
                    operation,
                    source_line: 7,
                })
                .collect(),
            terminator: Terminator::Return(ReturnValues::None),
            source_line: 7,
            region: None,
        }],
    }
}

#[test]
fn globals_method_keys_and_fused_operands_keep_stable_constant_identity() {
    let mut constants = ["'dead'", "'math'", "'label'", "2.5", "13", "'unused'"]
        .map(str::to_owned)
        .to_vec();
    let mut g = graph(vec![
        Operation::ReadGlobal(ConstantId(2)),
        Operation::Constant(ConstantId(3)),
        Operation::BinaryFused {
            operator: Binary::Add,
            left: BinaryOperand::Constant(ConstantId(4)),
            right: BinaryOperand::Integer(9),
            order: BinaryOrder::LeftFirst,
        },
        Operation::PrepareMethod {
            receiver: ValueId(0),
            key: ConstantId(3),
        },
        Operation::MethodCall {
            receiver: ValueId(0),
            key: Some(ConstantId(5)),
            arguments: TupleId(ValueId(1)),
            results: CallResults::One,
        },
    ]);
    compact(&mut g, &mut constants).unwrap();
    assert_eq!(constants, ["'math'", "'label'", "2.5", "13"]);
    assert!(matches!(
        g.blocks[0].instructions[0].operation,
        Operation::ReadGlobal(ConstantId(1))
    ));
    assert!(matches!(
        g.blocks[0].instructions[2].operation,
        Operation::BinaryFused {
            left: BinaryOperand::Constant(ConstantId(3)),
            right: BinaryOperand::Integer(9),
            ..
        }
    ));
    assert!(matches!(
        g.blocks[0].instructions[3].operation,
        Operation::PrepareMethod {
            key: ConstantId(2),
            ..
        }
    ));
    assert!(matches!(
        g.blocks[0].instructions[4].operation,
        Operation::MethodCall {
            key: Some(ConstantId(4)),
            ..
        }
    ));
    compact(&mut g, &mut constants).unwrap();
    assert_eq!(constants.len(), 4);
}

#[test]
fn repeated_recipe_metadata_is_remapped_once_and_integers_are_not_constant_ids() {
    let steps = [
        RecipeStep {
            operation: RecipeOp::Constant,
            left: 0,
            right: 0,
        },
        RecipeStep {
            operation: RecipeOp::Constant,
            left: 0,
            right: 0,
        },
        RecipeStep {
            operation: RecipeOp::Integer,
            left: 1,
            right: 0,
        },
        RecipeStep {
            operation: RecipeOp::Binary(Binary::Add),
            left: 0,
            right: 1,
        },
        RecipeStep {
            operation: RecipeOp::Binary(Binary::Add),
            left: 2,
            right: 3,
        },
    ];
    let code = RecipeCode::new(&steps, 0, 2).unwrap();
    let mut immediates = [0; RecipeCode::MAX_IMMEDIATES];
    immediates[0] = 3;
    immediates[1] = 197;
    let mut g = graph(vec![Operation::ArithmeticRecipe(Box::new(
        ArithmeticRecipe {
            code,
            inputs: [ValueId(0); 2],
            immediates,
        },
    ))]);
    let mut constants = vec!["'dead'".into(), "'other'".into(), "7".into()];
    compact(&mut g, &mut constants).unwrap();
    assert_eq!(constants, ["7"]);
    let Operation::ArithmeticRecipe(recipe) = &g.blocks[0].instructions[0].operation else {
        panic!("recipe lost")
    };
    assert_eq!(recipe.immediates[0], 1);
    assert_eq!(recipe.immediates[1], 197);
}

#[test]
fn absent_and_zero_constant_references_fail_closed() {
    for id in [0, 2, usize::MAX] {
        let mut g = graph(vec![Operation::Constant(ConstantId(id))]);
        let mut constants = vec!["7".into()];
        assert!(compact(&mut g, &mut constants).is_err());
    }
    let mut g = graph(vec![Operation::Nil]);
    let mut constants = vec!["'discarded-secret'".into()];
    compact(&mut g, &mut constants).unwrap();
    assert!(constants.is_empty());
}
