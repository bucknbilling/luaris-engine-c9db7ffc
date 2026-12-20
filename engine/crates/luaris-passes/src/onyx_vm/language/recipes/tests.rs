use super::*;

fn step(operation: RecipeOp, left: u8, right: u8) -> RecipeStep {
    RecipeStep {
        operation,
        left,
        right,
    }
}
fn graph(source: &str) -> Graph {
    let ast = luaris_ast::parse(source).unwrap();
    let Body::Graph(graph) = compile_block(ast.nodes(), false).unwrap().root.body else {
        panic!()
    };
    graph
}
fn code(operator: Binary) -> RecipeCode {
    RecipeCode::new(
        &[
            step(RecipeOp::Local, 0, 0),
            step(RecipeOp::Unary(Unary::Negate), 0, 0),
            step(RecipeOp::Binary(operator), 0, 1),
        ],
        0,
        1,
    )
    .unwrap()
}

#[test]
fn packed_copy_code_round_trips_word_boundaries_and_rejects_invalid_dependencies() {
    assert_eq!(std::mem::size_of::<RecipeCode>(), 24);
    #[cfg(target_pointer_width = "64")]
    assert!(std::mem::size_of::<crate::cell_vm::native::KernelKind>() <= 32);
    let mut steps = vec![step(RecipeOp::Capture, 0, 0)];
    for index in 1..MAX_STEPS {
        steps.push(step(RecipeOp::Binary(Binary::Multiply), index as u8 - 1, 0));
    }
    let code = RecipeCode::new(&steps, 0, 1).unwrap();
    assert_eq!(code.step_count(), 12);
    assert_eq!(code.input_count(), 0);
    assert_eq!(code.immediate_count(), 1);
    for (index, expected) in steps.iter().enumerate() {
        assert_eq!(code.step(index).unwrap(), *expected);
    }
    assert!(code.step(12).is_err());
    assert!(RecipeCode::new(&[step(RecipeOp::Unary(Unary::Not), 0, 0)], 0, 0).is_err());
    assert!(RecipeCode::new(&[step(RecipeOp::Local, 1, 0)], 0, 1).is_err());
    assert!(RecipeCode::new(&[step(RecipeOp::Local, 0, 0)], 3, 1).is_err());
    assert!(RecipeCode::new(&[step(RecipeOp::Local, 0, 0)], 0, 2).is_err());
    let mut corrupt = code;
    corrupt.0[2] |= 1 << 63;
    assert!(corrupt.validate().is_err());
}

#[test]
fn group_budgets_reuse_shapes_and_bound_all_new_native_recipe_code() {
    let operators = [
        Binary::Add,
        Binary::Subtract,
        Binary::Multiply,
        Binary::Divide,
        Binary::Modulo,
        Binary::Power,
        Binary::Equal,
        Binary::NotEqual,
        Binary::Less,
    ];
    let mut budget = RecipeBudget::default();
    let mut expected_steps=0;
    for index in 0..=MAX_SHAPES {
        let mut steps=vec![step(RecipeOp::Local,0,0)];
        for _ in 0..=index/operators.len() {
            steps.push(step(RecipeOp::Unary(Unary::Negate),steps.len() as u8-1,0));
        }
        steps.push(step(RecipeOp::Binary(operators[index%operators.len()]),0,steps.len() as u8-1));
        let shape=RecipeCode::new(&steps,0,1).unwrap();
        assert_eq!(budget.admit(shape),index<MAX_SHAPES);
        if index<MAX_SHAPES {expected_steps+=steps.len();}
    }
    assert_eq!(budget.shapes.len(),MAX_SHAPES);
    assert_eq!(budget.steps,expected_steps);
    assert!(budget.admit(code(operators[0])),"existing shapes remain free after exhaustion");
    let mut budget = RecipeBudget::default();
    for index in 0..=MAX_SHARED_STEPS/MAX_STEPS {
        let mut steps = vec![step(RecipeOp::Local, 0, 0)];
        for n in 1..12 {
            let operator=if n==11 {operators[index%operators.len()]} else if n==10 {operators[index/operators.len()]} else {Binary::Multiply};
            steps.push(step(RecipeOp::Binary(operator), n - 1, 0));
        }
        assert_eq!(
            budget.admit(RecipeCode::new(&steps, 0, 1).unwrap()),
            index < MAX_SHARED_STEPS/MAX_STEPS
        );
    }
    assert_eq!(budget.steps,(MAX_SHARED_STEPS/MAX_STEPS)*MAX_STEPS);
}

#[test]
fn numeric_recipe_reuses_local_snapshot_with_sealed_source_ids() {
    let mut graph =
        graph("local total=0 for i=1,3 do total=(total+i*7-i%11)%1000003 end return total");
    specialize(&mut graph, &mut RecipeBudget::default()).unwrap();
    let recipes = graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .filter_map(|i| match &i.operation {
            Operation::ArithmeticRecipe(r) => Some(r),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(recipes.len(), 1);
    let recipe = recipes[0];
    assert_eq!(recipe.code.step_count(), 9);
    assert_eq!(recipe.code.input_count(), 1);
    assert_eq!(recipe.code.immediate_count(), 4);
    assert_eq!(
        (0..recipe.code.step_count())
            .filter(|&i| matches!(recipe.code.step(i).unwrap().operation, RecipeOp::Binary(_)))
            .count(),
        5
    );
    assert!(!graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|i| matches!(
            i.operation,
            Operation::Binary { .. } | Operation::BinaryFused { .. }
        )));
    for index in 0..recipe.code.step_count() {
        let step=recipe.code.step(index).unwrap();
        match step.operation {
            RecipeOp::Integer=>assert!([7,11,1_000_003].contains(&recipe.immediates[step.left as usize])),
            RecipeOp::Constant|RecipeOp::Local|RecipeOp::Capture=>assert!((1..10).contains(&recipe.immediates[step.left as usize])),
            _=>{}
        }
    }
}

#[test]
fn shared_local_snapshots_enter_recipes_only_when_all_uses_are_internal() {
    for (tail,inputs,locals) in [("return (x-y)*(x+y)",0,2),("return (x-y)*(x+y),x",1,1)] {
        let ast=luaris_ast::parse(&format!("local function leaf(x,y) {tail} end return leaf(7,2)")).unwrap();
        let mut program=compile_block(ast.nodes(),false).unwrap();
        let Body::Graph(mut graph)=program.root.children.remove(0).body else {panic!()};
        specialize(&mut graph,&mut RecipeBudget::default()).unwrap();
        let recipe=graph.blocks.iter().flat_map(|block|&block.instructions).find_map(|i|match &i.operation {Operation::ArithmeticRecipe(recipe)=>Some(recipe),_=>None}).unwrap();
        assert_eq!(recipe.code.input_count(),inputs);
        assert_eq!((0..recipe.code.step_count()).filter(|&i|recipe.code.step(i).unwrap().operation==RecipeOp::Local).count(),locals);
    }
}

#[test]
fn writes_calls_source_changes_and_multi_use_values_block_recipe_expansion() {
    for source in [
        "local a,b=1,2 local first=a+b a=9 return first*2",
        "local function f() return 3 end local a=2 local x=a+3 local ignored=f() return x*3",
        "local a=2 local b=a+3 return b,b*2",
    ] {
        let mut graph = graph(source);
        specialize(&mut graph, &mut RecipeBudget::default()).unwrap();
        assert!(!graph
            .blocks
            .iter()
            .flat_map(|b| &b.instructions)
            .any(|i| matches!(i.operation, Operation::ArithmeticRecipe(_))));
    }
    let mut graph = graph("local a=1 return (a+2)*3");
    let block = graph
        .blocks
        .iter_mut()
        .find(|b| {
            b.instructions
                .iter()
                .filter(|i| matches!(i.operation, Operation::BinaryFused { .. }))
                .count()
                == 2
        })
        .unwrap();
    let mut line = 1;
    for instruction in &mut block.instructions {
        if matches!(instruction.operation, Operation::BinaryFused { .. }) {
            instruction.source_line = line;
            line += 1;
        }
    }
    specialize(&mut graph, &mut RecipeBudget::default()).unwrap();
    assert!(!graph
        .blocks
        .iter()
        .flat_map(|b| &b.instructions)
        .any(|i| matches!(i.operation, Operation::ArithmeticRecipe(_))));
}

#[test]
fn all_five_recipe_backends_match_native_for_portable_corpus_and_capture_chains() {
    use crate::cell_vm::{self, Family};
    use crate::onyx_vm::language::tests::{execute, CASES};
    let extra=[
        ("index_then_arithmetic","local log={} local t=setmetatable({},{__index=function(_,k) log[#log+1]=k return 7 end}) local n=t.x*3+t.y return n,table.concat(log)") ,
        ("index_mutates_capture","local t local other={y=11} t=setmetatable({},{__index=function(_,k) t=other return 4 end}) return t.x+t.y"),
        ("index_keeps_each_materialization","local n=0 local t=setmetatable({},{__index=function() n=n+1 return n end}) return t.same+t.same,n"),
        ("index_preserves_error_identity","local token={} local t=setmetatable({},{__index=function() error(token) end}) local ok,value=pcall(function() return t.key+3 end) return ok,value==token"),
        ("index_numeric_and_string_keys","local t={[1]=4,['1']=9,[false]=13} local a,b=1,'1' return t[a]+t[b],t[false]"),
        ("index_false_and_nil_results","local t=setmetatable({},{__index=function(_,k) if k=='x' then return false end end}) return t.x,t.y"),
        ("index_reentrant_handler","local active=false local t local function leaf() return t.x+t.y end t=setmetatable({y=3},{__index=function() if active then return 4 end active=true local n=leaf() active=false return n end}) return leaf()"),
        ("index_nested_allocation","local t=setmetatable({},{__index=function(_,k) return setmetatable({},{__index=function() return #k end}) end}) return t.outer.inner+1"),
        ("index_yield_boundary","local t=setmetatable({},{__index=function() coroutine.yield(7) return 9 end}) local c=coroutine.create(function() return t.x+2 end) local a,b=coroutine.resume(c) if not a then return a,type(b) end local d,e=coroutine.resume(c) return a,b,d,e"),
        ("index_overwrites_key_capture","local key='a' local t=setmetatable({b=11},{__index=function() key='b' return 3 end}) return t[key]+t[key],key"),
        ("captured_numeric_recipe","local n=7 local function f(a) return ((a+n)*3-2)%11 end return f(9),f(4)"),
        ("ordered_metamethods","local log={} local mt={} mt.__add=function(a,b) log[#log+1]='A' return setmetatable({},mt) end mt.__mul=function(a,b) log[#log+1]='M' return 17 end local a=setmetatable({},mt) local b=(a+2)*3 return b,table.concat(log)"),
        ("capture_modified_by_metatable","local n=2 local mt={__add=function() n=11 return 4 end} local a=setmetatable({},mt) local function f() return (a+3)*n end return f(),n"),
        ("recipe_nil_error","local a=nil local ok,value=pcall(function() return (a+2)*3 end) return ok,type(value)"),
        ("shared_snapshot_reentry","local log={} local leaf local t=setmetatable({},{__sub=function() log[#log+1]='S' assert(leaf(7,2)==45) return 3 end,__add=function() log[#log+1]='A' return 4 end}) leaf=function(x,y) return (x-y)*(x+y) end return leaf(t,2),table.concat(log)"),
        ("shared_snapshot_error_identity","local log={} local token={} local t=setmetatable({},{__sub=function() log[#log+1]='S' return 3 end,__add=function() log[#log+1]='A' error(token) end}) local function leaf(x,y) return (x-y)*(x+y) end local ok,value=pcall(leaf,t,2) return ok,value==token,table.concat(log)"),
    ];
    let config = crate::bytecode_vm::BytecodeVmConfig::default();
    for lua51 in [false, true] {
        for family in [
            Family::Mica,
            Family::Garnet,
            Family::Spinel,
            Family::Iolite,
            Family::Beryl,
        ] {
            for (index, (name, source)) in CASES.iter().chain(extra.iter()).enumerate() {
                let output = crate::cell_vm::iolite::tests::protected_with(
                    source,
                    lua51,
                    3300 + index as u64,
                    &|graph, seed| {
                        cell_vm::render_configured(family, graph, seed, &config).unwrap()
                    },
                );
                assert_eq!(
                    execute(&output, lua51),
                    execute(source, lua51),
                    "{family:?}/{lua51}/{name}"
                );
            }
        }
    }
}
