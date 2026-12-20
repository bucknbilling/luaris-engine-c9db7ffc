use super::*;
use crate::{bytecode_vm::BytecodeVmConfig, onyx_vm::language::Graph};
use std::fmt::Write;

struct Work {
    index: usize,
    graph: Graph,
    seed: u64,
}
struct Group {
    family: Family,
    policy: RenderPolicy,
    work: Vec<Work>,
}

fn emit<P>(
    work: Vec<Work>,
    seed: u64,
    policy: &RenderPolicy,
    lower: fn(Graph, u64) -> Result<P, String>,
    render: fn(&[(&P, u64)], u64, &RenderPolicy) -> Result<(String, Vec<String>), String>,
) -> Result<(String, Vec<(usize, String)>), String> {
    let mut recipe_budget = crate::onyx_vm::language::RecipeBudget::default();
    let plans = work
        .into_iter()
        .map(|mut w| {
            crate::onyx_vm::language::specialize_recipes(&mut w.graph, &mut recipe_budget)
                .map_err(|error| error.to_string())?;
            Ok((w.index, lower(w.graph, w.seed)?, w.seed))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let refs = plans.iter().map(|(_, p, s)| (p, *s)).collect::<Vec<_>>();
    let (driver, packets) = render(&refs, seed, policy)?;
    if packets.len() != plans.len() {
        return Err("target packet/factory count differs".into());
    }
    Ok((
        driver,
        plans
            .into_iter()
            .zip(packets)
            .map(|((index, _, _), packet)| (index, packet))
            .collect(),
    ))
}

/// Consume all verified graphs and emit one machine/codec implementation per
/// family and policy. Only authenticated data packets vary per prototype.
/// Indices refer to the original descriptor order, independent of grouping.
pub(crate) fn render_programs(
    programs: Vec<(Family, Graph, u64, BytecodeVmConfig)>,
    build_seed: u64,
) -> Result<(String, Vec<String>), String> {
    let count = programs.len();
    let mut groups: Vec<Group> = Vec::new();
    for (index, (family, graph, seed, config)) in programs.into_iter().enumerate() {
        let policy = RenderPolicy::from(&config);
        policy.validate()?;
        let index_group = if let Some(index) = groups
            .iter()
            .position(|g| g.family == family && g.policy == policy)
        {
            index
        } else {
            groups.push(Group {
                family,
                policy,
                work: Vec::new(),
            });
            groups.len() - 1
        };
        groups[index_group].work.push(Work { index, graph, seed });
    }
    let mut declarations = String::new();
    // Driver strings contain compiler-owned code only; authenticated packet
    // literals are returned separately. Intern just these immutable decoder
    // constructors. Each constructor call still owns fresh packet/nonce state.
    let record_factories = [record::Layout::Rows, record::Layout::Columns].map(record::factory);
    let record_names = [
        format!("__cv_record_rows_{build_seed:016x}"),
        format!("__cv_record_columns_{build_seed:016x}"),
    ];
    let mut record_used = [false; 2];
    let admission_name = format!("__cv_admission_{build_seed:016x}");
    let mut values = vec![String::new(); count];
    for (index, group) in groups.into_iter().enumerate() {
        let seed = build_seed
            ^ (index as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ (group.family as u64 + 1).wrapping_mul(0x517c_c1b7_2722_0a95);
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            let operations: usize = group.work.iter().flat_map(|work| &work.graph.blocks)
                .map(|block| block.instructions.len()).sum();
            eprintln!("[profile] {:?} lowering: {} prototypes, {operations} semantic operations", group.family, group.work.len());
        }
        let (mut driver, packets) = match group.family {
            Family::Mica => emit(
                group.work,
                seed,
                &group.policy,
                mica::lower,
                mica::render_family,
            ),
            Family::Garnet => emit(
                group.work,
                seed,
                &group.policy,
                garnet::lower,
                garnet::render_family,
            ),
            Family::Spinel => emit(
                group.work,
                seed,
                &group.policy,
                spinel::lower,
                spinel::render_family,
            ),
            Family::Iolite => emit(
                group.work,
                seed,
                &group.policy,
                iolite::lower,
                iolite::render_family,
            ),
            Family::Beryl => emit(
                group.work,
                seed,
                &group.policy,
                beryl::lower,
                beryl::render_family,
            ),
        }?;
        if std::env::var_os("LUARIS_PROFILE").is_some() {
            eprintln!("[profile] {:?} family: {} prototypes, {} driver bytes, {} packet bytes",group.family,packets.len(),driver.len(),packets.iter().map(|(_,source)|source.len()).sum::<usize>());
        }
        // The caller places these declarations and expressions in a dedicated
        // target-factory scope, separate from customer bindings/primitives.
        let mut reader_count = 0;
        for index in 0..record_factories.len() {
            let occurrences = driver.matches(&record_factories[index]).count();
            if occurrences > 1 {
                return Err("target driver duplicated its authenticated reader constructor".into());
            }
            reader_count += occurrences;
            if occurrences == 1 {
                record_used[index] = true;
                driver = driver.replace(&record_factories[index], &record_names[index]);
            }
        }
        if reader_count != 1 {
            return Err(
                "target driver must own exactly one recognized authenticated reader constructor"
                    .into(),
            );
        }
        // This driver contains compiler code only. Packets and foreign/customer
        // builders are supplied separately below; do not hoist their literals.
        driver = crate::vm_codec::bind_runtime_type_expression(
            &driver, seed ^ 0x4641_4d49_4c59_5459,
        );
        let name = format!("__cv_family_{:016x}_{index}", build_seed.rotate_left(19));
        writeln!(declarations, "local {name}={driver}").unwrap();
        for (index, packet) in packets {
            if index >= values.len() || !values[index].is_empty() {
                return Err("duplicate target packet descriptor".into());
            }
            values[index] = format!("{name}({packet})");
        }
    }
    if values.iter().any(String::is_empty) {
        return Err("missing target packet descriptor".into());
    }
    let mut pooled = String::new();
    if record_used.iter().any(|&used|used) {
        writeln!(pooled,"local {admission_name}={}\n",record::admission_factory(build_seed ^ 0x4144_4d49_5353_494f)).unwrap();
    }
    for index in 0..record_factories.len() {
        if record_used[index] {
            writeln!(
                pooled,
                "local {}={}\n",
                record_names[index], record::factory_with_admission([record::Layout::Rows,record::Layout::Columns][index], &admission_name)
            )
            .unwrap();
        }
    }
    pooled.push_str(&declarations);
    Ok((pooled, values))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn graph() -> Graph {
        let ast = luaris_ast::parse("return 17").unwrap();
        match crate::onyx_vm::language::compile_block(ast.nodes(), false)
            .unwrap()
            .root
            .body
        {
            crate::onyx_vm::language::Body::Graph(g) => g,
            _ => panic!(),
        }
    }
    #[test]
    fn grouped_families_preserve_descriptor_order_and_separate_policy() {
        let families = [
            Family::Garnet,
            Family::Mica,
            Family::Iolite,
            Family::Beryl,
            Family::Spinel,
        ];
        let inputs = || {
            (0..3)
                .flat_map(|pass| {
                    families.into_iter().enumerate().map(move |(i, family)| {
                        let mut config = BytecodeVmConfig::default();
                        if pass == 1 {
                            config.intense_structure = true;
                            config.dispatch_lanes = 4;
                            config.decoy_block_count = 3;
                            config.poison_decoys = true;
                        }
                        (family, graph(), (pass * 5 + i + 1) as u64, config)
                    })
                })
                .collect::<Vec<_>>()
        };
        let (declarations, values) = render_programs(inputs(), 991).unwrap();
        assert_eq!(values.len(), 15);
        assert_eq!(declarations.matches("local __cv_family_").count(), 10);
        assert_eq!(declarations.matches("local __cv_admission_").count(),1,"one immutable admission constructor across layouts");
        for layout in [record::Layout::Rows, record::Layout::Columns] {
            assert_eq!(
                declarations.matches(&record::factory_with_admission(layout,"__cv_admission_00000000000003df")).count(),
                1,
                "one immutable decoder constructor per layout"
            );
        }
        assert_eq!(
            (declarations.clone(), values.clone()),
            render_programs(inputs(), 991).unwrap()
        );
        let source=format!("local U=unpack or table.unpack local function P(...) return {{n=select('#',...),...}} end {declarations} local targets={{{}}} for i=1,#targets do local ctx={{L={{}},U={{}},K=function() return i end,varargs=P(),pack=P,unpack=U,check=function() return true end,own=function(t) return t end,number=tonumber,type=type,floor=math.floor,interpolate=string.format,fail=error,cell=function(v) return {{v}} end,STOP={{}},environment={{}},byte=string.byte,iterate={{}}}} local result=targets[i](ctx) assert(result.n==1 and result[1]==i) end return true",values.join(","));
        for lua51 in [false, true] {
            assert_eq!(
                crate::onyx_vm::language::tests::execute(&source, lua51),
                crate::onyx_vm::language::tests::execute("return true", lua51)
            );
        }
    }
    #[test]
    fn pooled_decoder_code_does_not_share_packet_state_or_revocation_ownership() {
        let (declarations, values) = render_programs(
            vec![
                (Family::Spinel, graph(), 1, BytecodeVmConfig::default()),
                (Family::Spinel, graph(), 2, BytecodeVmConfig::default()),
                (Family::Beryl, graph(), 3, BytecodeVmConfig::default()),
            ],
            73,
        )
        .unwrap();
        let source = format!(
            r#"local unpack=unpack or table.unpack
local function pack(...) return {{n=select('#',...),...}} end
{declarations}
local targets={{{}}}
local function context(value,live,registry)
 return {{L={{}},U={{}},K=function()return value end,varargs=pack(),pack=pack,unpack=unpack,check=function()return live[1]end,own=function(t)registry[#registry+1]=t return t end,number=tonumber,type=type,floor=math.floor,interpolate=string.format,fail=error,cell=function(v)return{{v}}end,STOP={{}},environment={{}},byte=string.byte,iterate={{}}}}
end
local liveA,liveB,ownedA,ownedB={{true}},{{true}},{{}},{{}}
local a,b=context(11,liveA,ownedA),context(29,liveB,ownedB)
assert(targets[1](a)[1]==11 and targets[2](b)[1]==29 and targets[3](b)[1]==29)
liveA[1]=false
for _,t in ipairs(ownedA) do for key in pairs(t) do t[key]=nil end end
assert(targets[1](a)==a.STOP)
assert(targets[2](b)[1]==29 and targets[3](b)[1]==29)
return true"#,
            values.join(",")
        );
        for lua51 in [false, true] {
            assert_eq!(
                crate::onyx_vm::language::tests::execute(&source, lua51),
                crate::onyx_vm::language::tests::execute("return true", lua51)
            );
        }
    }
    #[test]
    fn empty_batches_and_invalid_policy_fail_without_partial_output() {
        assert_eq!(
            render_programs(Vec::new(), 1).unwrap(),
            (String::new(), Vec::new())
        );
        for config in [
            BytecodeVmConfig {
                dispatch_lanes: 0,
                ..Default::default()
            },
            BytecodeVmConfig {
                decoy_block_count: 65,
                ..Default::default()
            },
        ] {
            assert!(render_programs(vec![(Family::Mica, graph(), 1, config)], 1).is_err());
        }
    }
}
