//! Accumulator machine: only the implicit accumulator receives primitive
//! results; live values move through liveness-allocated spill locations.
use super::native::{Kernel, KernelKind};
use crate::onyx_vm::language::{
    BlockId, Graph, IterRegion, RegionId, ReturnValues, Target, Terminator, ValueId,
};
use crate::rng::Rng;
use std::collections::HashMap;
mod render;
pub(super) use render::{render, render_configured, render_family};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Spill(pub usize);
#[derive(Debug)]
pub(super) enum Step {
    Load(Spill),
    Evaluate {
        kind: KernelKind,
        takes_accumulator: bool,
        other_operands: Vec<Spill>,
        immediates: Vec<i64>,
        produces: bool,
        source_line: usize,
    },
    Save(Spill),
    Retire(Spill),
    Clear,
}
#[derive(Debug)]
pub(super) struct Edge {
    pub target: Target,
    pub arguments: Vec<Spill>,
    pub unwind: Vec<RegionId>,
}
#[derive(Debug)]
pub(super) enum Control {
    Jump(Edge),
    Branch {
        condition: Spill,
        truthy: Edge,
        falsy: Edge,
    },
    ReturnNone,
    ReturnOne(Spill),
    ReturnTuple(Spill),
    Iterate {
        region: RegionId,
        iterator: Spill,
        bindings: Spill,
        body: Edge,
        after: Edge,
    },
}
#[derive(Debug)]
pub(super) struct AccBlock {
    pub parameters: Vec<Spill>,
    pub steps: Vec<Step>,
    pub control: Control,
    pub source_line: usize,
    pub region: Option<RegionId>,
}
#[derive(Debug)]
pub(super) struct Plan {
    pub entry: BlockId,
    pub blocks: Vec<AccBlock>,
    pub regions: Vec<IterRegion>,
    pub capacity: usize,
}

fn control_uses(control: &Terminator) -> Vec<ValueId> {
    let mut values = Vec::new();
    let mut edge = |edge: &crate::onyx_vm::language::Edge| values.extend(&edge.arguments);
    match control {
        Terminator::Jump(a) => edge(a),
        Terminator::Branch { truthy, falsy, .. } => {
            edge(truthy);
            edge(falsy);
        }
        Terminator::Iterate { body, after, .. } => {
            edge(body);
            edge(after);
        }
        _ => {}
    }
    match control {
        Terminator::Branch { condition, .. } => values.push(*condition),
        Terminator::Return(ReturnValues::One(value)) => values.push(*value),
        Terminator::Return(ReturnValues::Tuple(value)) => values.push(value.0),
        Terminator::Iterate { iterator, .. } => values.push(iterator.0),
        _ => {}
    }
    values
}

struct Spills {
    homes: HashMap<ValueId, Spill>,
    free: Vec<usize>,
    next: usize,
    rng: Rng,
}
impl Spills {
    fn define(&mut self, id: ValueId) -> Result<Spill, String> {
        if self.homes.contains_key(&id) {
            return Err("Mica value defined twice".into());
        }
        let home = if self.free.is_empty() {
            self.next += 1;
            self.next
        } else {
            let index = self.rng.next() as usize % self.free.len();
            self.free.swap_remove(index)
        };
        let home = Spill(home);
        self.homes.insert(id, home);
        Ok(home)
    }
    fn get(&self, id: ValueId) -> Result<Spill, String> {
        self.homes
            .get(&id)
            .copied()
            .ok_or_else(|| "Mica operand has no live spill".into())
    }
    fn retire(&mut self, id: ValueId) -> Result<Spill, String> {
        let home = self
            .homes
            .remove(&id)
            .ok_or("Mica retired an absent value")?;
        self.free.push(home.0);
        Ok(home)
    }
}

pub(super) fn lower(graph: Graph, seed: u64) -> Result<Plan, String> {
    let Graph {
        entry,
        blocks,
        regions,
        ..
    } = graph;
    let mut output = Vec::with_capacity(blocks.len());
    let mut capacity = 0;
    for (index, block) in blocks.into_iter().enumerate() {
        let kernels = block
            .instructions
            .into_iter()
            .map(Kernel::from_instruction)
            .collect::<Vec<_>>();
        let mut uses = HashMap::<ValueId, usize>::new();
        for value in kernels
            .iter()
            .flat_map(|kernel| kernel.inputs.iter().copied())
            .chain(control_uses(&block.terminator))
        {
            *uses.entry(value).or_default() += 1;
        }
        let mut slots = Spills {
            homes: HashMap::new(),
            free: Vec::new(),
            next: 0,
            rng: Rng::new(seed ^ (index as u64).wrapping_mul(0x9e37_79b9) ^ 0x4d49_4341),
        };
        let parameters = block
            .parameters
            .into_iter()
            .map(|id| slots.define(id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut steps = Vec::new();
        let mut unused = slots
            .homes
            .keys()
            .filter(|id| !uses.contains_key(id))
            .copied()
            .collect::<Vec<_>>();
        unused.sort_by_key(|id| id.0);
        for id in unused {
            steps.push(Step::Retire(slots.retire(id)?));
        }
        let mut kernels = kernels.into_iter().peekable();
        let mut accumulator_value = None;
        while let Some(kernel) = kernels.next() {
            let (input_count, immediate_count, produces) = kernel.kind.shape();
            if (input_count, immediate_count, produces)
                != (
                    kernel.inputs.len(),
                    kernel.immediates.len(),
                    kernel.output.is_some(),
                )
            {
                return Err("Mica semantic kernel shape mismatch".into());
            }
            let operands = kernel
                .inputs
                .iter()
                .map(|&id| slots.get(id))
                .collect::<Result<Vec<_>, _>>()?;
            if let Some(first) = operands.first() {
                if accumulator_value != kernel.inputs.first().copied() {
                    steps.push(Step::Load(*first));
                }
            }
            steps.push(Step::Evaluate {
                kind: kernel.kind,
                takes_accumulator: !operands.is_empty(),
                other_operands: operands.iter().skip(1).copied().collect(),
                immediates: kernel.immediates,
                produces,
                source_line: kernel.source_line,
            });
            for id in kernel.inputs {
                let count = uses.get_mut(&id).ok_or("Mica missing operand use count")?;
                *count = count
                    .checked_sub(1)
                    .ok_or("Mica operand use count underflow")?;
                if *count == 0 {
                    steps.push(Step::Retire(slots.retire(id)?));
                }
            }
            if let Some(id) = kernel.output {
                if uses.contains_key(&id) {
                    let home = slots.define(id)?;
                    // A sole immediate accumulator use needs neither a spill
                    // write nor a reload. Allocate its liveness home for the
                    // retirement map, without ever materializing its value.
                    let stays_in_accumulator = uses[&id] == 1
                        && kernels
                            .peek()
                            .is_some_and(|next| next.inputs.first() == Some(&id));
                    if !stays_in_accumulator {
                        steps.push(Step::Save(home));
                    }
                    accumulator_value = Some(id);
                } else {
                    steps.push(Step::Clear);
                    accumulator_value = None;
                }
            } else {
                steps.push(Step::Clear);
                accumulator_value = None;
            }
        }
        if let Terminator::Iterate { bindings, .. } = &block.terminator {
            slots.define(*bindings)?;
        }
        let edge = |edge: crate::onyx_vm::language::Edge| -> Result<Edge, String> {
            Ok(Edge {
                target: edge.target,
                arguments: edge
                    .arguments
                    .into_iter()
                    .map(|id| slots.get(id))
                    .collect::<Result<Vec<_>, _>>()?,
                unwind: edge.unwind,
            })
        };
        let control = match block.terminator {
            Terminator::Jump(a) => Control::Jump(edge(a)?),
            Terminator::Branch {
                condition,
                truthy,
                falsy,
            } => Control::Branch {
                condition: slots.get(condition)?,
                truthy: edge(truthy)?,
                falsy: edge(falsy)?,
            },
            Terminator::Return(ReturnValues::None) => Control::ReturnNone,
            Terminator::Return(ReturnValues::One(value)) => Control::ReturnOne(slots.get(value)?),
            Terminator::Return(ReturnValues::Tuple(value)) => {
                Control::ReturnTuple(slots.get(value.0)?)
            }
            Terminator::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => Control::Iterate {
                region,
                iterator: slots.get(iterator.0)?,
                bindings: slots.get(bindings)?,
                body: edge(body)?,
                after: edge(after)?,
            },
        };
        capacity = capacity.max(slots.next);
        output.push(AccBlock {
            parameters,
            steps,
            control,
            source_line: block.source_line,
            region: block.region,
        });
    }
    Ok(Plan {
        entry,
        blocks: output,
        regions,
        capacity: capacity.max(1),
    })
}
