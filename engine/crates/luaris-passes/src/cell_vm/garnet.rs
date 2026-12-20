//! Destructive two-address arithmetic with coalesced registers. Explicit calls
//! transfer into a separate outgoing register window before invocation.
use super::native::{Kernel, KernelKind};
use crate::onyx_vm::language::{
    BlockId, Graph, IterRegion, RegionId, ReturnValues, Target, Terminator, ValueId,
};
use crate::rng::Rng;
use std::collections::HashMap;
mod global;
pub(super) use global::{Control, MoveProgram, Plan, Transfer};
mod render;
pub(super) use render::{render, render_configured, render_family};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Register(pub usize);
#[derive(Debug)]
pub(super) enum Step {
    Move {
        destination: Register,
        source: Register,
    },
    Alu {
        kind: KernelKind,
        destination: Register,
        right: Option<Register>,
        immediates: Vec<i64>,
        source_line: usize,
    },
    Primitive {
        kind: KernelKind,
        inputs: Vec<Register>,
        immediates: Vec<i64>,
        destination: Option<Register>,
        source_line: usize,
    },
    OpenWindow(Vec<Register>),
    InvokeWindow {
        kind: KernelKind,
        immediates: Vec<i64>,
        source_line: usize,
    },
    CloseWindow {
        destination: Option<Register>,
        arguments: usize,
    },
    Kill(Register),
}
#[derive(Debug)]
pub(super) struct LocalEdge {
    pub target: Target,
    pub arguments: Vec<Register>,
    pub unwind: Vec<RegionId>,
}
#[derive(Debug)]
pub(super) enum LocalControl {
    Jump(LocalEdge),
    Branch {
        condition: Register,
        truthy: LocalEdge,
        falsy: LocalEdge,
    },
    ReturnNone,
    ReturnOne(Register),
    ReturnTuple(Register),
    Iterate {
        region: RegionId,
        iterator: Register,
        bindings: Register,
        body: LocalEdge,
        after: LocalEdge,
    },
}
#[derive(Debug)]
pub(super) struct LocalBlock {
    pub parameters: Vec<Register>,
    pub steps: Vec<Step>,
    pub control: LocalControl,
    pub source_line: usize,
    pub region: Option<RegionId>,
    pub live_end: Vec<Register>,
    pub local_capacity: usize,
}
#[derive(Debug)]
pub(super) struct LocalPlan {
    pub entry: BlockId,
    pub blocks: Vec<LocalBlock>,
    pub regions: Vec<IterRegion>,
    pub window_capacity: usize,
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
struct Registers {
    values: HashMap<ValueId, Register>,
    free: Vec<usize>,
    next: usize,
    rng: Rng,
}
impl Registers {
    fn allocate(&mut self) -> Register {
        Register(if self.free.is_empty() {
            self.next += 1;
            self.next
        } else {
            let index = self.rng.next() as usize % self.free.len();
            self.free.swap_remove(index)
        })
    }
    fn define_at(&mut self, id: ValueId, register: Register) -> Result<(), String> {
        if self.values.insert(id, register).is_some() {
            return Err("Garnet duplicate value definition".into());
        }
        Ok(())
    }
    fn define(&mut self, id: ValueId) -> Result<Register, String> {
        let register = self.allocate();
        self.define_at(id, register)?;
        Ok(register)
    }
    fn get(&self, id: ValueId) -> Result<Register, String> {
        self.values
            .get(&id)
            .copied()
            .ok_or_else(|| "Garnet operand has no live register".into())
    }
    fn release(&mut self, id: ValueId, reuse: bool) -> Result<Register, String> {
        let register = self
            .values
            .remove(&id)
            .ok_or("Garnet retired an absent value")?;
        if !reuse {
            self.free.push(register.0);
        }
        Ok(register)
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
    let mut window_capacity = 0;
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
        let mut registers = Registers {
            values: HashMap::new(),
            free: Vec::new(),
            next: 0,
            rng: Rng::new(seed ^ (index as u64).wrapping_mul(0x85eb_ca6b) ^ 0x4741_524e),
        };
        let parameters = block
            .parameters
            .into_iter()
            .map(|id| registers.define(id))
            .collect::<Result<Vec<_>, _>>()?;
        let mut steps = Vec::new();
        let mut unused = registers
            .values
            .keys()
            .filter(|id| !uses.contains_key(id))
            .copied()
            .collect::<Vec<_>>();
        unused.sort_by_key(|id| id.0);
        for id in unused {
            steps.push(Step::Kill(registers.release(id, false)?));
        }
        for kernel in kernels {
            let (inputs, immediates, produces) = kernel.kind.shape();
            if (inputs, immediates, produces)
                != (
                    kernel.inputs.len(),
                    kernel.immediates.len(),
                    kernel.output.is_some(),
                )
            {
                return Err("Garnet kernel shape mismatch".into());
            }
            let operands = kernel
                .inputs
                .iter()
                .map(|&id| registers.get(id))
                .collect::<Result<Vec<_>, _>>()?;
            let alu = matches!(kernel.kind, KernelKind::Binary(_) | KernelKind::Unary(_))
                || (matches!(
                    kernel.kind,
                    KernelKind::BinaryFused { .. } | KernelKind::ArithmeticRecipe(_)
                ) && !kernel.inputs.is_empty());
            let window = matches!(
                kernel.kind,
                KernelKind::CallFixed(..)
                    | KernelKind::CallTuple(_)
                    | KernelKind::MethodCall { .. }
            );
            let reuse = if alu {
                let first = kernel.inputs[0];
                let in_this_op = kernel.inputs.iter().filter(|&&id| id == first).count();
                (uses[&first] == in_this_op).then_some(first)
            } else {
                None
            };
            let destination = if produces {
                Some(if let Some(id) = reuse {
                    registers.get(id)?
                } else {
                    registers.allocate()
                })
            } else {
                None
            };
            if alu {
                let destination = destination.unwrap();
                if destination != operands[0] {
                    steps.push(Step::Move {
                        destination,
                        source: operands[0],
                    });
                }
                steps.push(Step::Alu {
                    kind: kernel.kind,
                    destination,
                    right: operands.get(1).copied(),
                    immediates: kernel.immediates,
                    source_line: kernel.source_line,
                });
            } else if window {
                window_capacity = window_capacity.max(operands.len());
                steps.push(Step::OpenWindow(operands.clone()));
                steps.push(Step::InvokeWindow {
                    kind: kernel.kind,
                    immediates: kernel.immediates,
                    source_line: kernel.source_line,
                });
            } else {
                steps.push(Step::Primitive {
                    kind: kernel.kind,
                    inputs: operands,
                    immediates: kernel.immediates,
                    destination,
                    source_line: kernel.source_line,
                });
            }
            for id in kernel.inputs {
                let count = uses
                    .get_mut(&id)
                    .ok_or("Garnet missing operand use count")?;
                *count = count
                    .checked_sub(1)
                    .ok_or("Garnet operand use count underflow")?;
                if *count == 0 {
                    let register = registers.release(id, reuse == Some(id))?;
                    if reuse != Some(id) {
                        steps.push(Step::Kill(register));
                    }
                }
            }
            if window {
                steps.push(Step::CloseWindow {
                    destination,
                    arguments: inputs,
                });
            }
            if let Some(id) = kernel.output {
                let register = destination.unwrap();
                if uses.contains_key(&id) {
                    registers.define_at(id, register)?;
                } else {
                    steps.push(Step::Kill(register));
                    registers.free.push(register.0);
                }
            }
        }
        if let Terminator::Iterate { bindings, .. } = &block.terminator {
            registers.define(*bindings)?;
        }
        let edge = |edge: crate::onyx_vm::language::Edge| -> Result<LocalEdge, String> {
            Ok(LocalEdge {
                target: edge.target,
                arguments: edge
                    .arguments
                    .into_iter()
                    .map(|id| registers.get(id))
                    .collect::<Result<Vec<_>, _>>()?,
                unwind: edge.unwind,
            })
        };
        let control = match block.terminator {
            Terminator::Jump(a) => LocalControl::Jump(edge(a)?),
            Terminator::Branch {
                condition,
                truthy,
                falsy,
            } => LocalControl::Branch {
                condition: registers.get(condition)?,
                truthy: edge(truthy)?,
                falsy: edge(falsy)?,
            },
            Terminator::Return(ReturnValues::None) => LocalControl::ReturnNone,
            Terminator::Return(ReturnValues::One(value)) => {
                LocalControl::ReturnOne(registers.get(value)?)
            }
            Terminator::Return(ReturnValues::Tuple(value)) => {
                LocalControl::ReturnTuple(registers.get(value.0)?)
            }
            Terminator::Iterate {
                region,
                iterator,
                bindings,
                body,
                after,
            } => LocalControl::Iterate {
                region,
                iterator: registers.get(iterator.0)?,
                bindings: registers.get(bindings)?,
                body: edge(body)?,
                after: edge(after)?,
            },
        };
        let mut live_end = registers.values.values().copied().collect::<Vec<_>>();
        live_end.sort_by_key(|r| r.0);
        live_end.dedup();
        output.push(LocalBlock {
            parameters,
            steps,
            control,
            source_line: block.source_line,
            region: block.region,
            live_end,
            local_capacity: registers.next,
        });
    }
    global::finish(LocalPlan {
        entry,
        blocks: output,
        regions,
        window_capacity: window_capacity.max(1),
    })
}
