//! Independent target machines consuming verified language semantics.
mod batch;
pub(crate) mod beryl;
pub(crate) mod garnet;
pub(crate) mod iolite;
pub(crate) mod mica;
pub(crate) mod native;
pub(crate) mod record;
pub(crate) mod spinel;
pub(crate) use batch::render_programs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    Mica,
    Garnet,
    Spinel,
    Iolite,
    Beryl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RenderPolicy {
    pub intense_structure: bool,
    pub state_chaining: bool,
    pub decoy_block_count: u8,
    pub poison_decoys: bool,
    pub dispatch_lanes: u8,
}
impl Default for RenderPolicy {
    fn default() -> Self {
        Self::from(&crate::bytecode_vm::BytecodeVmConfig::default())
    }
}
impl From<&crate::bytecode_vm::BytecodeVmConfig> for RenderPolicy {
    fn from(c: &crate::bytecode_vm::BytecodeVmConfig) -> Self {
        Self {
            intense_structure: c.intense_structure,
            state_chaining: c.state_chaining,
            decoy_block_count: c.decoy_block_count,
            poison_decoys: c.poison_decoys,
            dispatch_lanes: c.dispatch_lanes,
        }
    }
}
impl RenderPolicy {
    pub(crate) fn validate(self) -> Result<(), String> {
        if self.decoy_block_count > 64 || !(1..=4).contains(&self.dispatch_lanes) {
            Err("invalid target dispatch policy".into())
        } else {
            Ok(())
        }
    }
}

pub(crate) fn render(
    family: Family,
    graph: crate::onyx_vm::language::Graph,
    seed: u64,
) -> Result<String, String> {
    match family {
        Family::Iolite => iolite::render(&iolite::lower(graph, seed)?, seed),
        Family::Spinel => spinel::render(&spinel::lower(graph, seed)?, seed),
        Family::Beryl => beryl::render(&beryl::lower(graph, seed)?, seed),
        Family::Mica => mica::render(&mica::lower(graph, seed)?, seed),
        Family::Garnet => garnet::render(&garnet::lower(graph, seed)?, seed),
    }
}

pub(crate) fn render_configured(
    family: Family,
    graph: crate::onyx_vm::language::Graph,
    seed: u64,
    config: &crate::bytecode_vm::BytecodeVmConfig,
) -> Result<String, String> {
    let (declarations, mut values) =
        render_programs(vec![(family, graph, seed, config.clone())], seed)?;
    Ok(format!(
        "(function() {declarations} return {} end)()",
        values.remove(0)
    ))
}
