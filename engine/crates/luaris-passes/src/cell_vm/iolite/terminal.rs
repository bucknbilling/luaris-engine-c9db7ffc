use super::*;
use crate::cell_vm::native::KernelKind;

fn supported(kind: &KernelKind) -> bool {
    matches!(kind, KernelKind::Constant | KernelKind::Nil | KernelKind::ReadSlot(_)
        | KernelKind::ReadCapture | KernelKind::ReadGlobal | KernelKind::NewTable
        | KernelKind::BinaryFused { .. } | KernelKind::ArithmeticRecipe(_))
        && kind.shape().0 == 0 && kind.shape().2
        && kind.shape().1 <= language::RecipeCode::MAX_IMMEDIATES
}

pub(super) fn eligible(plan: &Plan) -> bool {
    if plan.entry.0 != 0 || plan.blocks.len() != 1 || !plan.regions.is_empty()
        || plan.capacity != 1 { return false; }
    let block = &plan.blocks[0];
    let [node] = block.nodes.as_slice() else { return false; };
    block.parameters.is_empty() && block.region.is_none() && block.capacity == 1
        && node.id == 1 && node.output == Some(Token(1)) && node.inputs.is_empty()
        && node.dependencies.is_empty() && node.effect.is_none()
        && matches!(block.control, Control::ReturnOne(Token(1)))
        && supported(&node.kernel.kind)
        && node.kernel.immediates.len() == node.kernel.kind.shape().1
}

pub(super) fn emit(encoding: &Encoding, policy: &super::super::RenderPolicy) -> Result<String, String> {
    let names = NativeNames { after_inputs: Some("clear(n)".into()), ..Default::default() };
    let mut lanes = vec![Vec::<(i64,String)>::new(); policy.dispatch_lanes as usize];
    for (kind, code) in &encoding.handlers {
        if !supported(kind) { continue; }
        let immediates = kind.shape().1;
        let mut body = format!("if produces~=1 or destinationCount~=1 or immediateCount~={immediates} or n.n~=headerSize+{immediates} then clear(n) __cv_F('LUARIS_VM_RECORD',0) end\n");
        let operands = (1..=immediates).map(|i|format!("n[headerSize+{i}]")).collect::<Vec<_>>();
        body.push_str(&native::emit(kind,&[],&operands,Some("result"),&names)?);
        let lane=*code as usize % lanes.len();
        lanes[lane].push((*code,body));
    }
    for code in &encoding.decoys {
        let mut body="if produces~=0 or destinationCount~=0 or immediateCount~=1 or n.n~=headerSize+1 then clear(n) __cv_F('LUARIS_VM_RECORD',0) end\n".to_owned();
        if policy.poison_decoys {body.push_str("clear(n) __cv_F('LUARIS_VM_DECOY',0)\n");}
        else {body.push_str("local witness=(n[headerSize+1]+epoch+row)%2147483647 clear(n) __cv_F('LUARIS_VM_CONTROL',0)\n");}
        let lane=*code as usize%lanes.len();lanes[lane].push((*code,body));
    }
    let mut operations = format!("local lane=n[4]%{}\n",policy.dispatch_lanes);
    for (lane, handlers) in lanes.iter().enumerate() {
        writeln!(operations,"{} lane=={lane} then",if lane==0 {"if"} else {"elseif"}).unwrap();
        for (index,(code,body)) in handlers.iter().enumerate() {
            writeln!(operations,"{} n[4]=={code} then\n{body}",if index==0 {"if"} else {"elseif"}).unwrap();
        }
        if !handlers.is_empty() { operations.push_str("else "); }
        operations.push_str("clear(n) __cv_F('LUARIS_VM_RECORD',0)\n");
        if !handlers.is_empty() { operations.push_str("end\n"); }
    }
    operations.push_str("else clear(n) __cv_F('LUARIS_VM_RECORD',0) end\n");
    Ok(include_str!("terminal.lua").replace("__IOLITE_TERMINAL_HANDLERS__",&operations))
}
