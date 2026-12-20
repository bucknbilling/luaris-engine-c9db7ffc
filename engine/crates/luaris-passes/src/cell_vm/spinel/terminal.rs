use super::*;

fn supported(kind:&KernelKind)->bool {
    matches!(kind,KernelKind::Constant|KernelKind::Nil|KernelKind::ReadSlot(_)
        |KernelKind::ReadCapture|KernelKind::ReadGlobal|KernelKind::NewTable
        |KernelKind::BinaryFused{..}|KernelKind::ArithmeticRecipe(_))
        && kind.shape().0==0 && kind.shape().2
        && kind.shape().1<=language::RecipeCode::MAX_IMMEDIATES
}

pub(super) fn eligible(plan:&Plan)->bool {
    if plan.entry.0!=0 || plan.blocks.len()!=1 || !plan.regions.is_empty() || plan.capacity!=1 {return false;}
    let block=&plan.blocks[0];
    let [instruction]=block.instructions.as_slice() else {return false;};
    let Some(destination)=instruction.destination else {return false;};
    block.parameters.is_empty() && block.initial_retire.is_empty() && block.region.is_none()
        && block.capacity==1 && instruction.sources.is_empty() && instruction.retire.is_empty()
        && destination.address==1 && destination.generation>0 && destination.permission==Permission::Write
        && destination.generation<=67_108_863
        && matches!(block.control,Control::ReturnOne(value) if value==destination.reading())
        && supported(&instruction.kernel.kind)
        && instruction.kernel.immediates.len()==instruction.kernel.kind.shape().1
}

pub(super) fn record(code:i64,operation_line:usize,header_line:usize,capability:Option<Capability>,challenge:i64,immediates:&[i64])->Result<Vec<i64>,String> {
    let operation=i64::try_from(operation_line).map_err(|_|"Spinel terminal line overflow")?;
    let header=i64::try_from(header_line).map_err(|_|"Spinel terminal line overflow")?;
    let pack=|cap:Capability|i64::from(cap.generation)*16+cap.address as i64*4+cap.permission as i64;
    let (write,read)=capability.map(|cap|(pack(cap),pack(cap.reading()))).unwrap_or((0,0));
    let mut row=vec![code,if header<16384 && operation<16384 {header*16384+operation}else{-1},write,read,challenge];
    if row[1]==-1 {row.extend([header,operation]);}
    row.extend_from_slice(immediates);
    Ok(row)
}

pub(super) fn emit(handlers:&[(KernelKind,i64)],decoys:&[i64],policy:&super::super::RenderPolicy)->Result<String,String> {
    let names=NativeNames {after_inputs:Some("clear(R)".into()),..Default::default()};
    let mut lanes=vec![Vec::<(i64,String)>::new();policy.dispatch_lanes as usize];
    for (kind,code) in handlers {
        if !supported(kind) {continue;}
        let immediates=kind.shape().1;
        let mut body=format!("if has~=1 or immediateCount~={immediates} then clear(R) __cv_F('SPINEL_RECORD',0) end\n");
        let operands=(1..=immediates).map(|i|format!("R[headerSize+{i}]")).collect::<Vec<_>>();
        body.push_str(&native::emit(kind,&[],&operands,Some("result"),&names)?);
        let lane=*code as usize%lanes.len();lanes[lane].push((*code,body));
    }
    for code in decoys {
        let mut body="if has~=0 or immediateCount~=0 then clear(R) __cv_F('SPINEL_RECORD',0) end\n".to_owned();
        if policy.poison_decoys {body.push_str("clear(R) __cv_F('SPINEL_POISON',0)\n");}
        else {body.push_str("local witness=(invocation*257+saltBias+R[2]+1)%16777213 clear(R) __cv_F('SPINEL_DECOY',0)\n");}
        let lane=*code as usize%lanes.len();lanes[lane].push((*code,body));
    }
    let mut operations=format!("local lane=R[1]%{}\n",policy.dispatch_lanes);
    for (lane,entries) in lanes.iter().enumerate() {
        writeln!(operations,"{} lane=={lane} then",if lane==0 {"if"} else {"elseif"}).unwrap();
        for (i,(code,body)) in entries.iter().enumerate() {
            writeln!(operations,"{} R[1]=={code} then\n{body}",if i==0 {"if"} else {"elseif"}).unwrap();
        }
        if !entries.is_empty() {operations.push_str("else ");}
        operations.push_str("clear(R) __cv_F('SPINEL_RECORD',0)\n");
        if !entries.is_empty() {operations.push_str("end\n");}
    }
    operations.push_str("else clear(R) __cv_F('SPINEL_RECORD',0) end\n");
    Ok(include_str!("terminal.lua").replace("__SPINEL_TERMINAL_HANDLERS__",&operations))
}
