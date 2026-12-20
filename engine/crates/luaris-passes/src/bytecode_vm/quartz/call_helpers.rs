//! Share only repeated, statically selected native constant-call bodies.
//! Operands are explicit call arguments, never a retained instruction tape.
//! All activation data and the authenticated constant reader remain private.
use super::*;

pub(super) fn emit(
    c: &Compiler,
    names: &mut NameGen,
    frame: &str,
    bank_slot: usize,
    stride: u64,
    gate: &str,
    initializer: &mut String,
) -> HashMap<u8, String> {
    let mut helpers = HashMap::new();
    if c.shared.executor.is_none() {
        return helpers;
    }
    let r = &c.rvar;
    let k = &c.kvar;
    for semantic in CONSTANT_CALL_BASE..CONSTANT_CALL_BASE + 18 {
        let wire = c.opcodes.encode(semantic);
        if c.code
            .iter()
            .filter(|row| row[0] == i64::from(wire))
            .count()
            < 4
        {
            continue;
        }
        let nargs = usize::from((semantic - CONSTANT_CALL_BASE) / 3) + 1;
        let nres = usize::from((semantic - CONSTANT_CALL_BASE) % 3);
        let helper = names.fresh();
        let destination = names.fresh();
        let constant_slot = names.fresh();
        let argument = names.fresh();
        let first = names.fresh();
        let second = names.fresh();
        let denied = gate.replace("then return 0 end", "then return false end");
        let arguments = (1..=nargs)
            .map(|index| format!("{r}[{destination}+{}]", index as u64 * stride))
            .collect::<Vec<_>>()
            .join(",");
        let call = format!("{r}[{destination}]({arguments})");
        let invoke=match nres {
            0=>format!("{call}\n{denied}"),
            1=>format!("local {first}={call}\n{denied}{r}[{destination}]={first}\n"),
            _=>format!("local {first},{second}={call}\n{denied}{r}[{destination}]={first}\n{denied}{r}[{destination}+{stride}]={second}\n"),
        };
        initializer.push_str(&format!("local function {helper}({frame},{destination},{constant_slot})--{}\n--QUARTZ_CONSTANT_CALL_HELPER:{nargs}:{nres}\nlocal {r}={frame}[{bank_slot}]\nlocal {argument}={k}({constant_slot})\n{denied}{r}[{destination}+{}]={argument}\n{invoke}return true\nend\n",c.shared.generated_body_marker,nargs as u64*stride));
        helpers.insert(wire, helper);
    }
    helpers
}
