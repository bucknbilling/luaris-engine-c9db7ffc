//! Bloat: inject dead branches guarded by an opaque-false predicate.
//! `({}) == ({})` compares two distinct tables -> always false, and can't be
//! constant-folded away (it allocates), so the junk is provably unreachable.
//! Behavior-preserving: the guarded code never runs, and it only touches its own
//! fresh locals so it's harmless even if it somehow did.

use luaris_ast::Transform;
use full_moon::ast::Ast;

use crate::namegen::NameGen;
use crate::rng::Rng;
use crate::scope::all_identifier_texts;

pub struct Bloat {
    pub seed: u64,
}

impl Transform for Bloat {
    fn name(&self) -> &'static str {
        "bloat"
    }

    fn apply(&self, ast: Ast) -> Ast {
        let mut gen = NameGen::new(self.seed ^ 0xB10A, all_identifier_texts(&ast));
        let mut rng = Rng::new(self.seed ^ 0xB10A_7000);
        let count = 6 + (rng.next() % 6) as usize; // 6..=11 dead blocks

        let mut blocks = Vec::new();
        for _ in 0..count {
            let a = gen.fresh();
            let b = gen.fresh();
            let c = gen.fresh();
            let n = rng.next() % 100_000;
            let m = (rng.next() % 999) + 1;
            let k = (rng.next() % 512) + 1;
            let iters = (rng.next() % 6) + 2;
            // Deeper dead body: a loop + a nested opaque-false branch, all touching
            // only fresh locals. Guard `({})==({})` allocates so it can't fold away.
            blocks.push(format!(
                "if ({{}})==({{}}) then local {a}={n} local {b}={a}*{m} \
                 for {c}=1,{iters} do {a}={a}+{c}*{k} {b}={b}-{a} end \
                 if ({{}})==({{}}) then {a}={b}-{a} end end"
            ));
        }

        let prelude = blocks.join(" ");
        // Splice the dead blocks onto the front instead of reprinting+reparsing
        // the whole (multi-megabyte) body, then renumber token positions so the
        // offset-keyed omit-restore pass downstream sees the same sequential
        // offsets a reparse would produce. update_positions is a single O(n)
        // walk — cheaper than print+parse — and keeps output identical.
        crate::util::prepend_chunk_prelude(ast, &format!("{prelude}\n")).update_positions()
    }
}

#[cfg(test)]
mod tests {
    use luaris_ast::{parse, print};
    use super::*;

    #[test]
    fn injects_dead_blocks_that_reparse() {
        let out = print(&Bloat { seed: 5 }.apply(parse("print(1)\n").unwrap()));
        assert!(
            out.contains("({})==({})"),
            "must use opaque-false guard: {out:?}"
        );
        assert!(out.contains("print(1)"), "must keep original body: {out:?}");
        assert!(parse(&out).is_ok(), "must re-parse: {out:?}");
    }
}
