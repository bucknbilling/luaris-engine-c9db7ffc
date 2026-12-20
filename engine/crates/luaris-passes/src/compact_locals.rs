//! CompactLocals: the last renaming pass before the final minifier.
//!
//! Generated runtimes, constant-array wrappers and local proxies declare
//! thousands of single-use locals, and every earlier pass keeps local names
//! globally unique because the proxy and VM passes key on that. Unique names
//! are the worst case for the loader's compressor: a default build carried
//! about 7,000 distinct local spellings where about 300 are ever visible at
//! once. Names carry no protection, so once nothing downstream reads them a
//! binding takes its name from how many others are visible when it is
//! declared. Sibling scopes then repeat the same short spellings.
//!
//! Globals, fields, method names and the implicit `self` are never touched,
//! and a pool name can never equal a global the chunk reads or writes.

use full_moon::ast::Ast;
use luaris_ast::Transform;
use std::cell::Cell;

use crate::scope;

// shortcut: one map entry per local occurrence bounds this to ordinary builds;
// switch to an index vector if multi-megabyte cores need compaction too.
const MAX_BYTES: usize = 8 * 1024 * 1024;

pub struct CompactLocals {
    pub seed: u64,
    skipped: Cell<Option<&'static str>>,
}

impl CompactLocals {
    pub fn new(seed: u64) -> Self {
        Self { seed, skipped: Cell::new(None) }
    }
}

impl Transform for CompactLocals {
    fn name(&self) -> &'static str {
        "compact_locals"
    }

    fn apply(&self, ast: Ast) -> Ast {
        self.skipped.set(None);
        // Grafted helpers reuse byte offsets; the resolver keys on them.
        let ast = ast.update_positions();
        if ast.eof().start_position().bytes() > MAX_BYTES {
            self.skipped.set(Some("local name compaction exceeded its 8 MiB input budget"));
            return ast;
        }
        match scope::resolve_compact(&ast, self.seed) {
            Some(names) => scope::rewrite_offsets(ast, &names),
            None => {
                self.skipped.set(Some("local name compaction met an identifier it could not classify"));
                ast
            }
        }
    }

    fn skipped_reason(&self) -> Option<&'static str> {
        self.skipped.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onyx_vm::language::tests::execute;
    use luaris_ast::{parse, print};
    use std::collections::HashSet;

    fn compact(source: &str, seed: u64) -> String {
        print(&CompactLocals::new(seed).apply(parse(source).unwrap()))
    }

    fn locals(source: &str) -> HashSet<String> {
        let ast = parse(source).unwrap().update_positions();
        let mut names = HashSet::new();
        let renamed = scope::resolve(&ast, 1);
        scope::for_each_token(&ast, |token| {
            if renamed.contains_key(&token.start_position().bytes()) {
                names.insert(token.to_string());
            }
        });
        names
    }

    #[test]
    fn sibling_scopes_share_names_and_visible_bindings_stay_distinct() {
        let source = "local first=1 do local a=first+1 local b=a*2 first=b end do local c=first+3 local d=c*4 first=d end \
for index=1,2 do local e=index first=first+e end local function f(p,q) local r=p+q return function(s) return r+s+first end end return first,f(1,2)(3)";
        let output = compact(source, 7);
        assert_eq!(execute(&output, false), execute(source, false));
        // first, then at most two more at any point outside f; f adds p, q, r and s.
        assert!(locals(&output).len() <= 6, "{output}");
        assert!(locals(source).len() >= 11);
    }

    #[test]
    fn shadowing_redeclaration_recursion_and_repeat_scopes_keep_their_bindings() {
        let source = "local x=1 local g=function() return x end local x=x+10 \
local function fact(n) if n<2 then return 1 end return n*fact(n-1) end \
local n=0 repeat local stop=n>=3 n=n+1 until stop \
local out={} for i=1,3 do local i=i*2 out[#out+1]=function() return i end end \
local t={v=5} function t:get(extra) return self.v+(extra or 0) end \
return g(),x,fact(5),n,out[1](),out[3](),t:get(),t.get({v=1},2)";
        for seed in [1, 2, 99] {
            let output = compact(source, seed);
            assert_eq!(execute(&output, false), execute(source, false), "{output}");
            assert!(output.contains("self.v"), "implicit self is fixed: {output}");
            assert!(output.contains(".get(") && output.contains(":get("), "fields and methods are untouched: {output}");
        }
    }

    #[test]
    fn a_pool_name_never_captures_a_global_read_or_write() {
        // Globals spelled like every one- and two-letter candidate the pool could start with.
        let mut source = String::new();
        let alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        for name in alphabet.chars() {
            source.push_str(&format!("{name}=({name} or 0)+1 "));
        }
        source.push_str("local one,two,three=1,2,3 local function sum(x,y) local z=x+y return z+one end written=sum(two,three) return written");
        for name in alphabet.chars() {
            source.push_str(&format!("+{name}"));
        }
        for seed in [3, 11] {
            let output = compact(&source, seed);
            assert_eq!(execute(&output, false), execute(&source, false), "{output}");
            for name in alphabet.chars() {
                assert!(!locals(&output).contains(&name.to_string()), "{name} would capture a global: {output}");
            }
        }
    }

    #[test]
    fn unclassified_identifiers_and_oversized_trees_leave_the_tree_unchanged() {
        let typed = "type Pair = {left: number} local value: Pair = {left=1} return value.left";
        let pass = CompactLocals::new(5);
        assert_eq!(print(&pass.apply(parse(typed).unwrap())), typed);
        assert!(pass.skipped_reason().is_some());
        let plain = "local value=1 return value";
        assert_ne!(print(&pass.apply(parse(plain).unwrap())), plain);
        assert!(pass.skipped_reason().is_none());
        let large = format!("local value=1 --[[{}]] return value", "x".repeat(MAX_BYTES));
        assert_eq!(print(&pass.apply(parse(&large).unwrap())), large);
        assert!(pass.skipped_reason().is_some());
    }

    #[test]
    fn output_is_deterministic_per_seed_and_differs_across_seeds() {
        let source = "local alpha,beta=1,2 local function add(left,right) return left+right end return add(alpha,beta)";
        assert_eq!(compact(source, 4), compact(source, 4));
        assert_ne!(compact(source, 4), compact(source, 5));
    }
}
