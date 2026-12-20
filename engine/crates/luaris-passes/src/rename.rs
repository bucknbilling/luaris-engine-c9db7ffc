//! Rename: scope-correct local-variable renaming to seeded compact names.
//!
//! Two phases: `scope::resolve` decides (offset -> fresh name), then a VisitorMut
//! rewrites exactly those identifier tokens, preserving trivia. Globals, fields,
//! method names, and table keys are never touched.

use luaris_ast::Transform;
use full_moon::ast::Ast;

use crate::{namegen::NameGenerator, scope};

fn rename_ast(ast: Ast, seed: u64, generator: NameGenerator) -> Ast {
    // Grafted helpers reuse offsets. Locations and kernel authority remain in
    // authenticated trivia while this refresh keeps scope keys unique.
    let ast = ast.update_positions();
    let mut map = scope::resolve_with_generator(&ast, seed, generator);
    // Scope clients use fresh names as distinct symbolic binding IDs. Preserve
    // Lua 5.2+'s lexical environment spelling only at the printed-name boundary.
    let mut environments=std::collections::HashSet::new();
    scope::for_each_token(&ast,|token| {
        if matches!(token.token_type(),full_moon::tokenizer::TokenType::Identifier {identifier} if identifier.as_str()=="_ENV") {
            if let Some(binding)=map.get(&token.start_position().bytes()) {environments.insert(binding.clone());}
        }
    });
    map.retain(|_,binding|!environments.contains(binding));
    scope::rewrite_offsets(ast, &map)
}

pub struct Rename {
    pub seed: u64,
}

pub struct RenameConfigured {
    pub seed: u64,
    pub name_generator: NameGenerator,
}

impl Transform for Rename {
    fn name(&self) -> &'static str {
        "rename"
    }
    fn apply(&self, ast: Ast) -> Ast {
        rename_ast(ast, self.seed, NameGenerator::MangledShuffled)
    }
}

impl Transform for RenameConfigured {
    fn name(&self) -> &'static str {
        "rename"
    }

    fn apply(&self, ast: Ast) -> Ast {
        rename_ast(ast, self.seed, self.name_generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use luaris_ast::{parse, print};

    fn rename(src: &str, seed: u64) -> String {
        print(&Rename { seed }.apply(parse(src).unwrap()))
    }

    #[test]
    fn renames_locals_not_globals_or_fields() {
        let out = rename(
            "local count = 1\nprint(count)\nlocal t = {}\nt.count = count\n",
            5,
        );
        assert!(
            !out.contains("local count"),
            "local should be renamed: {out:?}"
        );
        assert!(
            out.contains("print("),
            "global print must be untouched: {out:?}"
        );
        assert!(
            out.contains(".count"),
            "field .count must be untouched: {out:?}"
        );
        assert!(parse(&out).is_ok());
    }

    #[test]
    fn shadowing_preserved() {
        // inner x initialized from outer x; must remain distinct bindings
        let out = rename(
            "local x = 1\ndo\n  local x = x + 1\n  print(x)\nend\nprint(x)\n",
            9,
        );
        assert!(
            parse(&out).is_ok(),
            "shadowed rename must re-parse: {out:?}"
        );
    }

    #[test]
    fn deterministic_and_polymorphic() {
        let src = "local aVeryLongName = 3\nreturn aVeryLongName\n";
        assert_eq!(rename(src, 1), rename(src, 1), "same seed stable");
        assert_ne!(rename(src, 1), rename(src, 2), "different seed differs");
    }

    #[test]
    fn grafted_helpers_match_unique_position_scope_analysis() {
        let mut ast = parse("local total=0\nreturn total\n").unwrap();
        let mut statements = ast.nodes().stmts_with_semicolon().cloned().collect::<Vec<_>>();
        for source in [
            "do local helperValue=3 local function nested(x) return helperValue+x end total=total+nested(2) end\n",
            "do local helperValue=7 local object={value=helperValue} function object:read() return self.value end total=total+object:read()+externalGlobal end\n",
        ] {
            statements.extend(parse(source).unwrap().nodes().stmts_with_semicolon().cloned());
        }
        *ast.nodes_mut() = ast.nodes().clone().with_stmts(statements);
        let canonical = parse(&print(&ast)).unwrap();
        for generator in [NameGenerator::MangledShuffled, NameGenerator::Mangled, NameGenerator::Confuse, NameGenerator::Number, NameGenerator::Il] {
            for seed in [1, 37, 731] {
                let pass = RenameConfigured { seed, name_generator: generator };
                let output = print(&pass.apply(ast.clone()));
                assert_eq!(output, print(&pass.apply(canonical.clone())), "{generator:?}/{seed}");
                assert!(output.contains("externalGlobal"));
                assert!(output.contains("self.value"));
                assert!(output.contains(":read()"));
            }
        }
    }

    #[test]
    fn a_second_rename_handles_identifier_positions_reset_by_the_first() {
        let ast = parse("local outer=3 do local outer=outer+2 print(outer) end return outer\n").unwrap();
        let first = Rename { seed: 17 }.apply(ast);
        let expected = Rename { seed: 23 }.apply(parse(&print(&first)).unwrap());
        assert_eq!(print(&Rename { seed: 23 }.apply(first)), print(&expected));
    }

    #[test]
    fn lexical_environment_spellings_survive_without_merging_symbolic_bindings() {
        use crate::onyx_vm::language::tests::execute;
        let cases=[
            "local _ENV={visible=17} local companion=23 return visible,companion,_ENV.visible,outsideGlobal",
            "local function work(_ENV) local companion=23 return visible,companion,_ENV.visible,outsideGlobal end return work({visible=17})",
            "local _ENV={visible=17} local companion=23 local function work() local _ENV={visible=31} local inner=5 return visible,inner,_ENV.visible end return visible,companion,work()",
            "local function work(_ENV) local companion=23 local function child() local inner=5 return visible,inner,_ENV.visible end _ENV={visible=31} return child,companion end local child,companion=work({visible=17}) local object={_ENV=7,visible=11} return child(),companion,object._ENV,object.visible,outsideGlobal",
        ];
        // Preserve the unique IDs used by capture/macro analyses even when two
        // lexical environments intentionally retain the same printed name.
        let ast=parse(cases[2]).unwrap();
        let info=scope::analyze(&ast,73);let mut bindings=std::collections::HashSet::new();
        scope::for_each_token(&ast,|token| {
            if matches!(token.token_type(),full_moon::tokenizer::TokenType::Identifier {identifier} if identifier.as_str()=="_ENV") {
                if let Some(binding)=info.renames.get(&token.start_position().bytes()) {bindings.insert(binding);}
            }
        });
        assert_eq!(bindings.len(),2,"shadowed environments must retain independent symbolic binding identities");
        let identifiers=|ast:&Ast| {
            let mut counts=std::collections::HashMap::<String,usize>::new();
            scope::for_each_token(ast,|token| {
                if let full_moon::tokenizer::TokenType::Identifier {identifier}=token.token_type() {
                    *counts.entry(identifier.to_string()).or_default()+=1;
                }
            });
            counts
        };
        for generator in [NameGenerator::MangledShuffled,NameGenerator::Mangled,NameGenerator::Confuse,NameGenerator::Number,NameGenerator::Il] {
            for source in cases {
                let original=parse(source).unwrap();let original_identifiers=identifiers(&original);
                let transformed=RenameConfigured {seed:73,name_generator:generator}.apply(original);
                let output_identifiers=identifiers(&transformed);let output=print(&transformed);
                for local in ["companion","inner","work","child","object"] {
                    assert!(!output_identifiers.contains_key(local),"other local names must still be renamed: {output}");
                }
                for kept in ["_ENV","visible","outsideGlobal"] {
                    assert_eq!(output_identifiers.get(kept),original_identifiers.get(kept),"preserve every environment/global/field identifier: {generator:?}/{kept}/{output}");
                }
                for lua51 in [false,true] {assert_eq!(execute(&output,lua51),execute(source,lua51),"{generator:?}/{lua51}");}
            }
        }
    }

    #[test]
    fn compact_names_reuse_renamed_identifiers_but_preserve_globals() {
        let src = "local a=1 local b=a+2 return a+b+external";
        let out = print(
            &RenameConfigured {
                seed: 1,
                name_generator: NameGenerator::Mangled,
            }
            .apply(parse(src).unwrap()),
        );
        assert!(
            out.contains("local a="),
            "already-short names remain available: {out}"
        );
        assert!(out.contains("+external"));
        let src = "local longName = a return longName";
        let out = print(
            &RenameConfigured {
                seed: 1,
                name_generator: NameGenerator::Mangled,
            }
            .apply(parse(src).unwrap()),
        );
        assert!(
            out.contains("local b = a"),
            "global a must stay reserved: {out}"
        );
    }

    #[test]
    fn compact_names_preserve_implicit_method_self_and_its_captures() {
        let source =
            "local object={} function object:get() return function() return self.value end end";
        let output = rename(source, 7);
        assert!(output.contains("return self.value"), "{output}");
        assert!(parse(&output).is_ok());
    }

    #[test]
    fn compact_names_prioritize_frequent_bindings_deterministically() {
        let mut source = String::new();
        for index in 0..80 {
            source.push_str(&format!("local value{index}={index}\n"));
        }
        source.push_str("return value79+value79+value79\n");
        let out = print(
            &RenameConfigured {
                seed: 1,
                name_generator: NameGenerator::Mangled,
            }
            .apply(parse(&source).unwrap()),
        );
        assert!(
            out.contains("return a+a+a"),
            "frequent binding should be shortest: {out}"
        );
    }

    #[test]
    fn supports_every_public_name_generator() {
        let source = "local first = 1\nlocal second = first + 1\nreturn second\n";
        for name_generator in [
            NameGenerator::MangledShuffled,
            NameGenerator::Mangled,
            NameGenerator::Confuse,
            NameGenerator::Number,
            NameGenerator::Il,
        ] {
            let out = print(
                &RenameConfigured {
                    seed: 77,
                    name_generator,
                }
                .apply(parse(source).unwrap()),
            );
            assert!(parse(&out).is_ok(), "failed {name_generator:?}: {out}");
            assert!(!out.contains("local first"));
            assert!(!out.contains("local second"));
        }
    }
}
