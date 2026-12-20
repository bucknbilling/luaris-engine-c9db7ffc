//! Historical customer spellings resolve only at bare global references, never in data
//! keys, strings, comments, or lexically shadowing customer locals.
use std::borrow::Cow;

pub(super) fn canonical(name: &str) -> Option<String> {
    let suffix = name.strip_prefix("CIPHER_").or_else(|| name.strip_prefix("LRH_"))?;
    matches!(suffix,
        "OBFUSCATED" | "LINE" | "VERSION" | "CONST" | "OMIT" | "ENCSTR"
        | "ENCBUF" | "ENCNUM" | "ENCFUNC" | "NO_UPVALUES" | "JIT"
        | "PRECHECK" | "REWRITE" | "CRASH" | "ATTRIBUTES" | "STACKALLOC"
        | "TRACK" | "ON_UNLOAD"
    ).then(|| format!("LUARIS_{suffix}"))
}

pub fn normalize_macro_aliases(source: &str) -> Result<Cow<'_, str>, Vec<full_moon::Error>> {
    if !source.contains("CIPHER_") && !source.contains("LRH_") { return Ok(Cow::Borrowed(source)); }
    let ast = luaris_ast::parse(source)?;
    let scope = crate::scope::analyze_with_generator(
        &ast, 0, crate::namegen::NameGenerator::Number,
    );
    let mut edits = scope.global_reads.iter().chain(&scope.global_writes)
        .filter_map(|(offset, name)| canonical(name).map(|replacement| (*offset, name.len(), replacement)))
        .collect::<Vec<_>>();
    if edits.is_empty() { return Ok(Cow::Borrowed(source)); }
    let targets = edits.iter().map(|edit| edit.2.as_str()).collect::<std::collections::HashSet<_>>();
    let mut conflict = false;
    crate::scope::for_each_token(&ast, |token| {
        if let full_moon::tokenizer::TokenType::Identifier { identifier } = token.token_type() {
            conflict |= scope.renames.contains_key(&token.start_position().bytes())
                && targets.contains(identifier.as_str());
        }
    });
    if conflict {
        super::reject_macro("Legacy macros conflict with a local LUARIS macro binding. Rename the local shim or use one macro prefix consistently.");
    }
    edits.sort_unstable_by_key(|edit| edit.0);
    edits.dedup_by_key(|edit| edit.0);
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0;
    // Text edits retain all original line breaks and build-owned source markers.
    for (offset, length, replacement) in edits {
        output.push_str(&source[cursor..offset]);
        output.push_str(&replacement);
        cursor = offset + length;
    }
    output.push_str(&source[cursor..]);
    Ok(Cow::Owned(output))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aliases_only_change_unshadowed_globals() {
        for prefix in ["CIPHER", "LRH"] {
            let source = format!("-- {prefix}_CONST\nlocal text='{prefix}_CONST'\nlocal t={{{prefix}_CONST=4}}\nlocal function f({prefix}_CONST) return {prefix}_CONST(8) end\nreturn {prefix}_CONST(3),t.{prefix}_CONST,f");
            let expected = source.replace(&format!("return {prefix}_CONST(3)"), "return LUARIS_CONST(3)");
            assert_eq!(normalize_macro_aliases(&source).unwrap(), expected);
        }
    }
    #[test]
    fn new_prefix_does_not_change() {
        let source = "local LUARIS_CONST=function(x) return x end return LUARIS_CONST(3)";
        assert!(matches!(normalize_macro_aliases(source).unwrap(), Cow::Borrowed(_)));
    }
    #[test]
    fn conflicting_legacy_locals_fail_closed() {
        let error=std::panic::catch_unwind(|| normalize_macro_aliases("local LUARIS_CONST=function(x) return 0 end return CIPHER_CONST(7)"));
        assert!(error.unwrap_err().is::<super::super::MacroError>());
    }
}
