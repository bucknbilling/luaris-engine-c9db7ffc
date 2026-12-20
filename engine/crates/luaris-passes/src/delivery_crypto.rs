//! Native-owned, self-contained Roblox delivery verification runtime.
//! Only public verification material and the per-capsule content key reach Lua.
use luaris_ast::Transform;

pub fn macro_runtime() -> &'static str {
    crate::macros::crypto_runtime()
}

pub fn runtime() -> String {
    let mut source = String::from("return (function()\n");
    for (name, module) in [
        ("MultiPrecision", include_str!("crypto_vendor/MultiPrecision.luau")),
        ("FieldPrime", include_str!("crypto_vendor/FieldPrime.luau")),
        ("FieldQuadratic", include_str!("crypto_vendor/FieldQuadratic.luau")),
        ("Edwards25519", include_str!("crypto_vendor/Edwards25519.luau")),
        ("SHA512", include_str!("crypto_vendor/SHA512.luau")),
        ("verify", include_str!("crypto_vendor/Verify.luau")),
        ("decrypt", macro_runtime()),
    ] {
        source.push_str(&format!("local {name}=(function()\n{module}\nend)()\n"));
    }
    source.push_str(include_str!("delivery_crypto.lua"));
    source.push_str("\nend)()");
    let ast = luaris_ast::parse(&source).expect("owned crypto runtime must parse");
    let ast = crate::rename::Rename { seed: 0x44454c4956455259 }.apply(ast);
    format!("--[=[\n{}\n]=]\n{}", include_str!("crypto_vendor/LICENSE.md"),
        luaris_ast::print(&crate::minify::Minify.apply(ast)))
}
