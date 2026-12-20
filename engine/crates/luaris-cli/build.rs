fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    lua_src::Build::new()
        .build(lua_src::Lua51)
        .print_cargo_metadata();

    // Only the Luau compiler is linked. Linking its VM too would collide with
    // Lua 5.1's C API. Neither validator executes a customer program.
    let luau = luau0_src::Build::new().build();
    println!(
        "cargo:rustc-link-search=native={}",
        luau.lib_dir().display()
    );
    for library in ["luaucompiler", "luaubytecode", "luauast", "luaucommon"] {
        assert!(luau.libs().iter().any(|name| name == library));
        println!("cargo:rustc-link-lib=static={library}");
    }
    let target = std::env::var("TARGET").expect("Cargo target");
    if !target.contains("msvc") {
        let library = if target.contains("apple") || target.contains("bsd") {
            "c++"
        } else if target.contains("android") {
            "c++_shared"
        } else {
            "stdc++"
        };
        println!("cargo:rustc-link-lib={library}");
    }
}
