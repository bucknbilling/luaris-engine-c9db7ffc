//! Cached native constructor code; descriptor data and mutable counters remain
//! private to each instance. Hot frame/capability fields stay literal operands.
use super::*;

pub(super) fn seed(c: &Compiler) -> u64 {
    if c.shared.executor.is_none() { return c.layout_seed; }
    // Retain the full seeded compiler vocabulary. Deriving this from compact
    // generated identifiers would unnecessarily limit cross-build variety.
    let mut program=c.shared.program.lock().expect("Quartz build schema seed");
    *program.quartz_seed.get_or_insert(c.layout_seed^0x5155_4152_545a_4142)
}

pub(super) fn intern(
    c: &Compiler,
    source: &str,
    roles: &[&str],
    bound: &[&str],
    drive: &str,
    tags: &str,
    coefficients: &[u64],
) -> usize {
    let mut reserved = HashSet::new();
    c.shared.reserved_names(&mut reserved);
    let mut descriptor = "__quartz_driver_descriptor__".to_owned();
    while reserved.contains(&descriptor) || roles.contains(&descriptor.as_str()) {
        descriptor.push('_');
    }
    let mut names = NameGen::new(seed(c) ^ 0x434f_4e53_5452_5543, reserved);
    let mut aliases = vec![(descriptor.clone(), names.fresh())];
    aliases.extend(roles.iter().map(|name| ((*name).to_owned(), names.fresh())));
    let bindings = bound
        .iter()
        .enumerate()
        .map(|(index, name)| format!("local {name}={descriptor}[{}]\n", index + 1))
        .collect::<String>();
    let mut constructor = format!(
        "return function({descriptor})--{}\n{bindings}{tags}{source}\nreturn {drive}\nend",
        c.shared.generated_body_marker
    );
    // Two passes prevent one fresh identifier from being renamed again when it
    // happens to equal another prototype's original local spelling.
    for (index, (original, _)) in aliases.iter().enumerate() {
        constructor = replace_atom(
            &constructor,
            original,
            &format!("__quartz_driver_role_{index}__"),
        );
    }
    for (index, (_, canonical)) in aliases.iter().enumerate() {
        constructor = replace_atom(
            &constructor,
            &format!("__quartz_driver_role_{index}__"),
            canonical,
        );
    }
    let constructor = vm_codec::bind_known_coefficients(
        parse(&constructor).expect("shared Quartz constructor"),
        coefficients,
        seed(c) ^ 0x4452_4956_4552_434f,
    );
    let constructor = print(&constructor);
    let constructor = constructor
        .trim()
        .strip_prefix("return ")
        .expect("Quartz constructor expression");
    let builder = format!("function()--QUARTZ_DRIVER_CONSTRUCTOR\nreturn {constructor}\nend");
    let mut program = c
        .shared
        .program
        .lock()
        .expect("Quartz shared driver registry");
    if let Some(index) = program.quartz_drivers.get(&builder) {
        return *index;
    }
    program.prototypes.push(builder.clone());
    let index = program.prototypes.len();
    program.quartz_drivers.insert(builder, index);
    index
}
