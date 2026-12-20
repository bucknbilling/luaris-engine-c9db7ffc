# Luaris TypeScript Orchestration

`core/` is the stable TypeScript planning and supervision boundary around the
complete Rust/full_moon engine. It emits no protected Lua/Luau. The historical
Luaris Lua obfuscator, TypeScript emitters, and Wasmoon/native runner have been
removed; there is no runtime fallback.

## Layout

- `pipeline.ts` plans complete native builds and size-budget retries.
- `seed.ts` generates fresh customer-build seeds and deterministic diagnostic seeds.
- `options.ts` owns the public option model and ordered protection plan.
- `rust_config.ts` maps every public engine option to the versioned CLI protocol.
- `stages/rust_runtime.ts` invokes the validated `luaris-cli` binary.

## Ownership boundary

`server/` is the HTTP, auth, and persistence layer.

All AST transforms and protected-output generation belong in
`engine/crates/luaris-passes/`. Request planning, option mapping, budgets,
admission, cancellation, and progress belong here rather than in `server/`.
