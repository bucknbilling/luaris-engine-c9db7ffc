# Luaris Rust cutover validation

The production core is Rust + full_moon. **core/pipeline.ts** remains the
stable TypeScript orchestration boundary, but it invokes only **luaris-cli**;
the old Luaris Lua engine and its Wasmoon/native build runner are deleted.

## Frozen pre-cutover comparison

The final verified old-versus-new sweep on 2026-08-24 is retained as historical
evidence:

| metric | old Luaris Lua | Rust/full_moon |
|---|---:|---:|
| runnable corpus behavior | 9 successful, 3 engine errors | 12/12 successful |
| average size expansion | x166.6 | x157.6 |
| VM detected | 9/12 | 12/12 |
| average clear-string leak | 0% | about 1% |

That comparison is intentionally frozen: the legacy source is gone, so current
regressions must be tested against source behavior and explicit security
invariants instead of quietly resurrecting a fallback engine.

## Current sweep

From the **luaris** directory:

    node parity-sweep.mjs max
    $env:LUARIS_SWEEP_SEEDS='7,31337,9001'
    node parity-sweep.mjs max

The sweep is serialized by design. Each CLI process uses a large full_moon
parser stack; concurrent Maximum workers can exhaust a release machine.

For every bare-Luau-runnable corpus script and seed, the sweep:

1. Runs the unobfuscated source and records stdout and exit status.
2. Runs the Rust preset through the real release CLI.
3. Runs the generated output and requires identical behavior.
4. Reports expansion ratio, clear-string leakage, and VM presence.
5. Exits nonzero on any behavioral difference, engine error, or empty corpus.

**LUARIS_CLI_PATH** can select a validated release binary.
**LUARIS_LUAU_BIN** selects the Luau runner. **LUARIS_LUAU_BIN** remains accepted
as a compatibility alias for existing developer machines; it is not an engine
fallback.

## Ownership after cutover

Rust owns all core AST/security transforms: rename, AddVararg, AntiExecutor,
AntiTamper, ConstantArray, ControlFlowFlatten, GlobalProxy, MethodProxy,
MixedBooleanArithmetic, NumbersToExpressions, OmitRegions,
PeepholeOptimize, ProxifyLocals, SharedStringPool, SplitStrings, the bytecode
VM, WrapInFunction, and final minification.

Rust also owns every protected output stage: macros, compatibility layers,
swizzled lookups, build prologue and watermarking, runtime attestation, bloat,
anti-beautify, payload packing, decoy facade, and loader chains. TypeScript owns
planning, option mapping, budgets, admission, cancellation, and progress only.

The corpus sweep complements, rather than replaces, Rust unit/integration
tests, TypeScript option-mapping tests, protocol failure tests, server tests,
Lua 5.1 portability checks, and connected Roblox executor validation.
