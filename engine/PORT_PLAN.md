# Luaris Rust + full_moon cutover

## Decision

Luaris's obfuscation core is implemented in Rust on full_moon. The historical
Luaris Lua parser, compiler, transforms, CLI, RNG shims, and Wasmoon/native
runner are removed. Production has no old-engine fallback.

The TypeScript layer retains product orchestration that emits protocol data,
not Lua: plan construction, budgets, admission, cancellation, progress, and
HTTP integration. Every protected output stage moved behind the Rust boundary.

## Ownership

### Rust workspace

- **luaris-ast**: parse, print, mutation helpers, and scope analysis.
- **luaris-passes**: all core AST, VM, optimization, and runtime-security
  transforms plus seeded preset composition.
- **luaris-cli**: bounded versioned JSON stdin/stdout production protocol plus
  a developer preset CLI.
- **luaris-harness**: source-versus-output behavioral execution checks.

### TypeScript orchestration

The stable **core/** namespace owns public options, plan construction, seed
derivation, size-budget reporting, worker admission, cancellation, and progress.
It does not emit protected Lua/Luau.

**core/rust_config.ts** maps the complete ordered plan and every public option
to the Rust JSON protocol. **core/stages/rust_runtime.ts** invokes only the
validated release binary with shell execution disabled, bounded input/output,
bounded diagnostics, timeout and abort handling, and structured errors.

## Ported engine inventory

- AddVararg
- AntiExecutor
- AntiTamper
- ConstantArray
- ControlFlowFlatten
- GlobalProxy
- MethodProxy
- MixedBooleanArithmetic
- NumbersToExpressions
- OmitRegions and restore
- PeepholeOptimize pre and post phases
- ProxifyLocals
- SharedStringPool and string encryption
- SplitStrings
- Bytecode VM and protected statement-dispatch VM
- WrapInFunction
- Rename generators and final minification
- Source optimization and lifecycle macros
- Compatibility transforms and swizzled lookups
- Runtime attestation and build prologue
- Branding, bloat, anti-beautify, and decoy facade
- Payload packing and loader chains

The canonical ordering keeps omit extraction first, peephole pre-processing
before protection passes, peephole post-processing near the end, final
minification before omitted-region restoration, and restoration last.

## Cutover invariants

1. A missing, invalid, timed-out, or protocol-incompatible Rust binary fails
   the build closed.
2. Unknown settings, unsupported printer controls, and invalid pass order fail
   configuration before obfuscation.
3. The TypeScript option map accounts for every public leaf exactly once and
   owns no protected-Lua emitter.
4. Exact 64-bit seeds cross the JSON boundary as decimal strings.
5. Maximum builds are generated serially in heavy integration and sweep tests
   because each full_moon worker reserves a large parser stack.
6. The old Lua source and runner are not shipped in local or failover images.

## Release verification

Before production release:

1. Run Rust format, clippy, debug workspace tests, and release workspace tests.
2. Run TypeScript option, bridge, full-build, and security integration suites.
3. Run the serialized corpus strength sweep, including multiple seeds.
4. Run server tests, typecheck, build, and the locked-binary protocol probe.
5. Build the failover container and verify its non-root Rust runtime path.
6. Restart through FleetDeck, then verify replacement PID and local/public
   health report the new build.
7. Build and deploy the Pages project separately.
8. Treat connected Roblox executor verification as a distinct gate; HTTP,
   unit, and bare-Luau results do not prove executor behavior.

## Frozen legacy comparison

The final executable comparison before source removal covered 12 runnable
corpus programs. Rust passed 12/12; old Luaris completed 9 and returned three
engine errors. Average expansion was x157.6 for Rust and x166.6 for Luaris.
See **PARITY.md** for the post-cutover regression command.

## Retained legacy names

Some Luaris names remain intentionally because renaming them is a separate data
or external-service migration, not an engine fallback:

- the internal TypeScript **core/** namespace and established import paths;
- established **@luaris/** package names and browser storage keys;
- the Cloudflare Pages project name **core-obf**;
- the Cloudflare Worker/tunnel and Windows task names **luaris-api**,
  **Luaris-Server**, **Luaris-Tunnel**, and **Luaris-Watchdog**;
- the production SQLite filename **server/luaris.db**;
- public macro names, telemetry-plan compatibility, legacy presets, and
  historical changelog text;
- existing **LUARIS_*** application settings and operator/developer aliases.

New core code, protocol fields, logs, health status, and documentation use the
Luaris name.
