# luaris — Rust + full_moon Luau obfuscator

Clean-slate Rust port of the luaris.xyz obfuscation engine, built on
[`full_moon`](https://crates.io/crates/full_moon) (lossless Luau CST). It
replaces the old Luaris Lua engine and every TypeScript protected-Lua emitter.
TypeScript retains only planning and process supervision. Pass behavior is
checked by unit tests and differential harnesses that execute source and
protected output under Luau.

The shared interpreter, sealed-constant design and measured tradeoffs are
documented in [VM_HARDENING.md](./VM_HARDENING.md).

## Use

```sh
cargo build --release            # produces target/release/luaris
luaris --seed 12345 script.lua > out.lua
cat script.lua | luaris -s 42 > out.lua      # stdin mode
```

The direct CLI runs the engine's one owned chain, complete Maximum protection.
There are no named presets: product builds send their exact step list over
`--json-stdio`. Output is deterministic for a fixed `(seed, source)` and
polymorphic across seeds.

### Node server integration (cutover)

Production uses `luaris --json-stdio` through `core/stages/rust_runtime.ts`.
The ordered pass plan, exact unsigned 64-bit seed, and source are sent in one
bounded JSON request on stdin. The bridge uses an absolute binary path,
`shell: false`, constant arguments, a sanitized environment, hard time and I/O
limits, and structured source-free errors. Do not invoke the direct file CLI from a
request handler or copy child stderr into application logs.

The bridge admits workers through one process-wide FIFO before spawning them.
It defaults to one active Rust child and eight queued requests; aborted waiters
are removed and overflow fails closed with `queue_full`. Operators may set
`LUARIS_CLI_MAX_CONCURRENCY` from 1 to 2 and `LUARIS_CLI_MAX_QUEUE` from 0 to
32. A source of at least `LUARIS_CLI_EXCLUSIVE_SOURCE_BYTES` (default 256 KiB)
holds every worker slot and runs alone, because a 20k-line build peaks near
4 GiB. Later requests wait behind it in order. Invalid values are rejected
instead of clamped. Limits are read on the first build and require a server
restart to change.

`core/pipeline.ts` builds protocol data and invokes one native full-build
request. Macro expansion, compatibility transforms, runtime attestation,
prologue generation, branding, packing, bloat, decoys, and loader chains run in
Rust. The complete public option ownership table lives in
`core/rust_config.ts`; unknown or unsupported settings are rejected instead
of silently ignored.

`npm --prefix server run build:luaris` validates a matching release binary and
skips compilation when its source fingerprint matches. Otherwise it builds with
the already-installed Cargo toolchain using `--locked --release`; it never
installs a toolchain. Container builds use the pinned Rust builder stage in
`Dockerfile.failover` and copy only the release binary into the runtime image.

## Native ownership

The Rust workspace owns:

- scope and call transforms: rename, AddVararg, GlobalProxy, MethodProxy,
  ProxifyLocals, and WrapInFunction;
- literal protection: function-scoped SharedStringPool domains with independently
  sealed, checked and resealed records, authenticated custom SplitStrings, ConstantArray,
  NumbersToExpressions, and MixedBooleanArithmetic;
- control protection: keyed successor routing, a shared VM with per-function
  instruction/field permutation, per-read instruction resealing and authenticated
  decoys; native-case operations preserve lexical constructs and run owned codecs;
- optimizer/lifecycle passes: paired OmitRegions, PeepholeOptimize pre/post,
  final minification, and omitted-region restoration;
- runtime security: AntiTamper, AntiExecutor, and weakly tracked live-state
  zeroization when an inspection signal revokes execution.
- source and shell stages: optimization, macros, compatibility layers,
  swizzled lookups, runtime attestation, build metadata, branding, bloat,
  anti-beautify, payload packing, decoy facades, and loader chains.

TypeScript owns request planning, option mapping, size-budget reporting, worker
admission, cancellation, progress, and HTTP product behavior. It emits no
protected Lua/Luau.

## Layout

- `crates/luaris-ast` — parse/print/Transform substrate over full_moon.
- `crates/luaris-passes` — the passes, the Maximum chain and the scope resolver.
- `crates/luaris-cli` — the `luaris` binary (this is what the server calls).
- `crates/luaris-harness` — differential verifier (`cargo run -p luaris-harness --bin diff --release`).
- `spike/` — full_moon lossless round-trip guard + the test corpus.

## Test

```sh
cargo test                                              # unit tests
cargo run -p luaris-harness --bin diff --release -- max # behavioral verify
```

See `PORT_PLAN.md` for the historical port plan and parity decisions.
See `VM_HARDENING.md` for the current execution model and validation limits.
