# Shared VM and engine independence

Validated release: v0.4.666, build 658. This document describes the September
20–21 rewrite; dated benchmark reports describe their own binaries, not this one.
Git backup, deployment and live verification are separate release steps.

## Execution model

One shared executor runs register instructions and native-case operations.
Functions have independent wire opcode maps, operand layouts, constants and
captures. Invocation frames, return tuples and instruction scratch space are
separate, including across recursion and coroutine suspension.

Instruction records are independently sealed at build time. Startup verifies
layout and context-bound integrity; normalization processes one transient row
at a time and immediately stores it as runtime shares. Every fetch validates
its slot-bound tag, rotates the retained shares and writes into that invocation's
scratch row. The complete normalized program is not retained as plaintext.
Existing dependent bootstrap stages, state witnesses, decoys, packet dispatch
and revocation checks remain active.

Expanded call tails, final varargs, table-constructor expansion and mixed return
lists compile into primitive tuple operations. Explicit tuple lengths preserve
nil holes. Simple lexical operands can use their existing register; expressions
with effects still preserve evaluation order. Host calls check revocation before
storing returned values, so teardown cannot be undone by a returning callback.

Generated codec kernels deliberately use a bulk sealed native-case instruction
per helper invocation. This avoids recursively interpreting each generated
arithmetic statement and allocating an extra closure around the helper body. Build-scoped
compiler provenance selects that backend; source comments cannot select it.
Kernels still pass through the shared executor and its configured integrity,
context and revocation gates. Customer code retains primitive lowering wherever
its semantics are supported; lexical constructs use protected native cases.

## Reworked layers

- Strings and constants use individually sealed records. Materialization checks
  and reseals a record; shared storage does not memoize plaintext. Loop literals
  can occupy an invocation-local variable. Global-name keys are hoisted within
  the local budget, while global values are looked up live.
- Custom string splitting uses keyed, checked fragment traversal instead of an
  inverse permutation over plaintext chunks. Retained fragment pools contain
  ciphertext and are checked again on subsequent reads. Explicit concatenation
  modes remain available under their existing compatibility options.
- Constant wrappers combine all supplied shares. Rotation is represented in
  addressing, rather than by an eager table rotation and whole-pool decoder.
- Proxied local tables are empty: closures hold each cell's value. Enumeration
  no longer reveals it as a raw field; nil, false and shared mutations survive.
- Numeric expressions use bounded exact significand/radix reconstruction.
  Wide Lua integer spellings retain the exact literal route. Arithmetic
  camouflage remains statically analyzable and is not a secrecy boundary.
- Control-flow runs use predecessor-bound successor records and consume edges
  before customer statements, instead of literal successor labels and
  table-identity predicates.
- Fixed parameters are rebound from an incoming tuple. Existing variadic
  functions retain their contract. The function wrapper uses a scoped factory.
  These are structural transformations, not independent secrecy boundaries.
- Invalid generated preludes, proxy expressions, bootstrap renaming and loader
  worker failures stop generation instead of silently returning weaker output.

The arithmetic representations are obfuscation controls, not cryptographic
secrecy against the executing host. That host can observe values the program
uses. A checksum test establishes rejection of tested corruption; it does not
establish resistance to every adversarially recomputed record.

## Validation

The working validation record and Prometheus comparison are in
[the independence review](../docs/engine-research/ENGINE_INDEPENDENCE_2026_09.md).
The suite covers exact numeric values and Lua integer subtypes, every byte and
partial string word, nil/false, aliases, metatables, nested calls, variable
argument/return lists, closures, coroutine interleaving, instruction corruption,
per-read resealing, bootstrap dependency and revocation during calls.

Run `cargo test --workspace --locked`; explicitly run the ignored dispatch
benchmark as well. Service tests exercise planner option mapping and the complete
native pipeline. Use `scripts/export-vm-benchmark-plan.ts` and
`scripts/benchmark-vm-hardening.py` for saved-binary comparisons. Large fixtures
need a separately exported plan for their size category. Record binary hashes,
result parity, output size, build time, runtime and process time; do not compare
debug build latency with release build latency. The September 21 optimized
[report](benchmarks/engine-independence-2026-09-21.json) records smaller small-case
outputs and faster tail calls, alongside extra checking costs in some hot loops
and increased build/size costs in the large-closure fixture. Performance depends
on the workload; the release is not universally faster or smaller.

## Delivery behavior

New builds receive the new engine. Standalone artifacts require rebuilding.
Eligible managed loaders follow the existing canary-gated evergreen rebuild
process and retain their previous output until a replacement succeeds. This
rewrite does not change telemetry, webhook delivery or loader URL contracts.
