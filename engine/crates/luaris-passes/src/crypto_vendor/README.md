# Vendored verification kernels

Source: https://github.com/daily3014/rbx-cryptography
Pinned commit: 6147c4702726ab59c4b31ed9304dbe8bb843f05f (legacy).
License: MIT; see LICENSE.md, which must accompany distributions.

Ed25519 verification dependencies, ChaCha20 blocks and Poly1305 are included. Module imports resolve to
Rust-bundled lexical locals. Signing, random generation, X25519, and batch
verification are excluded. Verify.luau is the extracted single-message verifier.
Luaris adds transport framing and authenticates payloads before compilation.
Upstream claims are not independent audit evidence. Synthetic vectors and
negative interoperability tests are maintained in Luaris.

poly1305.lua retains upstream ProcessMessage arithmetic and rounding order;
parameter annotations are removed and scalar compound assignments expanded for
Lua 5.1 parsing. Validation belongs to the containing authenticated decoder.
The portable integer-limb implementation remains the fallback. The native
compiler keeps the MIT notice outside packing/minification on encryption builds.
chacha20.lua retains upstream's unrolled ProcessBlock with numeric/buffer type
annotations removed and adds a fixed RFC 8439 32-byte-key/12-byte-nonce adapter.
Rounds remain fixed at 20; no reduced-round modes are exposed.

Edwards25519.luau omits the eager affine base-point table initialization and
implements MulG with the existing variable-base Mul routine. Verification uses
public inputs only. This trades a small per-verification cost for substantially
lower cold initialization time and memory; Node interoperability covers varied
keys and message/block boundaries. Signing is never exposed by this bundle.
