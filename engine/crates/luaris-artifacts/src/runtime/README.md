# Client runtime provenance

crypto.js is an emitted runtime template, never a Node adapter or engine executable.

Pinned MIT inputs: @noble/ciphers@2.4.0 and @noble/hashes@2.4.0. Full licenses accompany this file. Template SHA-256: 4542c5ae801f6372b73ec62396c94f011213b44a4c390a23bc6638a6e33853a1.

The entry exports chacha20poly1305 from @noble/ciphers/chacha.js and sha256 from @noble/hashes/sha2.js. Bundle with the repository's locked esbuild using --bundle --minify --format=iife --global-name=CRYPTO_TEMPLATE --platform=browser --target=es2020 --legal-comments=inline.

Rust replaces the global template identifier and includes both MIT notices. Source fixtures cross-check RustCrypto encryption against this runtime, including lone surrogates, CommonJS/ESM/TypeScript, file corruption and modified helpers after recalculating the outer seal.

NPM integrity:

- ciphers: sha512-AnjFn0Jv92laAkvMrghlFZq4qQCIN/4DxFV/eooqtC2YTjB7kBeLMS2T9KJX4Dn+ZVXLOwK0lSgqDtx9gvxtiw==
- hashes: sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==
