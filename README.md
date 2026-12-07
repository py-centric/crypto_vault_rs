# crypto_vault_rs

Pure FOSS (`Apache-2.0 OR MIT`) polyglot POPIA/GDPR cryptography and blind-index library written in Rust with C-ABI FFI bindings for TypeScript (Bun), Python (`ctypes`), Dart/Flutter (`dart:ffi` + pure-Dart fallback), and Kotlin (JNA).

## Features

- **Multi-key Authenticated Envelope Encryption (`XChaCha20-Poly1305`)**: Versioned `key_id` rotation ring, 192-bit OS-CSPRNG nonces, automatic `zeroize` on drop for raw key material, and Additional Authenticated Data (AAD) tenant binding.
- **Argon2id Key Derivation**: `derive_key_from_passphrase` with OWASP-aligned defaults (`19456 KiB`, `t=2`, `p=1`) and explicit parameter overrides.
- **Deterministic Normalized Blind Indexing**: `hmac_sha256_blind_index(value, pepper)` trims, collapses internal Unicode whitespace, and lowercases PII before computing a 64-char hex HMAC-SHA256 digest (`[INV-PII-FERNET]` compatible).
- **Tamper-Evident Consent/Audit Receipts**: Domain-separated, length-prefixed SHA-256 receipt hashing with optional HMAC-SHA256 signatures and append-only hash-chain verification (POPIA Section 35 / GDPR Article 7 ready).
- **PII Masking**: Safe Unicode-aware masking (`mask_pii`) for emails, phone numbers, national IDs, payment cards, and generic strings.
- **Safety Guarantees**: `crates/crypto-vault-core` enforces `#![forbid(unsafe_code)]` and `#![deny(clippy::unwrap_used, clippy::expect_used)]`.

## Workspace Layout

- `crates/crypto-vault-core`: Pure-Rust cryptographic core (`#![forbid(unsafe_code)]`).
- `crates/crypto-vault-ffi`: C-ABI (`cdylib` + `staticlib`) bridge and `include/crypto_vault.h`.
- `bindings/ts`: TypeScript / Bun FFI package (`bun test`).
- `bindings/python`: Python `ctypes` package (`pytest`).
- `bindings/flutter`: Dart / Flutter `dart:ffi` package with pure-Dart fallback (`dart test`).
- `bindings/kotlin`: Kotlin JNA wrapper (`CryptoVault.kt`, `build.gradle.kts`).

## Quickstart

```bash
# Build and test Rust crates + native FFI library
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p crypto-vault-ffi

# Run polyglot binding tests
(cd bindings/ts && bun test)
(cd bindings/python && uv run --with pytest pytest)
(cd bindings/flutter && dart pub get && dart test)
```

## License

Dual-licensed under `Apache-2.0 OR MIT`. See `LICENSE-APACHE` and `LICENSE-MIT`.
