# ADR-0001: Project Primitives and Dependency Choices

- **Status**: Accepted
- **Date**: 2026-10-31
- **Deciders**: Bhavya Jain, AI Staff Engineer
- **Consulted**: Cryptographic standards (RFC 8439, RFC 8032, FIPS 203, FIPS 204, draft-connolly-cfrg-xwing-kem, RFC 9162)

---

## Context

TrustNotes requires cryptographic primitives covering classical public-key cryptography, post-quantum signatures and key encapsulation, symmetric authenticated encryption, password-based key derivation, and verifiable Merkle data structures. Section 7 of the Master Build Prompt marks several crate and standard selections as **VERIFY AT BUILD TIME**.

This ADR documents the verification of standards and crates as of Module M0 (October 2026).

---

## Decisions

### 1. Rust Stable Toolchain Version
- **Verification**: Verified via `rustc --version` and CI workflow `.github/workflows/ci.yml`.
- **Decision**: Use standard `stable` toolchain in CI via `dtolnay/rust-toolchain@stable` without hardcoding a host target triple, while pinning dependencies via `Cargo.lock`.
- **Rationale**: Keeps builds portable across Linux CI and Windows local toolchains while preserving deterministic dependency resolution.

### 2. Symmetric Content AEAD: XChaCha20-Poly1305
- **Verification**: Evaluated `chacha20poly1305` crate (RustCrypto).
- **Decision**: Adopt `chacha20poly1305 = "0.10"` with `XChaCha20Poly1305`.
- **Rationale**: 192-bit random nonces eliminate nonce collision risk across distributed, uncoordinated devices. Pure Rust, `#![forbid(unsafe_code)]` compatible, audited by Cure53 and NCC Group.

### 3. Classical & Post-Quantum Signatures
- **Verification**: `ed25519-dalek = "2.1"` and `ml-dsa = "0.0.3"` / RustCrypto implementation of FIPS 204.
- **Decision**: Adopt `ed25519-dalek` for classical and `ml-dsa` for post-quantum ML-DSA-65.
- **Hybrid Rule**: Mandatory `AND` rule: both signatures must verify. Neither alone is sufficient.

### 4. Key Encapsulation (KEM): X-Wing
- **Verification**: X-Wing (`draft-connolly-cfrg-xwing-kem`) combines ML-KEM-768 (FIPS 203) with X25519 using `SHAKE256` seed expansion and `SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`.
- **Decision**: Compose `ml-kem = "0.3"` + `x25519-dalek = "3.0"` + `sha3 = "0.12"` + `shake = "0.1"` inside `tn-crypto::kem`, verified against the IETF draft Appendix C test vectors, and seal enrollment payloads under `XChaCha20-Poly1305` (`LABEL_DEVICE_ENROLLMENT`).

### 5. Strict Deterministic CBOR Codec
- **Verification**: `ciborium` vs. `minicbor`.
- **Decision**: Use `ciborium` wrapped inside an internal strict decoder in `tn-types`.
- **Strict Decoders**: The wrapper enforces:
  - Rejection of non-canonical shortest integer encodings.
  - Rejection of duplicate map keys.
  - Rejection of indefinite-length strings or arrays.
  - Rejection of trailing extraneous bytes.

### 6. BIP-39 Wordlist Encoding
- **Verification**: `bip39 = "2.1"` crate.
- **Decision**: Use solely as a canonical 24-word presentation format for the 256-bit Recovery Key. No hierarchical deterministic (HD) wallet paths or cryptocurrency key derivations are used.

### 7. Password KDF: Argon2id
- **Verification**: `argon2 = "0.5"` crate (RustCrypto).
- **Decision**: Desktop default profile $m=256\text{ MiB}, t=3, p=1$. Floor profile $m=64\text{ MiB}, t=3, p=1$. CI test profile $m=16\text{ MiB}, t=1, p=1$.

---

## Consequences

- No external C/C++ crypto libraries (no OpenSSL, no libsodium, no SQLCipher).
- Pure Rust dependency graph satisfying `#![forbid(unsafe_code)]`.
- Defense-in-depth against future quantum computers via hybrid classical + post-quantum algorithms.
