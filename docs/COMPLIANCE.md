# TrustNotes Security Compliance & Control Mapping (Self-Assessed)
**Reference Standards**: OWASP Application Security Verification Standard (ASVS) 4.0 (Level 2) & CWE Top 25  
**Target**: TrustNotes Workspace (Release Candidate v0.1.0-rc1)  
**Assessment Type**: Author Self-Assessment (not a third-party certification or external audit)

---

## 1. Overview

This document maps TrustNotes' implemented controls and automated test coverage against OWASP ASVS 4.0 Level 2 controls, CWE categories, and referenced cryptographic specifications (FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, `draft-connolly-cfrg-xwing-kem`, RFC 8439 / XChaCha20-Poly1305, RFC 9162).

---

## 2. OWASP ASVS 4.0 Level 2 Control Mapping

| ASVS ID | Requirement Description | Implementation Status | Implementation Reference | Verification / Test |
| :--- | :--- | :--- | :--- | :--- |
| **V1.1** | Secure Software Development Lifecycle | **Implemented**: Multi-milestone gate protocol (M0–M7), `#![forbid(unsafe_code)]`, `clippy -- -D warnings`. | `AGENTS.md`, `.github/workflows/ci.yml` | CI workflow checks |
| **V2.1** | Password & Passphrase Security | **Implemented**: Argon2id ($m=256\text{ MiB}$ release / $64\text{ MiB}$ debug, $t=3, p=1$) with 16-byte CSPRNG salt; BIP-39 24-word recovery phrases. | `crates/tn-crypto/src/kdf.rs`, `recovery.rs` | `tn-crypto` tests |
| **V2.8** | Cryptographic Authenticator Lifecycle | **Implemented**: Ed25519 + ML-DSA-65 hybrid device signing keys with rotation ($RK \to RK'$). | `crates/tn-crypto/src/signature.rs`, `crates/tn-core/src/vault.rs` | `m5_acceptance.rs:test_m5_full_key_rotation_roundtrip` |
| **V3.2** | Session / Request Authentication | **Implemented**: Per-request asymmetric authentication (`X-TN-*`) binding method, path, body SHA-256, 16-byte nonce, and 60s max clock skew. | `crates/tn-proto/src/lib.rs` | `m7_chaos.rs:test_m7_chaos_clock_skew_enforcement` |
| **V4.1** | Access Control & Key Separation | **Implemented**: Typed key hierarchy (`RecoveryKey` $\to$ `AccountRoot` $\to$ `VaultKey` $\to$ `NoteKey` $\to$ Attachment Key). | `docs/CRYPTO.md`, `crates/tn-crypto/` | `crates/tn-core/tests/` |
| **V5.1** | Input Validation & Deserialization | **Implemented**: Canonical CBOR with nesting depth limit ($\le 64$), byte-bounded array/map allocation, duplicate key rejection. | `crates/tn-types/src/cbor.rs` | `m7_chaos.rs:test_m7_fuzz_smoke_cbor_canonical_garbage` |
| **V6.2** | Cryptographic Algorithms | **Implemented**: X-Wing KEM (`draft-connolly-cfrg-xwing-kem`: ML-KEM-768 + X25519), Hybrid Signatures (Ed25519 + ML-DSA-65), XChaCha20-Poly1305 AEAD. | `crates/tn-crypto/` | IETF X-Wing Appendix C vector, FIPS 204 ML-DSA-65 KAT, RFC KATs |
| **V7.1** | Error Handling & Logging | **Implemented**: Typed fail-closed `TnError` propagation; canary tests check against plaintext leaks on disk. | `crates/tn-types/src/lib.rs` | `m7_chaos.rs:test_m7_chaos_sqlite_disk_corruption_fail_closed` |
| **V8.3** | Sensitive Data Protection at Rest | **Implemented**: Per-column AEAD encryption under `LocalStorageKey`. | `crates/tn-core/src/storage.rs` | `m1_acceptance.rs:test_m1_sqlite_canary_leak_protection` |
| **V9.1** | Communication Security | **Implemented**: Loopback IPC guarded by 256-bit bearer token and `0600` POSIX file mode. Remote TLS handled at deployment/reverse-proxy boundary. | `crates/tn-core/src/ipc.rs` | `m5_acceptance.rs:test_m5_ipc_daemon_dispatch_and_auth` |
| **V14.1**| Build & Dependency Integrity | **Implemented**: Locked dependencies (`Cargo.lock`), CycloneDX SBOM, release log attestation tooling (`tn-release`). | `crates/tn-release/`, `docs/sbom.json` | `m7_acceptance.rs` |

---

## 3. CWE Top 25 Mitigation Mapping

| CWE ID | Weakness Name | Architectural Mitigation | Self-Assessment |
| :--- | :--- | :--- | :--- |
| **CWE-787** | Out-of-bounds Write | `#![forbid(unsafe_code)]` enforced on first-party workspace crates. | **Mitigated (Rust + forbid unsafe)** |
| **CWE-79** | Cross-Site Scripting (XSS) | Strict loopback CSP header (`default-src 'self'; script-src 'self'; object-src 'none'`); DOM `textContent` rendering. | **Mitigated (CSP + escaping)** |
| **CWE-89** | SQL Injection | Parameterized `rusqlite` queries (`params![...]`) across database layer. | **Mitigated (parameterized SQL)** |
| **CWE-416** | Use After Free | Safe Rust ownership/borrow-checker guarantees. | **Mitigated (Rust + forbid unsafe)** |
| **CWE-352** | Cross-Site Request Forgery | Authenticated sync endpoints require `X-TN-*` hybrid signature and single-use nonce. | **Mitigated (signed requests)** |
| **CWE-22** | Path Traversal | Desktop server serves embedded `include_str!` assets rather than arbitrary filesystem paths. | **Mitigated (embedded assets)** |
| **CWE-287** | Improper Authentication | Ed25519 + ML-DSA-65 `AND` request signing with replay protection and 60s skew window. | **Tested** |
| **CWE-798** | Hard-coded Credentials | Ephemeral/vault keys generated via OS CSPRNG (`getrandom`) or Argon2id/HKDF. (In-memory test helpers use deterministic test seeds only inside test constructors.) | **Tested** |
| **CWE-306** | Missing Authentication | IPC daemon commands require 256-bit bearer token; key rotation requires dual cross-signatures. | **Tested** |
| **CWE-862** | Missing Authorization | AI invocation requires explicit `AiConsentToken` bound to note ID; AI egress disabled by default. | **Tested** |
| **CWE-918** | Server-Side Request Forgery | AI egress validator blocks non-loopback destinations. | **Tested** |
