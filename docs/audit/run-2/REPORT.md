# TrustNotes Internal Security Self-Review (Run 2 — Release Candidate v0.1.0-rc1)

**Prepared by**: Bhavya Jain (Author Self-Review)  
**Type**: Internal Self-Review, Run 2 (automated test suite and author code review — **not an independent third-party audit**)  
**Target Milestone**: Module M7 (Release Candidate)

---

## 1. Scope & Limitations

This document records the second internal security self-review pass across the 14 crates in the TrustNotes Cargo workspace (`crates/`) and the protocol documentation (`docs/`).

**Important Boundaries**:
- **Not an external audit**: An independent third-party cryptographic and implementation audit has not yet been conducted.
- **Test coverage boundaries**: Passing tests verify behavior under the threat scenarios and KAT vectors encoded in the repository; real-world deployment also requires operational key management, TLS termination/transport hardening, and independent witness infrastructure.

---

## 2. Remediated Finding

### `SEC-M7-01`: Unbounded Array/Map Length Allocation in Canonical CBOR Parser
- **Severity**: High (`CWE-400`, `CWE-789`)
- **Affected Component**: `crates/tn-types/src/cbor.rs` (`decode_canonical` / `validate_strict_cbor`)
- **Issue**: Major types 4 (Array) and 5 (Map) previously pre-allocated `Vec::with_capacity(count)` directly from untrusted header counts, allowing a malformed payload with an enormous length prefix to trigger a Rust allocator capacity-overflow panic before signature verification.
- **Remediation**:
  - Enforced physical remaining-byte bounds checks (`count <= remaining` for arrays, `count <= remaining / 2` for maps).
  - Capped `seen_keys` pre-allocation at `count.min(1024)`.
  - Enforced `MAX_CBOR_DEPTH = 64` to bound nesting depth.
- **Regression Check**: `crates/tn-core/tests/m7_chaos.rs::test_m7_fuzz_smoke_cbor_canonical_garbage`.

See [`FINDINGS-DETAIL.md`](FINDINGS-DETAIL.md) for the full technical write-up.

---

## 3. In-Scope Crates & Automated Verification Coverage

The workspace spans 14 crates enforcing `#![forbid(unsafe_code)]`:
- `tn-types`, `tn-crypto`, `tn-oplog`, `tn-merkle`, `tn-tlog`, `tn-proto`, `tn-core`, `tn-server`, `tn-witness`, `tn-monitor`, `tn-desktop`, `tn-cli`, `tn-adversary`, `tn-release`.

Automated coverage currently spans:
1. **Cryptographic Vectors (`tn-crypto`)**: RFC 8032 (Ed25519), RFC 5869 (HKDF-SHA-256), XChaCha20-Poly1305 (`draft-arciszewski-xchacha-03`), RFC 9106 (Argon2id), FIPS 204 (ML-DSA-65), and IETF `draft-connolly-cfrg-xwing-kem` Appendix C vector for X-Wing (ML-KEM-768 + X25519).
2. **Adversarial & Chaos Harnesses (`tn-adversary`, `tn-core/tests/m7_chaos.rs`)**: Simulated server attacks covering scenarios S1–S17, SQLite corruption, $\pm 60\text{s}$ clock skew limits, and malformed CBOR fuzz smoke inputs.
3. **Formal Model (`docs/formal/epoch_witness.tla`)**: TLA+ specification of rollback freedom, quorum intersection, and non-equivocation invariants.
4. **Runnable Binaries**: `tn-cli` (`tn`), `tn-desktop`, `tn-server`, `tn-witness`, `tn-monitor`, `tn-adversary`, and `tn-release`.

---

## 4. Claims Traceability (C1–C10 — Internal Test Mapping)

| Claim | Invariant | Verification Coverage |
| :--- | :--- | :--- |
| **C1** | Server Zero-Knowledge | Note contents encrypted with XChaCha20-Poly1305; SQLite canary tests inspect on-disk storage. |
| **C2** | Post-Compromise & Metadata | Key rotation re-wraps note keys (`m5_acceptance.rs`); `schema_audit` checks SQLite tables/columns against `docs/METADATA.md`. |
| **C3** | History Integrity | Op signatures, lane sequence checks, and `tn-adversary` scenarios S1–S6. |
| **C4** | No Split View | $k$-of-$n$ witness cosigning and equivocation detection in `tn-witness` / `tn-monitor`. |
| **C5** | Accountable Promises | Signed receipts with merge deadlines and `.tnevidence` bundle verification. |
| **C6** | Time Evidence | OpenTimestamps proof verification (`tn-tlog::ots`, `tn-monitor verify-ots`). |
| **C7** | Release Integrity | `tn-release` multi-builder attestation checks and release log inclusion proofs. |
| **C8** | Post-Quantum Hybrid | X-Wing (`draft-connolly-cfrg-xwing-kem`: ML-KEM-768 + X25519) and Ed25519 + ML-DSA-65 AND signatures. |
| **C9** | Operator-Independent Recovery | BIP-39 24-word recovery drill restoring vault state after wipe. |
| **C10**| Verifiable Notebook | Offline `.tnevidence` bundle audit (`tn-monitor audit`) and desktop verification panel. |
