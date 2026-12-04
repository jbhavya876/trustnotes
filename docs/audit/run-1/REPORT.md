# TrustNotes Internal Security Self-Review (Run 1 — M0 Milestone)

**Prepared by**: Bhavya Jain (Author Self-Review)  
**Type**: Internal Self-Review, Run 1 (M0 baseline specification & scaffold check — not an independent audit)

---

## Summary

Initial M0 review of the TrustNotes specifications (`SPEC.md`, `CRYPTO.md`, `THREAT_MODEL.md`, `METADATA.md`, `SECURITY.md`, `PERF.md`, `TRACEABILITY.md`) and initial crate scaffolding (`m0-scaffold`).

---

## Reviewed Baseline Controls

1. **Memory Safety**: `#![forbid(unsafe_code)]` applied across workspace crates.
2. **Post-Quantum Hybrid Rule**: Ed25519 + ML-DSA-65 signatures require both verifications (`AND` rule).
3. **Domain Separation**: Versioned context labels (`tn/v1/*`) registered in `docs/CRYPTO.md`.
4. **Metadata Isolation**: Server database schema constrained to the tables/columns documented in `docs/METADATA.md`.
5. **Fail-Closed Verification**: Verifier interfaces return typed `TnError` variants (`Rollback`, `RootMismatch`, `Unavailable`) without silent fallback paths.
