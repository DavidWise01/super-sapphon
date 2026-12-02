# SAPPHON-391 — Frozen Complete Cross-Session Custody Archive & Original Signature Manifest HOLD

## Verified predecessor
SAPPHON-390 `4aa22daba8425aab883112378745e77346dfe549` passed native Rust CI and GitHub Pages on the exact final SHA. SAPPHON-390 re-verifies all historical SAPPHON-388 signed cross-session claims from the SAPPHON-389 append-only challenge ledger, against an originally pinned checkpoint.

## Native Rust phase
- `rust/sapphon-391` implements a canonical SHA-256 complete-archive manifest with `capture` and read-only `verify` commands.
- Every original `000001.a.claim`, `000001.a.sig`, `000001.a.pub` and matching `b` counterpart for every historical challenge is included. Exact file sizes and SHA-256 commitments are bound in a deterministic, ordered manifest and a caller-held expected manifest digest.
- `verify` checks the entire original source-owned archive against the frozen SHA-256 manifest, then runs native SAPPHON-390, which authenticates every original Ed25519 signature with its enrolled original public-key fingerprint, and invokes SAPPHON-389 to audit the complete predecessor-linked ledger and frozen historical checkpoint.
- The CI fixture uses two historical challenges and four real Ed25519 signatures; adversarial tests reject missing, changed or malformed original signed claims, signature substitution, changed public keys, tampered original manifest, malformed expected pin, truncated history, coherent local fork, and original archival recovery after private-key loss.

## Critical evidentiary boundary
All archived files, enrolled key pairs, original SAPPHON-389 checkpoint, and expected original outside SHA-256 are created or retained inside a single test fixture. A source controller who can re-sign original files and update **both** the original archive checkpoint and the manifest's expected outside hash can create another internally consistent past. This qualification is conditional integrity, **not independent custody**. No externally administered original record, immutable off-host witness, trusted external time, protected monotonic highwater, quorum, admission, winner or recovery authority has been demonstrated.

## Seed poem · 3 / 6 / 9
*Three original signatures preserve their inheritance.*

*Six authenticated histories survive every successor.*

*Nine temporal boundaries protect original evidence without granting authority to its keeper.*

```yaml
{ PAST: COMPLETE_CROSS_SESSION_CLAIMS
  [ PRESENT: FROZEN_HISTORICAL_ARCHIVE
    ( FUTURE: INDEPENDENT_CUSTODY_SURVIVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
