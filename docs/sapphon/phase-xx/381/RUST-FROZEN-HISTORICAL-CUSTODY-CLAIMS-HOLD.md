# SAPPHON-381 — Frozen Complete Historical Custody Claim Archive HOLD

## Inherited verified result
SAPPHON-380 final native Rust and GitHub Pages both passed on `ac0e29a1cf72a8449cf31a08e86c1f09aed2533b`. SAPPHON-380 re-verifies every historical signed SAPPHON-378 custodian claim from a source-owned local archive and fixed SAPPHON-379 ledger ancestry.

## Native Rust phase
- New dependency-free `rust/sapphon-381` supports `capture` and read-only `verify`.
- The frozen manifest enumerates the exact original bytes of each `000001.a.claim`, `000001.a.sig`, `000001.a.pub`, and their `b` counterparts for every challenge. Per-file size and SHA-256 are bound to a canonical manifest integrity digest and a printable caller-retained original outside SHA-256.
- `verify` requires the original caller-supplied archive pin to match **both** the recovered manifest bytes and every recovered claim/signature/public key, and invokes native SAPPHON-380 to verify all historical Ed25519 signatures and original SAPPHON-379 ledger checkpoint.
- Missing or altered historical claims, signatures, substituted public keys, truncated archive, malicious manifest rewrite, historical rollback and coherent rewritten source ancestry fail closed under an unchanged original pin.
- Native Rust regression and two-epoch Python adversarial qualification are run by GitHub Actions, retaining a source-owned JSON evidence artifact.

## Critical evidentiary boundary
All original trust roots, signing keys, historical archive, original checkpoint and expected outside pins are created/retained by one GitHub Actions fixture. The original historical pin is **caller supplied**, not evidence of independent remote retention. Cryptographic integrity and completeness are conditional on original pin control. A controller with signing keys and control of **all** expected original pins can still create a second internally consistent past.
No independently administered custody, WORM preservation, protected external monotonic highwater, tamper-proof issuance timestamp, distributed atomicity, admission, winner, quorum or recovery authority has been observed.

```yaml
{ PAST: COMPLETE_CUSTODY_CLAIMS
  [ PRESENT: ALL_SIGNATURES_REVERIFIED
    ( FUTURE: INDEPENDENT_ARCHIVE_RETENTION )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```

## Seed poem · 3 / 6 / 9
*Three custodians remember the original claim.*

*Six signed histories confront the rewritten present.*

*Nine temporal boundaries preserve evidence without granting authority to its keeper.*
