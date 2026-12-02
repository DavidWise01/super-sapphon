# SAPPHON-378 — Signed Historical Custody Commitment & Independence Admission Boundary HOLD

## Verified predecessor
SAPPHON-377 final `f721c5ead0c9392ed582532c3c7c91866684f26a`: native Rust CI and Pages both PASS. This phase inherits all historical signature re-verification through SAPPHON-377, SAPPHON-376 and the frozen SAPPHON-375 nonce ledger.

## New native boundary
- Dependency-free native Rust `rust/sapphon-378` verifies two canonical Ed25519-signed `SAPPHON378CUSTODY` claims.
- Both claims bind an exact fresh challenge, original trust root, SAPPHON-367 enrollment, original SAPPHON-375 checkpoint SHA-256, original SAPPHON-377 archived receipt manifest SHA-256, and exact record count.
- Signed claims require separate public-key fingerprints matching original enrolled custodian identities. Missing evidence, invalid signatures, contradictory signed claims, substituted keys, wrong challenge and wrong original outside hashes fail closed.
- Native SAPPHON-377 runs before success and rechecks entire archived history and original Ed25519 signatures. All affirmative outputs retain `decision=HOLD`, no authority.
- No network retrieval or externally enrolled custodian has been demonstrated. The signing keys, manifest and pinned hashes originate from one local fixture domain. Two cryptographic signatures do not imply two independent witnesses. Coordinated replacement of both original pins and all signing credentials remains possible.
- Claims about independent retention are deliberately forbidden in the canonical signed data; `retention=SOURCE_OWNED_UNVERIFIED`, `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD` and `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain their original witnesses.*

*Six challenges test the custodians of the past.*

*Nine temporal boundaries deny authority to any proof whose independence remains unobserved.*

```yaml
{ PAST: HISTORICAL_ARCHIVE_PINNED
  [ PRESENT: TWO_SIGNED_COMMITMENT_ASSERTIONS
    ( FUTURE: INDEPENDENT_CUSTODY_PROOF )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
