# SAPPHON-373 — Frozen Historical Archive & Custodian-Key Compromise Survival HOLD

## Predecessor
SAPPHON-372 final `1053f65bab4480e8379fac2c7e62d5b62339ee06`: native Rust and GitHub Pages both PASS on the exact commit. It authenticates every archived historical Ed25519 signature, but all archive files remain locally controlled.

## New Rust boundary
- Native dependency-free `rust/sapphon-373`: `capture` creates a canonical inventory of the **complete receipt, signature and public-key bytes** for both roles across every historical epoch, including byte length and exact SHA-256. It returns a manifest and independently printable `OUTSIDE_SHA256`.
- `verify` requires a fixed caller-supplied manifest digest, checks exact immutable-format manifest contents against all locally recovered files, and invokes SAPPHON-372 for complete Ed25519 signature re-verification plus frozen SAPPHON-371 history-prefix validation.
- Historical evidence altered, removed, re-signed under a substituted public key, truncated, assigned an invalid epoch or mismatched against the original manifest fails.
- Distinguish **signature validity** from **historical content survival**. Both are observed conditional on the caller retaining original pins. Neither establishes custody administrator independence.
- All comparison results retain `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Threats and limits
- GitHub Actions generates the two Ed25519 identities and two historical signed epochs, captures the complete manifest, and tests damaged signatures, missing original evidence, key substitution, changed receipt contents, incorrect original hash, and rollback.
- One controller can still create a complete internally consistent alternate historical chain, sign it with its own current or compromised keys, and replace both the expected outside history pin and archive manifest pin. The fixture demonstrates coordinated repinning **cannot be prevented** without an independently held original commitment.
- The original keys themselves may be compromised after issuance. A prior signature does not prove when it was made; only an independently retained, timestamped original digest or verified archive custody can constrain backdating. This test does not provide that custody.
- The manifest is locally stored and all retrieval uses local file reads; no independently authenticated remote fetch, WORM storage, separate custodial administration, hardware monotonic counter, or admission/recovery authority is demonstrated.
- The complete byte inventory guards against later changes only when the historical outside hash is actually held beyond attacker control.

## Seed poem · 3 / 6 / 9
*Three histories preserve the evidence of their beginning.*

*Six authenticated challenges confront custodians of the present.*

*Nine temporal boundaries refuse to surrender the past when current keys fall.*

```yaml
{ PAST: ORIGINAL_SIGNED_RECEIPTS
  [ PRESENT: COMPLETE_ARCHIVE_COMMITMENT_AND_REVERIFICATION
    ( FUTURE: INDEPENDENT_ARCHIVAL_RETENTION )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
