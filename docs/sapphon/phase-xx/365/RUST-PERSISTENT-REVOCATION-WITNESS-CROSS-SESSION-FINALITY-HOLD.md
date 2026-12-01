# SAPPHON-365 — Persistent Revocation Witness Enrollment & Cross-Session Finality HOLD

## Verified predecessor
SAPPHON-364 final commit `8c1317a660bf7f63f918649879fd820b30903473`. Native Rust CI and GitHub Pages both **PASS** on the exact SHA. SAPPHON-364 validates two Ed25519-signed revocation checkpoint claims conditionally on caller-held historical pins.

## New native Rust bound
- `rust/sapphon-365`: dependency-free native Rust, `init`, `audit`, `record`, `capture`, and `compare`.
- Registry genesis freezes the original revocation root, enrollment SHA-256 and two distinct witness public-key fingerprints. The file is an append-only **format**, not protected storage.
- `record` requires a new challenge, two distinct immutable witness receipt hashes, **strictly increasing** historical revocation highwater, and SAPPHON-364 successful native Ed25519 verification over the exact historical SAPPHON-363 checkpoint. Every source-owned row binds predecessor SHA-256, original checkpoint digest, both receipt digests and immutable HOLD constitution.
- `capture` emits a canonical two-line historical checkpoint and printable `OUTSIDE_SHA256`. `compare` checks that a caller-held fixed pin identifies an unchanged historical prefix while permitting later sessions.
- Retired/wrong signing identities, missing or substituted signature evidence, contradictory valid signed claims, stale highwater, repeated challenges, broken chain, truncated files, simultaneous cooperating writers and rollback below a retained original checkpoint are rejected.

## Evidence limitation
- The fixture generates the witness keys and holds every source-owned file and expected outside pin. Two keys do **not** demonstrate two independent custodians or protected historical finality.
- Replacement of the local registry and expected checkpoint digest allows creation of an internally consistent alternate world. The adversarial test demonstrates rather than conceals this limitation.
- Historical SHA-256-linked rows retain signed receipt **digests**, not original signed bytes. `audit` does not re-run all historical Ed25519 signatures. Native SAPPHON-364 is required only at append.
- Local cooperative locks, sync and post-write checks do not establish durable external custody or atomic cross-host transactions. No independently retained historical highwater, signing-hardware separation, revocation completeness, admission, winner selection, or recovery authority is demonstrated.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain the original revocation.*

*Six signed comparisons reject a replayed succession.*

*Nine temporal boundaries preserve the oldest pin without mistaking a local record for independent finality.*

```yaml
{ PAST: ORIGINAL_REVOCATION_PINNED
  [ PRESENT: PERSISTENT_SIGNED_WITNESS_HISTORY
    ( FUTURE: EXTERNALLY_RETAINED_CROSS_SESSION_FINALITY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
