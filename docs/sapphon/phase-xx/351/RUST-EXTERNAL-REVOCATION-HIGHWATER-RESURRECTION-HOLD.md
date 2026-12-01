# SAPPHON-351 — Externally Pinned Revocation Highwater & Revoked Identity Resurrection HOLD

## Predecessor
SAPPHON-350 final `6a6347a2577cc66d6344594684e2571c5e55e18f`: after a disclosed initial compile failure, native Rust CI and GitHub Pages succeeded on the corrected exact final commit.

## Rust implementation
- New dependency-free binary `rust/sapphon-351` validates the full canonical SAPPHON-350 hash-linked registry and emits a fixed historical anchor binding original genesis custodian, frozen-C SHA-256, rotation count, historical active custodian and historical head.
- `capture <registry350>` outputs a canonical two-line receipt and a third line containing the complete receipt's SHA-256 for independently retained comparison.
- `verify <registry350> <anchor351> <outside_sha256> <historically_revoked_key_sha256>` demands a caller-supplied fixed original receipt digest, validates the complete current registry, compares the original pinned prefix, and requires the named custodian to have been revoked at the pinned highwater.
- Legitimate append-only successor rotations maintain the historical anchor. A complete rollback below the pinned rotation count, rewritten original prefix, resurrected revoked identity, altered local receipt, invalid external digest, damaged local record or truncated receipt fails closed.
- A later successor history beyond the pinned prefix is accepted for **comparison only**, not certification of its new signing authority. SAPPHON-349 signed-rotation authenticity is verified when appending via native SAPPHON-350, not independently re-executed from retained rows by this snapshot auditor.

## Custody boundary
- The expected digest is *caller-supplied*. The fixture does not demonstrate that it was delivered from an independent third party, physically separate key holder or protected monotonic counter.
- A controller able to replace the local registry, the local anchor and the supposed outside digest can still create a coherent alternate history. The registry's append-only format alone is not a protected external highwater or global revocation system.
- No independent witness, quorum, admission, winner election or recovery is authorized. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the first relinquished key.*

*Six comparisons refuse to mistake a rewritten lineage for enduring custody.*

*Nine temporal boundaries preserve every revocation against its fixed outside shadow.*

```yaml
{ PAST: CUMULATIVE_REVOCATION_FROZEN
  [ PRESENT: PINNED_REVOCATION_HIGHWATER
    ( FUTURE: INDEPENDENT_REVOCATION_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
