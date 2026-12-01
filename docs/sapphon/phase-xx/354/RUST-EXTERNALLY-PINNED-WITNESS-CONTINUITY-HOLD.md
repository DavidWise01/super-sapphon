# SAPPHON-354 — Externally Pinned Witness Continuity & Enrollment Rollback Detection HOLD

## Predecessor
SAPPHON-353 final `150a3551701198738595719062b087732f1e2c64` passed native Rust CI and GitHub Pages on its exact commit. It qualifies authority-signed witness enrollment and cross-session signed receipts but retains its continuity ledger in source-owned mutable local storage.

## Native Rust scope
- A new dependency-free `rust/sapphon-354` CLI validates the complete canonical SAPPHON-353 historical ledger and provides `capture` and `verify`.
- The captured two-line immutable-format anchor binds the exact SHA-256 chain head at a session index, original frozen-C digest, genesis custodian, authority key identity, witness key identity, enrollment digest, and the historical rotation highwater.
- `capture <ledger353>` emits the anchor and a separate third line `OUTSIDE_SHA256|...` for retention outside the local ledger. `verify <ledger353> <anchor354> <outside_sha256> <enrollment_sha256>` requires the original independently *supplied* digest and enrollment pin before comparing the frozen historical prefix.
- A locally valid rollback below that highwater, a rewritten historical prefix, changed enrollment key or digest, damaged anchor, corrupted hash ancestry and stale/repeated sessions are rejected. Legitimate append-only extension preserves the pinned prefix.
- The implementation checks the SAPPHON-353 canonical ledger fields and SHA-256 chain. It does **not** independently reverify the original Ed25519 enrollment signature or each SAPPHON-351 source receipt; those checks occur during SAPPHON-353 recording, which this phase assumes was correctly performed.

## Qualification boundary
- The CI fixture uses a single process to make both local evidence and the supposed outside digest. The output is a **conditional fixed-pin comparison**, not proof of independently retained custody.
- If an adversary controls the continuity ledger, local anchor and caller-supplied outside hash, the verifier can accept an entirely new locally consistent history. Likewise, it cannot prove the integrity of a ledger that was already falsified before the original snapshot.
- Snapshot checks do not provide atomic cross-file transactions, hardware monotonic storage, authenticated remote transport or independent witness enrollment.
- No quorum, independent witness, admission, winner or recovery authority is granted: `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the original witness enrollment.*

*Six comparisons expose a past replaced behind the same local door.*

*Nine temporal boundaries require an outside custodian before recalling authority.*

```yaml
{ PAST: WITNESS_ENROLLMENT_FROZEN
  [ PRESENT: CONTINUITY_HIGHWATER_PINNED
    ( FUTURE: AUTHENTICATED_OUTSIDE_ENROLLMENT_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
