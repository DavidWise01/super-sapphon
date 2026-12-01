# SAPPHON-355 — Signed Custodian Witness Checkpoints & Contradictory History HOLD

## Predecessor
SAPPHON-354 final `fe7ba0ff798b519070c7aef13739d7f9d318044a`; native Rust CI and Pages both passed on the exact commit. Its fixed-outside-digest comparisons detect SAPPHON-353 continuity rollback conditionally upon independent retention of the expected hash.

## Implementation
- New dependency-free `rust/sapphon-355` native CLI authenticates a canonical Ed25519-signed custodian-delivery checkpoint against a separately caller-pinned public-key SHA-256.
- Signed fields bind custodian identity, nonce/challenge, historical session count, exact SAPPHON-354 anchor digest, original enrollment digest and immutable HOLD constitution. The verifier requires minimum expected highwater and native SAPPHON-354 historical prefix validation, including pinned enrollment.
- `verify` rejects missing custodian artifacts, wrong public keys or expected pins, corrupted Ed25519 signatures, wrong session challenge, stale delivered session highwater, substituted enrollment or checkpoint digest, and modified local history.
- `compare` recognizes contradictory *valid* signed custodian delivery statements sharing custodian identity, challenge and enrollment. Different session counts require separate ancestry reconciliation and fail closed.
- The CLI performs comparison-only verification and does not mutate protected storage, enroll keys with independent authorities, authorize recovery, or grant a quorum.

## Trust limitation
- GitHub Actions qualification uses an Ed25519 private key generated within the same CI process as the checkpoint and expected public-key digest. It is a cryptographic fixture, **not a live remote custodian**.
- A single controller retaining the signing key and trust pin can sign a replacement historical checkpoint consistent with rewritten local data. There is no true independent custodian retrieval, externally controlled monotonic highwater, independently protected enrollment root or proof of organizational separation.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the witness's original enrollment.*

*Six authenticated comparisons reject contradictory signed memories.*

*Nine temporal boundaries retain HOLD until custody survives outside its creator.*

```yaml
{ PAST: WITNESS_CONTINUITY_PINNED
  [ PRESENT: SIGNED_CUSTODIAN_CHECKPOINT
    ( FUTURE: AUTHENTICATED_EXTERNAL_RETRIEVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
