# SAPPHON-375 — Persistent Custody Challenge Ledger & Cross-Epoch Nonce Finality HOLD

## Predecessor verified
SAPPHON-374 final commit `4d9b4232fb75f95bb53e8af509b74e923877b64a` passed native Rust CI and GitHub Pages. It verifies two signed responses to a caller-issued nonce, but does not remember whether that nonce was consumed in an earlier process.

## Native Rust implementation
- Dependency-free `rust/sapphon-375`: `init`, `audit`, `record`, `capture`, `compare`.
- Frozen genesis binds the original root, SAPPHON-367 enrollment and both original custodian public-key fingerprints.
- Each new `record` must pass native SAPPHON-374, which authenticates two genuine Ed25519 responses, the frozen SAPPHON-373 archive and original SAPPHON-371 historical prefix.
- `record` refuses a previously recorded challenge, repeated signed-response bytes, invalid signature evidence, missing archived evidence, changed enrollment, and substituted keys. SHA-256 predecessor links retain one canonical record for each admitted comparison-only HOLD event.
- The registry refuses duplicates after **fresh process invocations**, not merely in one in-memory session. Cooperative file locking and sync provide one-machine fail-closed behavior, without establishing multi-host atomicity.
- `capture` emits a frozen prefix checkpoint and printable outside SHA-256. `compare` rejects coherent local forks and rollback when the original caller-held expected pin remains unchanged.

## Adversarial verification boundaries
- CI generates two distinct Ed25519 custodian key pairs and one full historical signed-archive epoch, then authenticates two different custody challenges against the same frozen original archive.
- The suite tests replay after invocation, historical highwater prefix across two sessions, conflicting valid signed claims, substituted keys, missing response/signature, changed original archive pin, truncated registry, local lock contention, rollback and coherent rewritten ancestry.
- Coordinated replacement of local registry and expected outside pin can still create an alternative self-consistent world. The fixture explicitly demonstrates the defect in source-owned custody.
- Historical ledger rows commit *hashes* of challenge responses, not all signed bytes. Original SAPPHON-373 archival Ed25519 claims are reverified on every new admission; this ledger's own old challenge-response signatures are not reverified during a hash-only `audit`.
- No external authenticator, remote signed custody retrieval, independent key operator, independently retained highwater, distributed atomicity or quorum authority has been established.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three custodians preserve the original question.*

*Six signed replies retain their place in time.*

*Nine temporal boundaries reject a repeated challenge without mistaking persistence for independent custody.*

```yaml
{ PAST: ORIGINAL_ARCHIVE_PINNED
  [ PRESENT: PERSISTENT_NONCE_REPLAY_REJECTION
    ( FUTURE: EXTERNAL_CHALLENGE_FINALITY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
