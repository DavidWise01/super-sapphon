# SAPPHON-346 — Persistent Attested Challenge Receipts & Cross-Session Replay HOLD

## Predecessor
SAPPHON-345 final `faf339f4d6693a64ed79eaab55f4a5abf604690e`: native Rust and Pages workflows SUCCESS. Its third-key attestation passes synthetic Ed25519 qualification while independent custody remains unverified.

## Rust implementation
- A new dependency-free binary `rust/sapphon-346` implements `init`, `audit` and `record` with a source-owned append-only custody-receipt journal.
- Each journal row binds monotonic sequence, strictly increasing epoch, single-use challenge, verified SAPPHON-345 attestation SHA-256, previous SHA-256 ancestry, the original frozen-C manifest hash, and immutable HOLD fields.
- `record <journal> <freeze64> <rust345> <16 arguments of the SAPPHON-345 verify command>` invokes the native SAPPHON-345 and SAPPHON-344 signature chain before appending. Rejects stale epochs, repeated challenges, mismatched outside digest, corrupted journal ancestry, changed freeze, invalid native attestation or lock collision. Every successful append performs file sync and post-write full-chain validation.
- Concurrent local callers are serialized with an exclusive create-new sibling lock. Power interruption may leave a truncated journal and fail closed; the lock may remain stranded after process termination.

## Qualification & custody boundary
- CI covers three sequential signed sessions, repeated challenge/epoch, corruption/truncation, wrong external digest, lock collision and a manually rolled-back but internally valid journal.
- **A local rolled-back journal remains locally valid.** Cryptographic ancestry alone does not establish protected historical highwater, atomic cross-system transactions or evidence custody beyond the controller.
- All witness and attestor private keys in CI remain locally generated and under a single test controller. The CLI is not connected to an independent recipient or authenticator. This phase does **not** claim independently delivered challenges, third-party receipt persistence, or physical custody separation.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three signed sessions retain their separate beginnings.*

*Six comparisons reject repeated challenges without rewriting ancestry.*

*Nine temporal boundaries preserve the HOLD until a custodian beyond the controller retains the highwater.*

```yaml
{ PAST: FROZEN_C_ATTESTED
  [ PRESENT: RECEIPT_JOURNAL_APPEND_ONLY
    ( FUTURE: EXTERNALLY_ANCHORED_HIGHWATER )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
