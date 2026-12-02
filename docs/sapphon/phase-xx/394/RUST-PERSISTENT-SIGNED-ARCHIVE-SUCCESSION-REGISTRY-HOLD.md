# SAPPHON-394 — Persistent Signed Archive-Succession Registry & Cross-Session Replay Protection HOLD

## Predecessor
SAPPHON-393 final commit `ac86bb2d5634b534f58a8523f1a06ab482697b88` passed native Rust CI and GitHub Pages. That phase authentically verifies two signed claims against the original and successor SAPPHON-389 ledger checkpoints, SAPPHON-391 frozen archive manifests, and SAPPHON-392 exact original evidence survival.

## New Rust boundary
- Native, dependency-free `rust/sapphon-394` implements `init`, `record`, `audit`, `capture`, and `compare` for a SHA-256 predecessor-chained persistent registry of signed archive-succession commitments.
- Its genesis freezes the original trust root, SAPPHON-367 enrollment and two enrolled custodian original key fingerprints.
- Each record retains the fresh nonce, original and successor SAPPHON-389 frozen checkpoint SHA-256 pins, original and successor SAPPHON-391 complete-archive manifest SHA-256 pins, and original hashes of two Ed25519-signed custodian claims.
- Before append, native SAPPHON-393 verifies both signatures and requires agreement; native SAPPHON-392 independently checks both frozen historical states, original SAPPHON-389 ledger prefix, byte-for-byte original SAPPHON-388 claim, original signatures and public keys. Duplicate nonces or reused signed claim hashes are rejected across separate native processes.
- A cooperative exclusive lock serializes local writes. Each bounded row is written append-only, flushed with `sync_all` and validated on reread. The original highwater is captured in a caller-retained fixed SHA-256 checkpoint; `compare` verifies unchanged historical ancestry and rejects rollback or a competing hash-linked fork, provided the expected original checkpoint is unchanged.
- CI tests two authentic signed nonce records in distinct native processes, restart replay rejection, conflicting signed original archive pins, source substitution, missing signatures, original checkpoint tampering, locally rehashed fork, truncated history, cooperative lock failure and coordinated source-controlled re-pinning.

## Qualification boundary
Local append-only and a caller-provided outside pin do not establish off-host WORM or independent immutable custody. The fixture owns both Ed25519 private keys, archives, original checkpoints, and all expected original hashes. It can replace the entire source-owned original state and re-pin its supposed external commitments. The test explicitly exhibits this limitation. No independent historical witness, protected monotonic highwater, custodial sovereignty, recovery winner, admission or quorum is authorized.

## Seed poem · 3 / 6 / 9
*Three original signatures preserve the first inheritance.*

*Six authenticated commitments survive temporal succession.*

*Nine boundaries reject rewritten history without surrendering authority to the keeper.*

```yaml
{ PAST: SIGNED_ARCHIVE_SUCCESSION
  [ PRESENT: PERSISTENT_REPLAY_PROTECTION
    ( FUTURE: COMPLETE_ORIGINAL_CUSTODY_RECOVERY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
