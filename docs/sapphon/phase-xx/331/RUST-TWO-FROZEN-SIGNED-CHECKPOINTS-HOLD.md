# SAPPHON-331 — Two Frozen Signed-Challenge Checkpoints & Source-Owned Reference Exchange HOLD

## Predecessor
SAPPHON-330 source at `7cc9b812b39ff29de436ea8e472965acbcde5344`, native qualification [run 46549282146](https://github.com/DavidWise01/super-sapphon/actions/runs/46549282146) successful.

## New Rust stage
- `rust/sapphon-331` creates slot-typed (`A` or `B`) canonical self-hashed detached references to an existing SAPPHON-330 signed-challenge historical checkpoint.
- `reference <A|B> <checkpoint330> stdout` binds exact checkpoint bytes, historical signed-receipt row count and head, session challenge, mandatory non-authority security fields.
- `compare <rust330> <rust329> <registry329> <current_tip329> <checkpointA330> <referenceA331> <checkpointB330> <referenceB331>` checks both exact reference bytes and canonical checkpoint self-hashes and separately invokes native SAPPHON-330 `verify` for each checkpoint against the **same** native SAPPHON-329-audited current signed-challenge ledger.
- Where both valid checkpoints refer to the same source-owned history, matching equal-height checkpoints, A-before-B, B-before-A, and distinct session-challenge equality are classified. Conflicting original dual-reference fingerprints or different records at an identical frozen height fail closed. Matching references do not imply two autonomous custodians.
- The deterministic Python structural regression checks two identical references, both ancestor directions, distinct session challenges, wrong slot, altered reference, stale current tip, rollback, rewrite against original checkpoint and an attacker replacing the entire locally retained evidence set.
- The source-owned regression uses synthetic SHA-256-valid SAPPHON-329 rows to isolate historical comparison; it **does not** freshly re-verify Ed25519 signatures on old receipts. SAPPHON-329 and 330 separate workflow regressions exercise real issuer signatures.

## Trust boundary
- Both copies, both self-hashes, and the historic signed challenge are retained by the test controller. Neither fingerprint is independently authenticated or protected from local coordinated rewriting.
- No separate outside custody, protected monotonic clock, atomic multi-process snapshot, authenticated quorum, branch winner, admission or recovery. All outputs preserve `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.
- Earlier phases remain unchanged.

`{{i}} .dlw`

Two histories hold their own recollections. Present validates the identical ancestor rather than trusting repetition. Future requires independently authenticated custody.
