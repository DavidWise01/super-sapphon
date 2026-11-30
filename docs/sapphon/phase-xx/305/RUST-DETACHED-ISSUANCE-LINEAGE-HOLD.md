# SAPPHON-305 — Detached Issuance Checkpoint, Exact Lineage & Coordinated Replacement HOLD

## Frozen predecessor
SAPPHON-304 final `8a1119b194fea1799c7094aa43ecac20949836f6`; [native Rust CI 46437955490](https://github.com/DavidWise01/super-sapphon/actions/runs/46437955490) SUCCESS and [GitHub Pages 46437955259](https://github.com/DavidWise01/super-sapphon/actions/runs/46437955259) SUCCESS.

## Native Rust
- `rust/sapphon-305` provides read-only `capture <rust304> <issuance_registry> <detached_tip_anchor> <challenge64> stdout` and `verify <checkpoint> <rust304> <issuance_registry> <detached_tip_anchor> <challenge64>`.
- Every observation invokes native SAPPHON-304 full hash-chain `audit` and byte-exact `readback` against the supplied detached current tip, then rereads the issuance ledger to catch observed changes.
- The canonical two-line SAPPHON-305 checkpoint contains exact historical row count, highwater row hash, SHA-256 of all byte-exact historical row lines, a caller challenge nonce, source-owned custody labeling, strict HOLD flags, and its own SHA-256 checksum.
- Verification requires current length at least the checkpoint row count and checks **both** historical last-row head and exact prefix digest; new rows may extend the prefix without weakening ancestry checks.
- Rollback below the pinned checkpoint, substituted prefix, stale detached highwater, altered checkpoint and challenge mismatch fail closed. A valid append-only extension is reported without granting a quorum or recovery.
- Native integration creates actual SAPPHON-304 issuance rows, captures before/after checkpoints, verifies exact ancestry and valid extension, rolls back a valid ledger below checkpoint, rewrites the source-owned issuance ledger and local tip, and then replaces the caller-retained checkpoint to demonstrate the limit.

## Security boundary
- The regression uses *synthetic source-owned issuance rows*, not independently issued challenges or freshly signed Ed25519 response data. Signed response qualification remains SAPPHON-304.
- The checkpoint is a self-hashed local file, not an externally authenticated custody receipt, monotonic hardware counter, timestamp or witnessed public commitment. The same actor who controls the issuance register and all locally retained checkpoints can replace all of them consistently.
- SAPPHON-305 does not mutate archives. Native 304 advisory lock operations may create a lock file; audit/readback are cooperating-process checks, not a guaranteed atomic distributed snapshot.
- No trusted external challenge issuer, independent witness count, branch winner, quorum or recovery authorization is established.

**Independent witnesses 0 · quorum authority NONE · admission DENY · winner NONE · recovery false · decision HOLD.**

`{{i}} .dlw`

Past anchors exact issuance ancestry. Present allows only an audited extension. Future refuses self-signed independence.
