# SAPPHON-265 — Signed Graph Snapshot Rollback, Edge Loss & Conflict Conservation HOLD

## Verified predecessor
SAPPHON-264 final [Actions 46277330273](https://github.com/DavidWise01/super-sapphon/actions/runs/46277330273) and [Pages 46277329874](https://github.com/DavidWise01/super-sapphon/actions/runs/46277329874) both completed SUCCESS at commit `2b321390c292ee8ec466b90b905b6e12688ad905`.

## Implementation
- `tools/sapphon_265_graph_snapshot_rollback.py`: verifies a **caller-supplied**, locally signed Ed25519 DAG highwater checkpoint using a caller-supplied key fingerprint pin and challenge nonce. The signed payload binds the full canonical graph digest, complete sorted qualified edge list, historical signed-conflict digest and count, signed receipt inventory digest, both full synthetic fork-body byte digests, and claimed checkpoint epoch.
- Composes the full SAPPHON-264 eight-edge multi-parent ancestry assessment. Reconstructs both fork histories through exact SHA-256 pinned source-owned remote HTTPS readback, with both complete conflicting terminal histories preserved.
- Compares a **completely restored older local snapshot** with the supplied later source-owned signed checkpoint: deleted E → G and F → G edges, erased historical signed A equivocation, missing G signed receipt, restored fork cache and old sequence/epoch.
- Identifies every missing historical graph edge and signed receipt, historical conflict erasure, unexpected restored edges, fork replacement, signer pin mismatch, invalid signature and stale or non-advancing claimed checkpoint. A valid source-owned signed highwater demonstrates rollback **only relative to the later provided evidence**. It cannot exclude both local snapshot and signed checkpoint being rolled back together by the same administrator.
- `tools/test_sapphon_265_graph_snapshot_rollback.py`: 16 adversarial signed snapshot, hash binding, rollback and both-fork conservation regressions.
- `.github/workflows/sapphon-265-graph-rollback.yml`: hosted tests and synthetic full-graph checkpoint with real source-owned fork-body HTTPS readbacks. Archives the retained signed checkpoint, restored state, observed complete fork identities and HOLD output for 30 days.

## Trust boundary
The checkpoint's signing key, trust pin, nonce, graph state, and retention epoch are **source-owned synthetic fixtures**. They do not establish an independent custodian, separately durable hardware-backed highwater, actual outside-controlled proof, authenticated UTC, independent key enrollment, or physical restart evidence. A source-owned signed reference cannot prove integrity against an adversary able to restore it and the local state together.

The two full SAPPHON-241 source-owned synthetic fork histories must both be retained. They are not independent custodial copies of the original fully signed SAPPHON-230 histories. No destructive reconciliation, fork winner or recovery is authorized.

**Independently authenticated witnesses = 0; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-264 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-265 signed checkpoint and 16 tests | COMMITTED |
| Hosted full source-owned ancestry/fork readbacks | CONFIGURED; EXECUTION RESULT TO VERIFY |
| Snapshot edge/receipt/conflict rollback exposure | IMPLEMENTED |
| Independent external monotonic highwater | NOT ESTABLISHED |
| Three independently provisioned witnesses | 0 |
| Recovery, fork resolution, lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes every graph edge and signed contradiction. Present checks the restored snapshot against later retained bytes. Future reserves. No source-owned signature becomes independent custody.**
