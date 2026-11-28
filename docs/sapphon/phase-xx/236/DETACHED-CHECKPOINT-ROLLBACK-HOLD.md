# SAPPHON-236 — Detached Checkpoint, Whole-Ledger Rollback and Fork Detection HOLD

## Predecessor verified
SAPPHON-235 hosted Actions [46178469123](https://github.com/DavidWise01/super-sapphon/actions/runs/46178469123) and [GitHub Pages 46178469125](https://github.com/DavidWise01/super-sapphon/actions/runs/46178469125) completed SUCCESS at commit `37ff1213fdcc39bc7f00840dbea7d51393ee0683`. Neither proves independent custody.

## SAPPHON-236 design
- `tools/sapphon_236_detached_checkpoint.py` verifies a separately supplied Ed25519-signed checkpoint over custodian ID, checkpoint sequence, local journal length, final row digest, prior checkpoint digest and a retention label.
- Compares a fully audited SAPPHON-235 local journal with the checkpoint. Classification: exact byte-linked checkpoint match, whole-ledger rollback/erasure, valid divergent fork, unanchored extension, empty prefix or invalid local history.
- Supports optional public-key hash pin and previous signed checkpoint ancestry to detect local checkpoint counter rewind, prior checkpoint mismatch and declared ledger shrinkage.
- `tools/test_sapphon_236_detached_checkpoint.py` defines 16 adversarial cases. The dedicated Actions workflow archives three synthetic checkpoint comparisons: rollback, fork and match.
- A signed checkpoint and caller-supplied public-key pin verify *local cryptographic claims*. They do not prove independent key provisioning, external retention, durability across a machine restart or independent highwater authority.
- All preserved histories remain available for observation. No winner is elected, no lock is cleared, and no recovery is authorized.

## Authority boundary
Even a valid signature cannot prevent rollback of both the local journal and the supplied checkpoint. Authentic external custody requires an independently administered, durable, monotonic checkpoint retrievable after a machine restart, with authenticated custodian key provisioning outside the source owner's unilateral control. A signature generated inside the GitHub Actions qualification job remains source-owned.

## Status
| Gate | State |
|---|---|
| SAPPHON-235 final hosted regressions | VERIFIED SUCCESS |
| SAPPHON-235 GitHub Pages | VERIFIED SUCCESS |
| SAPPHON-236 comparison source | COMMITTED |
| 16 synthetic rollback/fork regressions | AUTHORED; CI RESULT TO VERIFY |
| Actual independent checkpoint readback | UNVERIFIED |
| Independently authenticated witnesses | 0 |
| Global monotonic anti-rollback | HOLD |
| Authenticated UTC | HOLD |
| Recovery authorization / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes; present compares; future reserves. Local rollback detection does not create external authority.**
