# SAPPHON-262 — Multi-parent Rotation Re-merge, Fork Conservation & Ancestry HOLD

## Verified predecessor
SAPPHON-261 final hosted [Actions 46273019506](https://github.com/DavidWise01/super-sapphon/actions/runs/46273019506) and [Pages 46273019298](https://github.com/DavidWise01/super-sapphon/actions/runs/46273019298) both completed SUCCESS at `e372d6aa327b8661befe860f300397d4d9d037e7`.

## Implementation
- `tools/sapphon_262_multiparent_merge.py` extends SAPPHON-259's Ed25519 dual-signature rotation validator to maintain a multi-parent DAG rather than a last-writer-wins identity map. A has already signed two contradictory receipts at equal checkpoint height; B and C are separately signed competing successors of A. Both B and C then sign a distinct, canonical rotation declaration into the same proposed successor D, and D co-signs each declaration.
- The new auditor retains **all** rotation declarations and complete signer-enrolled source-owned receipts, requires `qualified_parent_multimap[D]` to contain exactly B and C, walks ancestry over both paths, rejects a cycle or missing/replayed/forged parent edge, and conservatively retains the original signed contradiction under A.
- The original contradiction is inherited as evidence under B, C and D. Competing predecessor states are not merged into one clean authorized state. Both complete synthetic SAPPHON-241 competing fork histories are observed over HTTPS and retained at every stage.
- `tools/test_sapphon_262_multiparent_merge.py`: 16 adversarial regressions covering missing parent links, forged signatures, false pins, duplicate rotation, unobserved parent, full fork loss, ancestry taint and unconditional no-recovery.
- `.github/workflows/sapphon-262-multiparent-merge.yml`: hosted 16-case regression and source-owned full lineage/fork readback qualification; evidence artifact retained 30 days.

## Trust boundary
All signer keys, custodian labels, rotation stages and escrow receipts are **source-owned synthetic fixtures**. Two valid parent links do not establish third-party independence, actual two-custodian custody, external durable highwater, authenticated UTC, physical restart evidence, or out-of-band key enrollment. Both complete remote SAPPHON-241 fork records reside under one owner-controlled GitHub ancestry; they do not qualify as independently held copies of the original complete signed SAPPHON-230 session histories.

A common operator may sign both B and C. The merged D cannot acquire independent witness status, select a fork winner or clear historical equivocation merely by merging signatures.

**Independent witnesses = 0; NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gate
| Gate | Status |
|---|---|
| SAPPHON-261 final CI and Pages | VERIFIED SUCCESS |
| SAPPHON-262 DAG verifier and 16 tests | COMMITTED |
| Hosted signed B/C → D fixture + raw fork readbacks | CONFIGURED; RESULT TO VERIFY |
| Multi-parent ancestry and inherited signed faults | IMPLEMENTED |
| Independent key ownership and external highwater | UNVERIFIED |
| Original fully signed fork custody across independent parties | UNVERIFIED |
| Recovery authorization / conflict resolution | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes both branches. Present preserves every incoming parent and inherited fault. Future reserves. A re-merge is not reconciliation authority.**
