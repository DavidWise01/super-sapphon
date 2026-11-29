# SAPPHON-261 — Competing Custodian Rotations & Branching Ancestry HOLD

## Verified predecessor
SAPPHON-260 corrected final [Actions 46271902185](https://github.com/DavidWise01/super-sapphon/actions/runs/46271902185) and [Pages 46271902142](https://github.com/DavidWise01/super-sapphon/actions/runs/46271902142) completed SUCCESS at commit `3de9cb7c5472ab4c37e991da58d9d95773010a62`. Earlier SAPPHON-260 workflow attempts had failed an overstrict `faults == []` acceptance check; those attempts remain historical evidence, and the corrected run specifically expects signed contradictions.

## SAPPHON-261 implementation
- `tools/sapphon_261_branching_rotation.py` composes SAPPHON-259's dual-signed old/new key-rotation verifier and the SAPPHON-241 complete competing fork readback audit.
- One source-owned custodian A already has two contradictory, correctly signed receipts at the same checkpoint and claimed escrow epoch. A separately signs two rotation declarations, one into custodian B and another into custodian C. Each respective successor signs the same canonical declaration with a different synthetic new key.
- Validated rotations remain **separate competing directed ancestry edges**. The verifier preserves both successors' entire submitted source-owned signed receipts, explicitly flags branching, and flags divergent B/C signed checkpoint states.
- Historical equivocation at A is permanently retained and attributed to both B and C as ancestry taint. A new successor cannot suppress a predecessor's contradicting signed receipt merely by advancing its claimed escrow epoch.
- Missing, invalid, replayed or wrongly pinned rotation edges are retained as faults. Both complete synthetic SAPPHON-241 fork histories are required on every stage; neither may be discarded or selected as a winner.
- `tools/test_sapphon_261_branching_rotation.py` defines 16 tests; `.github/workflows/sapphon-261-branching-rotation.yml` runs those tests and retains a source-owned qualification artifact with both successor branches.

## Provenance boundary
All signing keys, identity labels, custody epochs, escrow records and rotation events are source-owned test fixtures. Cryptographically valid dual signatures do **not** imply independent operators, an independently provisioned root of trust or separately durable custody. Both complete remote fork histories are synthetic SAPPHON-241 records within one GitHub source ancestry, not separately authenticated copies of the complete original signed SAPPHON-230 histories.

No independent highwater, physical custodian restart, out-of-band key enrollment, authenticated UTC or witness independence has been established. No reconciliation, branch winner or recovery authority is granted. Output remains `independently_authenticated_witnesses=0`, `reconciliation=NO_WINNER_SELECTED`, `recovery_authorized=false`, `lock_cleared=false`, `decision=HOLD`.

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-260 corrected final CI and Pages | VERIFIED SUCCESS |
| SAPPHON-261 branching rotation source | COMMITTED |
| 16 adversarial branching, forgery and fork cases | AUTHORED |
| Hosted A → B and A → C signed ancestry negative control | CONFIGURED; RESULT TO VERIFY |
| Both conflicting synthetic fork bodies | REQUIRED AT EVERY STAGE |
| Independent custodian / external highwater | NOT ESTABLISHED |
| Witnesses independently authenticated | 0 |
| Recovery and lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes every conflict. Present preserves both descendants. Future reserves. Ancestry forks cannot launder evidence or create an independent witness.**
