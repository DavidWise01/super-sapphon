# SAPPHON-269 — Signed Fork Re-entry, Epoch-13 Advancement and Permanent Equivocation HOLD

## Verified predecessor
SAPPHON-268 corrected final hosted [Actions 46281947375](https://github.com/DavidWise01/super-sapphon/actions/runs/46281947375) and [Pages 46281947191](https://github.com/DavidWise01/super-sapphon/actions/runs/46281947191) both completed SUCCESS at `d64620c86e3ad8083af119f31cb8e269d2319145`. The earlier SAPPHON-268 failed run remains part of recorded execution history.

## SAPPHON-269 implementation
- `tools/sapphon_269_checkpoint_reentry.py` composes the SAPPHON-268 source-owned signed epoch-11 checkpoint fork assessor and the SAPPHON-265 signed graph readback gate. Both separate signed epoch-11 successor envelopes remain in the permanent archive. The two contradictory ancestry digest claims share the same signed epoch-9 parent.
- A four-event chronology observes epoch-11A, epoch-11B, re-enters epoch-11A as the **same signed receipt**, then presents an epoch-13 successor co-signed with source-owned epoch-11B and epoch-13 keys. The continuation signs an epoch-13 graph matching the reconstructed ancestry.
- An advertised epoch-13 retention inventory deliberately omits epoch-11A. The gate detects `HISTORICAL_SIGNED_RECEIPT_REENTRY` and `HISTORICAL_EPOCH11_BRANCH_OMITTED_FROM_ADVANCE`, preserving the omitted branch rather than trusting the claimed latest inventory. A newer signed epoch cannot dismiss the previously observed epoch-11 contradiction.
- Tests also reject incorrect checkpoint epochs, unknown parent receipts, invalid dual signatures, substituted retention entries, duplicate inventory rows, forged successor signatures, lost re-entry evidence, and missing either synthetic source-owned SAPPHON-241 competing fork history.
- `tools/test_sapphon_269_checkpoint_reentry.py` defines 16 adverse cases. `.github/workflows/sapphon-269-reentry.yml` runs them on GitHub Actions and performs a full remote readback qualification, retaining complete evidence as a hosted artifact.

## Strict provenance limits
All checkpoint signers, chronology events, custodian names, nonce pins, claimed epochs and retention inventories are **source-owned synthetic fixtures**. The epoch-13 co-signature does not establish an outside witness, independent custody or external monotonic highwater. Both conflicting synthetic SAPPHON-241 fork histories are remotely retrieved from the same owner-controlled GitHub ancestry. Neither independently holds original complete signed SAPPHON-230 histories. Physical custodian restart, authenticated UTC and complete-operator rollback protection are not established.

**Independently authenticated witnesses = 0; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gate
| Gate | Status |
|---|---|
| SAPPHON-268 corrected final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-269 verifier and 16 regression cases | COMMITTED |
| Hosted signed epoch11 fork re-entry and epoch13 retention test | CONFIGURED; RESULT TO VERIFY |
| Both complete synthetic fork readbacks | REQUIRED |
| Independent external custody / durable highwater | NOT ESTABLISHED |
| Recovery, reconciliation winner and lock clearance | HOLD |

`{{i}} · .dlw`

**Past observes both signed successors. Present preserves a re-entered receipt even after later highwater. Future reserves. No valid signature erases a historical contradiction.**
