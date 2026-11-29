# SAPPHON-254 — Dual-Escrow Rollback, Custody Failure Injection & Fork Preservation HOLD

## Verified predecessor
SAPPHON-253 final [Actions 46217497703](https://github.com/DavidWise01/super-sapphon/actions/runs/46217497703) and [Pages 46217497807](https://github.com/DavidWise01/super-sapphon/actions/runs/46217497807) completed SUCCESS at `f129d2ba61df322708a62d8dba370d66cb0b4675`.

## Implemented
- `tools/sapphon_254_dual_escrow_failure.py`: compares a restored total local SAPPHON-253 snapshot (nonce ledger, signed local escrow and both fork-head pins) to later *supplied* signed retention receipts. An advancing receipt epoch can expose restoration of both local evidence surfaces **relative to that newer available receipt**.
- Preserves all presented receipts, including duplicates and conflicting same-epoch Ed25519-signed receipts. It explicitly flags `CONTRADICTORY_SIGNED_ESCROW_SAME_EPOCH`, duplicate receipt copies, stale or malformed remote evidence, and missing complete competing fork bodies.
- Composes SAPPHON-253's full snapshot audit and SAPPHON-241's bounded remote HTTPS fork readback, preserving the complete synthetic fork branches and competing terminal record heads. No fork winner is ever selected.
- `tools/test_sapphon_254_dual_escrow_failure.py`: 16 adversarial regressions covering double rollback, signed-receipt contradiction, duplicate escrow claims, invalid signer/key pins, nonce replay, source unavailability, altered branch bytes and loss of either branch.
- `.github/workflows/sapphon-254-dual-escrow.yml`: hosts the regression matrix, validates double restoration against a later source-owned signed receipt, performs HTTPS acquisition of both source-owned synthetic fork bodies and archives the complete evidence.

## Provenance and safety boundary
The two locally restored surfaces and the supposed newer escrow are **source-owned synthetic inputs**. The workflow does NOT contact an independently operated custodian or establish a genuinely durable external highwater. If an adversary can roll back the only retained newer escrow alongside the local snapshots, this qualification does not detect it. Signed receipts under a common administrator, even with different labels or valid signatures, do not authenticate independent witnesses.

The two remote fork bodies remain synthetic SAPPHON-241 record-chain histories from the same GitHub provenance ancestry; they are not independently retained copies of the original complete SAPPHON-230 signed histories. Authenticated UTC, externally provisioned trust roots, physical custodian restart and three independent witness roots remain unverified.

**No destructive reconciliation, no winner, no recovery grant, no lock clearance.** Every report sets `independently_authenticated_witnesses=0` and `decision=HOLD`.

## Gate matrix
| Gate | Status |
|---|---|
| SAPPHON-253 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-254 source and 16 regression cases | COMMITTED |
| Hosted tests and real source-owned HTTPS fork readback | CONFIGURED; RESULT TO VERIFY |
| Double-rollback detection relative to newer supplied escrow | IMPLEMENTED |
| Conflicting same-epoch signed escrow retention | IMPLEMENTED |
| Independent externally durable highwater | NOT ESTABLISHED |
| Three authenticated independent custodians | 0 |
| Recovery / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present challenges every claimed custody boundary. Future reserves. Two copies of one ancestry remain one ancestry.**
