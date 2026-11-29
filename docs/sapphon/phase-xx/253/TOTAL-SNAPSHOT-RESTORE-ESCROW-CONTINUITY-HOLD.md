# SAPPHON-253 — Total Snapshot Restoration, Escrow Continuity & Fork Conservation HOLD

## Verified predecessor
SAPPHON-252 final hosted [Actions 46214405954](https://github.com/DavidWise01/super-sapphon/actions/runs/46214405954) and [Pages 46214405173](https://github.com/DavidWise01/super-sapphon/actions/runs/46214405173) completed SUCCESS at commit `70b695c89b9bf3a563a8f74149e49135ded72409`.

## SAPPHON-253 implementation
- `tools/sapphon_253_total_snapshot_audit.py` accepts a **total local restore** containing the SAPPHON-251 nonce ledger, the locally signed escrow receipt, both recorded complete fork byte hashes and a snapshot sequence.
- Composes SAPPHON-252 verification against a newer **supplied source-owned** retained ledger and signed escrow. Checks both complete SAPPHON-241 fork histories over bounded HTTPS with exact raw-byte digests and retained conflicting fork heads.
- Checks that the restored local escrow correctly binds the restored nonce ledger hash, row count, fork hashes and per-custodian highwaters. Checks signing-key continuity, distinct challenge nonce, advancing claimed retention epoch and snapshot row-count consistency.
- `tools/test_sapphon_253_total_snapshot_audit.py`: 16 adversarial cases covering whole-state rollback, missing/substituted fork history, stale and tampered local escrow, wrong snapshot sequence, retained ledger mutation, inaccessible fork bytes and unconditional recovery HOLD.
- `.github/workflows/sapphon-253-total-snapshot.yml` runs the tests and archives the complete restored snapshot, source-owned later ledger, signed escrow receipt, complete observed fork bodies and resulting decision.

## Provenance boundary
**Rollback can only be exposed relative to later evidence that remains available.** Both the local snapshot and supposed retained escrow records used in CI are source-owned synthetic artifacts. They do not establish an independently operated custodian, a separately provisioned trusted signing key, real external monotonic persistence or verified machine-restart survival.

The remote HTTPS readbacks come from the same `DavidWise01/super-sapphon` repository ancestry and contain synthetic SAPPHON-241 record-chain histories. They are not independent custodial copies of the original complete SAPPHON-230 signed session forks.

No evidence here proves that the local state and source-owned escrow cannot **both** be rolled back by a common administrator. Real deployment additionally requires secure egress and DNS-to-connection binding for remote acquisition, outside authenticated key enrollment and an independently durable highwater.

Every report must preserve `independently_authenticated_witnesses=0`, `NO_WINNER_SELECTED`, `recovery_authorized=false`, `lock_cleared=false`, and `decision=HOLD`.

## Qualification gates
| Gate | Status |
|---|---|
| SAPPHON-252 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-253 source and 16 regression cases | COMMITTED |
| Hosted CI snapshot and real source-owned fork retrieval | CONFIGURED; EXECUTION TO VERIFY |
| Complete restored local nonce/escrow/fork state | IMPLEMENTED |
| Independent escrow trust root and durable highwater | NOT ESTABLISHED |
| Actual independent machine restart readback | NOT PERFORMED |
| Recovery authorization / fork winner selection | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present tests restoration against retained evidence. Future reserves. No source-controlled claim becomes an independent witness.**
