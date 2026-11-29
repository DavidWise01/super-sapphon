# SAPPHON-258 — Repeated Custodian Re-entry & Permanent Signed Equivocation HOLD

## Verified predecessor
SAPPHON-257 final [Actions 46269136119](https://github.com/DavidWise01/super-sapphon/actions/runs/46269136119) and [Pages 46269136004](https://github.com/DavidWise01/super-sapphon/actions/runs/46269136004) completed SUCCESS at commit `8b2c13a9f46795a1973f31dc1052abd447b312c6`.

## Implementation
- `tools/sapphon_258_reentry_equivocation_archive.py` retains full signed observations over multiple disappearance and re-entry cycles. It indexes signed claims by (custodian ID, claimed escrow epoch, signed row count), preserving every distinct signed ledger head and ledger digest, even when the same custodian later advertises a higher highwater.
- Canonical eight-stage test: signed checkpoint 6, partition, stale return 5, signed contradictory checkpoint 6, delay, later signed highwater 7, replay of the old signed 6, and replay of signed 7.
- Any distinct signed state at the same custodian/epoch/height produces a permanent historical equivocation archive; it remains present after apparent advancement to height 7. Conservative per-custodian highwater is never reduced by signed stale re-entry. Reused complete receipts and incomplete re-entry are separately flagged.
- Composes prior SAPPHON-257 observation analysis and SAPPHON-255 bounded HTTPS full-fork readback for every stage. Both complete synthetic SAPPHON-241 competing fork histories are required. Neither fork can be replaced or selected merely because a signed highwater advances.
- `tools/test_sapphon_258_reentry_equivocation_archive.py` defines 16 regression cases. `.github/workflows/sapphon-258-equivocation-archive.yml` runs these and exports the cumulative eight-stage, two-re-entry negative-control qualification.

## Evidence and custody boundary
All presented custodian statuses, signatures, source-control fixtures and challenge nonces are **source-owned synthetic observations**. The original signed SAPPHON-230 histories are not independently retained; the complete remote fork readbacks refer to synthetic SAPPHON-241 histories from one owner. Neither multiple stages, matching signatures nor readback via GitHub Actions proves independently durable external highwater, independently provisioned trust roots, actual third-party custody, network partition, physical restart, or authenticated UTC.

No evidence cleanup or destructive reconciliation is allowed. The report keeps `independently_authenticated_witnesses=0`, `reconciliation=NO_WINNER_SELECTED`, `recovery_authorized=false`, `lock_cleared=false`, and `decision=HOLD`.

## Qualification
| Gate | Status |
|---|---|
| SAPPHON-257 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-258 assessment / 16 tests | COMMITTED |
| Hosted eight-stage re-entry qualification | CONFIGURED; RESULT TO VERIFY |
| Permanent historical equivocation archive | IMPLEMENTED IN SOURCE |
| Both conflicting complete synthetic fork bodies | REQUIRED PER STAGE |
| Independently authenticated custody roots | 0 |
| External durable highwater / physical re-entry | NOT ESTABLISHED |
| Recovery authority / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present preserves contradictory signatures across every return. Future reserves. Later highwater never erases historical evidence.**
