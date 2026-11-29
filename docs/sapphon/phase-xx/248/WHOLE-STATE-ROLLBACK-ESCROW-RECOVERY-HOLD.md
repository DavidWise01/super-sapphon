# SAPPHON-248 — Whole-State Rollback, Escrow Readback Comparison & Recovery HOLD

## Verified predecessor
SAPPHON-247 corrected final [Actions 46207400262](https://github.com/DavidWise01/super-sapphon/actions/runs/46207400262) and [Pages 46207400380](https://github.com/DavidWise01/super-sapphon/actions/runs/46207400380) completed SUCCESS at `7c178f1c5a11f76cc94d192f7d769dddf55d14f2`. The initial failed SAPPHON-247 tests remain immutable historical evidence; the broken-chain fixture was correctly re-signed for the correction.

## SAPPHON-248 implementation
- `tools/sapphon_248_whole_state_escrow.py` accepts a complete local snapshot (local highwater plus retained local signed escrow) and an externally **supplied** new signed escrow receipt, along with the key pin, challenge and optional previous remote receipt.
- It composes SAPPHON-247 signature, custody key-pin, escrow ancestry and full fork HTTPS comparison checks. It retains full snapshot, both escrow receipts where available and BOTH competing branch bodies. It never resolves a fork.
- If a newer signed receipt remains available and the local snapshot still has an older signed escrow, `WHOLE_STATE_ROLLBACK_DETECTED_FROM_REMOTE_ESCROW` is emitted. Replaced receipts at the same sequence remain preserved as a conflict. A stale remote receipt, missing intermediary sequence, signature change and broken ancestor linkage are flagged separately.
- `tools/test_sapphon_248_whole_state_escrow.py`: 16 synthetic adversarial cases covering full snapshot rollback, altered receipt ancestry, repeated source-owned receipt, key substitution, loss of escrow, malformed evidence, unreachable fork data and preserved no-winner.
- `.github/workflows/sapphon-248-whole-state-escrow.yml`: runs the 16 cases on GitHub and archives a source-owned whole-state rollback demonstration.

## Security boundary
The term **remote** in this qualification means receipt data passed as an input from a proposed other storage surface. No independent externally administered escrow endpoint or real machine restart is actually contacted or authenticated in this phase. The underlying complete fork fixture bytes are from one source-owned GitHub repository; synthetic escrow signing keys are generated in the test environment.

A fresh source-owned receipt can expose a locally restored snapshot *relative to that receipt*, but its integrity does not prove independent persistence. Rolling back BOTH the local snapshot and the only retained receipt can still erase the evidence needed to detect rollback. Genuine independent custody requires out-of-band authenticated key provisioning, complete fork readback under verifier-generated challenge, physically/administratively independent retention, and monotonic external storage resistant to source-owner rollback.

**Independently authenticated witnesses: 0. Global rollback protection: NOT PROVEN. Recovery: HOLD. No fork winner. No lock clearance.**

## Qualification
| Gate | State |
|---|---|
| SAPPHON-247 corrected final CI / Pages | VERIFIED SUCCESS |
| SAPPHON-248 verifier and 16 adversarial cases | COMMITTED |
| Hosted Actions regression and snapshot demo | CONFIGURED; RESULT TO VERIFY |
| Source-owned signed escrow comparison | IMPLEMENTED; NOT INDEPENDENT |
| Independent authenticated escrow custody | NOT ESTABLISHED |
| External monotonic highwater and post-restart byte readback | HOLD |
| Recovery, fork selection, lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present compares complete evidence. Future reserves. Never select a winner by erasing the other branch.**
