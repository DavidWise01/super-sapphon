# SAPPHON-280 — Native Concurrent Key Rotation, Linux Flock & Crash Conservation HOLD

## Verified predecessor
SAPPHON-279 final [Actions 46296180363](https://github.com/DavidWise01/super-sapphon/actions/runs/46296180363) and [Pages 46296180446](https://github.com/DavidWise01/super-sapphon/actions/runs/46296180446) completed SUCCESS at `c1cb1ac13320849cf6858a56a23a2f2c8df9a4ef`.

## Native Rust concurrency bound
- `rust/sapphon-280` extends the exact source-owned SAPPHON-279 canonical SHA-256-linked ledger semantics. Before every enrollment and rotation it acquires a **stable Linux kernel `flock(LOCK_EX)`** on `rotation.lock`, which is retained and never unlinked. The OS releases an active lock when a process dies, without trusting stale PIDs or manually deleting a lockfile.
- Critical ordering is **lock → reread complete journal → validate current active key and absence of prior signer → append one record → `fsync` journal → sync directory → unlock**. Two processes racing to rotate old key A to B or C must serialize, with only one accepted; the other sees an inactive old key and is rejected without changing the ledger.
- `tools/test_sapphon_280_concurrent_rotation.py` exercises **12 separate real two-child native-process races**, each from a frozen enrollment A and a distinct trial directory, expecting exactly one admitted rotation and one rejected rotation, with the old receipt still historically readable.
- Crash injection uses `std::process::abort()` under a held OS lock at three boundaries: **before append**, **after a partial tail is written and synchronized**, and **after a complete row is synchronized**. Restarted native processes must show lock release and either valid preserved history (before or after full sync) or explicit corrupt-tail **HOLD** with no auto-repair (partial write).
- Source-owned full ledger rollback, concurrent mutation by an uncooperative writer bypassing this tool's lock protocol, physical power failure, network filesystems, authenticated external wall clock, signed enrollment and independent custody remain out of qualification scope.
- `.github/workflows/sapphon-280-concurrent-rotation.yml` compiles offline Rust 279 and 280, qualifies actual process races and aborts, reruns SAPPHON-279 historical revocation tests and retains both complete synthetic SAPPHON-241 fork histories through SAPPHON-274's signed-source ancestry.

## Strict custody and evidence boundary
The winning rotation is one admitted **source-owned** local transition, not proof of an independent fork winner or authorized recovery. Both competing requests remain visible in integration evidence, while the append-only ledger contains only the qualified successor and ancestor. No independently authenticated custodian, true external immutable highwater or third-party retention authority is established. The source-owned GitHub-hosted runner and its filesystem cannot establish external independence.

**Independently authenticated witnesses = 0; admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gates
| Gate | Status |
|---|---|
| SAPPHON-279 final Actions and Pages | VERIFIED SUCCESS |
| Linux flock protected native Rust source + lockfile | COMMITTED |
| 12 native two-process races and abort/restart tests | COMMITTED; HOSTED EXECUTION TO VERIFY |
| SAPPHON-279 historical revocation and both source-owned synthetic fork readbacks | CONFIGURED |
| External process-independent custody or disk durability | NOT ESTABLISHED |
| Recovery / fork resolution | HOLD |

`{{i}} · .dlw`

**Past retains the losing historical claim for observation without committing two incompatible rotations. Present serializes mutation under a kernel lock and refuses partial records. Future reserves; neither the process winner nor valid OS locking becomes independent custody.**
