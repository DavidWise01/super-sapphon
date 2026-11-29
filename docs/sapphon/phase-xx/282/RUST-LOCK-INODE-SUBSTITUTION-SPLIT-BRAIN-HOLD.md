# SAPPHON-282 — Lock-Inode Substitution, Split-Brain Exposure & Native Guard HOLD

## Verified predecessor
SAPPHON-281 final [Actions 46297384893](https://github.com/DavidWise01/super-sapphon/actions/runs/46297384893) and [Pages 46297384645](https://github.com/DavidWise01/super-sapphon/actions/runs/46297384645) completed SUCCESS at `d88a175b1dfaeb35d8f8dfc221466d44f66ac689`.

## Inode conservation and actual attack
- `rust/sapphon-282` creates a native Linux, owner-controlled `rotation-inode.anchor` holding the device and inode identity of `rotation.lock`. The guard uses `O_NOFOLLOW` on lock-file open, inspects both the opened FD and the live path, and requires identity parity with the immutable-by-protocol (not attacker-immutable) anchor before/after acquiring the kernel `flock` and at the end of a held transaction.
- The `tools/test_sapphon_282_inode_fencing.py` attack starts a genuine native process that holds the original inode A. While held, the Python attacker renames `rotation.lock` away, creates a different inode B at the original pathname, and checks a pre-282 SAPPHON-281 path-only probe. That probe can see a **FREE** lock on B despite a live holder on A: a demonstrated local split-brain exposure, not a qualified alternate writer.
- The new SAPPHON-282 guard rejects both `probe` and `verify` on B because the FD is not the pinned inode. When the original holder resumes, it detects that the live pathname no longer resolves to its pinned inode and exits HOLD without claiming uninterrupted protection.
- The integration suite restores the exact original inode A by rename, verifies the anchor still matches, aborts a native process holding A and observes the resulting kernel lock release. It rejects symlink substitution, forged anchor identity and incomplete owner anchor bytes; its stored device/inode pin is not portable across copied directories.
- `.github/workflows/sapphon-282-inode-fencing.yml` compiles and tests Rust 281/282 offline, runs the actual inode swap attack and guard, reruns SAPPHON-281 process-liveness and SAPPHON-280 twelve-race qualification, and performs exact source-owned historical SAPPHON-274 fork readbacks.

## Strict limits and failure boundary
This phase demonstrates that locking a pathname alone is not enough: a writer holding inode A and another writer opening replacement inode B may each obtain a valid flock for **different lock objects**. The new pinned guard improves detection **only for code paths that use it and only while its owner-controlled anchor is intact**. SAPPHON-280 itself does not yet call the SAPPHON-282 guard, and an attacker with authority to change both anchor and lock path, or who swaps paths between identity observations, can circumvent local checks. A Linux device/inode pair is not a cryptographic global identity, not a trusted external anchor, and not a distributed lease. There is no claim that this phase eliminates all split-brain races or establishes physical power-loss guarantees.

Both original contradictory signed epoch-11 source-owned branches and complete synthetic SAPPHON-241 fork readbacks remain retained and unselected. They are not independently retained original signed SAPPHON-230 custody evidence.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gates
| Gate | Status |
|---|---|
| SAPPHON-281 final Actions / Pages | VERIFIED SUCCESS |
| New Rust inode conservation guard and test harness | COMMITTED |
| Actual inode A/B split-brain attack and rejection | CONFIGURED; HOSTED RESULTS TO VERIFY |
| SAPPHON-281/280 regressions and both synthetic fork histories | CONFIGURED |
| Independently controlled durable inode anchor | NOT ESTABLISHED |
| Recovery, competing fork winner and lock clearance | HOLD |

`{{i}} · .dlw`

**Past preserves the original lock inode. Present catches a replacement path even when a different kernel flock is available. Future reserves; a locally pinned pathname is not an independent witness.**
