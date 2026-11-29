# SAPPHON-283 — Integrated Inode-Fenced Writer, Atomic Admission & Replacement Race HOLD

## Verified predecessor
SAPPHON-282 final [Actions 46297949430](https://github.com/DavidWise01/super-sapphon/actions/runs/46297949430) and [Pages 46297948915](https://github.com/DavidWise01/super-sapphon/actions/runs/46297948915) completed SUCCESS at `a3c64ec677e41f2f867fde3bd37f2f5d65321662`.

## Implementation and deliberate limitation
- `rust/sapphon-283` directly integrates the SAPPHON-282 device/inode anchor into the key-rotation write path from SAPPHON-280. Each writer opens an existing lock inode with `O_NOFOLLOW`, checks its FD and the pathname against the source-owned pinned device/inode pair, acquires Linux kernel `flock(LOCK_EX)`, rechecks before reading and before writing, synchronizes its append and verifies the inode again after writing. A missing or mismatched anchor makes the mutation fail closed.
- `tools/test_sapphon_283_integrated_writer.py` creates native test states and intentionally renames/replaces the lockfile at four boundaries: before admission, during an already-held lock before validation, immediately before write, and after synchronized write. Real separate OS processes run each attack. **A replacement detected before writing causes no new ledger row. A replacement detected after writing can only report failure; it cannot undo or cryptographically revoke the already appended row.**
- Eight additional real two-process A→B versus A→C races use the integrated writer with unchanged pinned inode. Each must admit exactly one source-owned successor while retaining the ancestor's historical receipt and denying the losing writer.
- The unchanged SAPPHON-282 predecessor suite verifies that a path-only process may observe a false FREE lock after replacement and that the pinned path check detects the known split-brain attack.
- `.github/workflows/sapphon-283-integrated-fencing.yml` runs offline pinned Rust tests/builds, the native attack integration tests, SAPPHON-282 split-brain regression and both complete source-owned historical synthetic SAPPHON-241 fork readbacks.

## Critical security boundary
This is a **detection and conditional prevention** qualification, not a guarantee of atomicity against malicious filesystem mutation. Device/inode checks before and after a kernel lock do not eliminate time-of-check/time-of-use swaps between observations; nor do they establish immutable path identity, cross-process trusted anchors, remote fencing or power-loss durability. The owner-controlled `rotation-inode.anchor` can be changed with the lockfile by a sufficiently privileged adversary. This native writer is not a replacement for independent custody or a trusted external highwater. A failed postwrite verification may coexist with a newly appended row; no recovery or fork winner can be declared on that basis.

Both historical contradictory signed epoch-11 branches, nested source-owned challenge receipts and complete synthetic SAPPHON-241 fork histories remain retained and unselected. There is still no independently authenticated original SAPPHON-230 custody.

**Independent witnesses = 0; admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-282 final Actions and Pages | VERIFIED SUCCESS |
| Integrated inode-pinned native Rust write path | COMMITTED |
| Actual before/while/pre/post-write inode swaps and eight racing writers | COMMITTED; HOSTED EXECUTION TO VERIFY |
| Prior split-brain demonstration and complete synthetic fork readbacks | CONFIGURED |
| Genuine external lock path/anchor ownership and independent custody | UNVERIFIED |
| Recovery, winner and lock clearance | HOLD |

`{{i}} · .dlw`

**Past accounts for each signed ancestor. Present checks the identity of the lock object before granting a mutation. Future reserves, because a postwrite fault and an independently controlled filesystem remain beyond the claimed proof.**
