# SAPPHON-276 — Native Rust SHA-256 Checkpoint Ancestry & Whole-Rollback HOLD

## Verified predecessor
SAPPHON-275 corrected final [Actions 46293194427](https://github.com/DavidWise01/super-sapphon/actions/runs/46293194427) and [Pages 46293193523](https://github.com/DavidWise01/super-sapphon/actions/runs/46293193523) completed SUCCESS at `98f16e5f25847327844e6b992ea20aeed3e98600`.

## Native Rust implementation
- `rust/sapphon-276` contains a dependency-free native Rust executable with SHA-256 implemented and tested against published empty and `abc` vectors. Each checkpoint binds its generation, recovered SAPPHON-275 counter, previous SHA-256 checkpoint digest and the complete live journal SHA-256 digest. All checkpoints and their history are source-owned and unsigned.
- Its `seal` and `seal-next` operations persist generation-specific immutable checkpoint files and an atomic head pointer using temporary write, fsync, rename and directory synchronization. `inspect` walks the checkpoint ancestry from genesis, rejects missing, corrupted, incorrectly linked or extra generations, compares the retained head and invokes SAPPHON-275's native `inspect` child process to qualify the journal and highwater.
- A deliberate `abort-pending` command creates an fsynced incomplete pending head replacement and terminates the native process. A separately launched process must reject the pending state. Extra `fork-` checkpoint-head files are treated as competing signed-*looking* evidence; no branch winner is selected.
- A separately stored `anchor` is compared to older complete filesystem snapshots. The fixture intentionally proves that an older internally coherent snapshot **passes local inspection** but fails comparison to the still-available later source-owned anchor. If the attacker can roll back the anchor too, the test cannot detect the rollback. The owner-controlled anchor is **not** independent external custody.
- `tools/test_sapphon_276_checkpoints.py` executes many independent native child invocations, tests three generations 0→1→2, missing and mutated checkpoint files, an unreferenced newer head, competing heads, incomplete atomic replacement, mismatched journal bytes and the whole-snapshot rollback boundary.
- `.github/workflows/sapphon-276-checkpoint-ancestry.yml` compiles both Rust crates offline with pinned lockfiles, runs the existing SAPPHON-275 native crash suite, executes the new checkpoint ancestry cases, and reruns SAPPHON-274 signed temporal provenance and both complete synthetic fork readbacks. The native evidence JSON is archived for 30 days.

## Strict limits
SHA-256 is a cryptographic digest but is not authentication unless anchored by a separately trusted signer or custodian. All generation records and anchor bytes remain in a single source-owned workflow. Fsync and atomic rename are tested on a hosted runner but do not guarantee behavior across real power failure or across different filesystems. The fork-head example is not an externally enrolled independent checkpoint signer. Both synthetic SAPPHON-241 fork bodies are read from the same owner-controlled source; original independent SAPPHON-230 custody remains unverified.

**Independently authenticated witnesses = 0; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gates
| Gate | Status |
|---|---|
| SAPPHON-275 corrected Actions and Pages | VERIFIED SUCCESS |
| Dependency-free Rust SHA256 hash-linked checkpoint crate | COMMITTED |
| Native child-process checkpoint tests and deliberate abort | COMMITTED; HOSTED RESULTS TO VERIFY |
| Offline Cargo + native Rust 275 regression + complete signed fork readback | CONFIGURED |
| Source-owned later anchor vs stale snapshot | IMPLEMENTED (not independent custody) |
| True outside highwater and power-loss durability | NOT VERIFIED |
| Recovery or branch selection | HOLD |

`{{i}} · .dlw`

**Past keeps every checkpoint generation. Present tests chain continuity and exact journal binding. Future reserves. A separately stored owner-controlled copy is not independent custody.**
