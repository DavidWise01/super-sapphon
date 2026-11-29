# SAPPHON-275 — Native Rust Journal, Child-Process Crash and Highwater HOLD

## Verified predecessor
SAPPHON-274 final [Actions 46291541646](https://github.com/DavidWise01/super-sapphon/actions/runs/46291541646) and [Pages 46291541607](https://github.com/DavidWise01/super-sapphon/actions/runs/46291541607) completed SUCCESS at `6e4383a83a32276d52564f506e9381a1bd411124`.

## New Rust native persistence boundary
- `rust/sapphon-275/`: self-contained, dependency-free Rust executable with `init`, `advance`, `inspect` and `abort-after-journal` commands. Counter journal uses bounded fixed-size binary records with sequence, parent, 256-bit nonce, magic and CRC-32 corruption check.
- New records append to the journal; the file is synchronized before the separate highwater file is updated through temporary file, fsync, rename and parent-directory sync. Each operation runs in a separate process during qualification.
- Startup `inspect` verifies complete record boundaries, exact per-record CRC-32, genesis, contiguous parent and monotonic counter, nonce uniqueness and exact equality between journal terminal counter and separately persisted highwater. Any mismatch yields **HOLD**, not an automatic repair.
- `abort-after-journal` uses `std::process::abort()` **after journal fsync but before highwater advance**. The Python integration harness observes the nonzero native child exit, launches a fresh Rust process and demands explicit `JOURNAL_AHEAD_OF_RETAINED_HIGHWATER` rejection.
- Additional process-level tests exercise duplicate nonce, truncated binary journal, corrupted bytes, fabricated highwater ahead of journal, and a copy of the earlier source-owned snapshot. Crucially, restoring **both** journal and highwater to an internally matching older state cannot be detected without an independently retained monotonic reference. This is an explicit admitted limitation.
- `tools/test_sapphon_275_native_restart.py` emits JSON forensic results for real separate child process invocations. Eight Rust unit tests qualify serialization, checksum and nonce decoding.
- `.github/workflows/sapphon-275-native-restart.yml` builds and tests using Cargo `--locked --offline`, performs actual crash/restart tests on Linux GitHub-hosted runner, and separately executes SAPPHON-274 readbacks to ensure both complete source-owned synthetic fork bodies remain conserved.

## Limits
CRC-32 is an accidental-corruption detector, **not a cryptographic MAC or adversarial protection**. File fsync and directory synchronization are program operations tested on an ephemeral GitHub runner, not proof of power-loss or stable physical storage. `std::process::abort()` demonstrates actual child-process termination, not power failure. The journal and highwater remain under one operator's filesystem control. A coordinated rollback of both is indistinguishable without independent custody. The carried SAPPHON-274 signature and fork data are source-owned synthetic evidence, not externally controlled original signed SAPPHON-230 session histories.

**Independently authenticated witnesses = 0; custody admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification
| Gate | Status |
|---|---|
| SAPPHON-274 final Actions and Pages | VERIFIED SUCCESS |
| Native Rust crate and bounded on-disk journal | COMMITTED |
| Eight unit tests and process-level crash/rollback suite | COMMITTED; HOSTED EXECUTION TO VERIFY |
| Offline Cargo / actual child-process abort / synthetic remote fork readback | CONFIGURED; HOSTED EXECUTION TO VERIFY |
| Power-loss durability / independent external highwater | UNVERIFIED |
| Full shared-owner rollback detection | NOT CLAIMED |
| Recovery or branch selection | HOLD |

`{{i}} · .dlw`

**Past accounts for every journal row. Present rejects incomplete persistence after actual child-process termination. Future reserves. No local disk is independent custody.**
