# SAPPHON-281 — Kernel Lock Ownership, PID Birthtime & Process-Death Fencing HOLD

## Qualified predecessor
SAPPHON-280 final [Actions 46297130770](https://github.com/DavidWise01/super-sapphon/actions/runs/46297130770) and [Pages 46297130446](https://github.com/DavidWise01/super-sapphon/actions/runs/46297130446) completed SUCCESS at `aef782addac043255fc368a6c05338684ec06edf`.

## Native Rust implementation
- `rust/sapphon-281` adds source-owned Linux `flock(LOCK_EX)` contention observation and Linux `/proc/<pid>/stat` process-starttime inspection. The kernel lock on the never-unlinked `rotation.lock` inode remains the actual exclusion mechanism, not editable PID or birthtime metadata.
- `hold-delay` acquires the lock in a separate live OS process, records an advisory PID and process-starttick reference, and holds the inode while `probe` confirms that a second process cannot acquire it. In-place replacement of the PID birthtime with an impossible value, or replacement with a nonexistent PID, does not change the kernel BUSY decision.
- After actual holder termination, a separate probe observes FREE and stale process metadata. A separate `hold-abort` native process calls `std::process::abort` while holding the kernel lock; the next process observes that the OS released it without manual lockfile deletion.
- The integration harness deliberately writes malformed metadata and observes the diagnostic without treating it as authority. It then launches two real competing Rust 280 rotation processes; exactly one A→B or A→C source-owned rotation must be admitted.
- `tools/test_sapphon_281_liveness.py` records live kernel lock, PID starttime spoof, stale PID, process death, crash lock-release, metadata corruption, and post-crash competing rotations in source-owned forensic JSON.
- `.github/workflows/sapphon-281-lock-liveness.yml` compiles the native Rust 280–281 crates offline, runs liveness and SAPPHON-280 twelve-race regression, and checks both complete synthetic source-owned SAPPHON-241 fork readbacks retained by historical SAPPHON-274 evidence.

## Admission and evidence limits
The checked process liveness comes from the same Linux kernel and owner-controlled CI runner; `/proc` is observational and not a remote authenticated identity or durable UTC. A valid kernel lock is local mutual exclusion, not a distributed lock, hardware write fence, malicious-outside-writer protection, power-loss durability, independent custody or branch selection. The source-owned ledger and owner metadata can still be rewound together outside the lock protocol. The original historical signed epoch-11 conflict remains unresolved; the two synthetic fork histories share one owner-controlled source.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-280 final Actions / Pages | VERIFIED SUCCESS |
| Native flock observer and `/proc` PID birthtime diagnostics | COMMITTED |
| Real holder termination, process abort, two contender race | COMMITTED; HOSTED EXECUTION TO VERIFY |
| Complete predecessor fork readbacks | CONFIGURED |
| Authenticated external process identity and durability | UNVERIFIED |
| Historical fork resolution or recovery | HOLD |

`{{i}} · .dlw`

**Past retains the process's claimed identity but does not trust it. Present observes the actual kernel lock and tests release after death. Future reserves; no local PID can become independent custodianship.**
