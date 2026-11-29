# SAPPHON-284 — Native Commit Intent, Postwrite Uncertainty & Quarantine HOLD

## Verified predecessor
SAPPHON-283 final hosted [Actions 46298532496](https://github.com/DavidWise01/super-sapphon/actions/runs/46298532496) and [Pages 46298532415](https://github.com/DavidWise01/super-sapphon/actions/runs/46298532415) completed SUCCESS at `907911ec31467fd4a3eb2af5965c2d3fb2a49c17`.

## Native Rust transaction stages
- `rust/sapphon-284` adds a bounded **one-transaction-per-state** intent protocol around the actual SAPPHON-283 integrated pinned-inode writer. It retains an exclusive Linux `intent.lock` over preparation and application operations; the kernel `rotation.lock` remains the underlying writer exclusion mechanism.
- `prepare` requires a source-owned current signer and historical receipt, confirms existing SAPPHON-283 ledger integrity and creates a synchronized immutable `transaction.intent` naming old key, successor key, successor receipt and exact ancestor SHA-256 ledger-row digest.
- `apply` synchronizes an immutable `transaction.attempt` marker before invoking the real native SAPPHON-283 rotation subprocess. A second attempt is rejected even after a crash. Only when the child succeeds and the newly appended row matches the intended successor does SAPPHON-284 synchronize `transaction.ack` binding the exact intent digest and resulting ledger head.
- `inspect` audits the real SAPPHON-283 ledger and classifies **prepared-not-attempted**, **uncertain attempted with no successor row**, **uncertain matching successor appended with no acknowledgment**, **conflicting successor**, and **confirmed matching acknowledgment**. Uncertainty remains HOLD; no automatic retry, row deletion, auto-repair, checkpoint winner or recovery authorization is provided.
- `tools/test_sapphon_284_intent_quarantine.py` launches actual OS child processes and aborts SAPPHON-284 after the attempt marker but before invoking the writer, and after the writer has appended but before the commit acknowledgment. It also attacks the child SAPPHON-283 writer's inode path **after the row has been synchronized**; the writer fails and the SAPPHON-284 caller retains an unacknowledged appended row in quarantine.
- `.github/workflows/sapphon-284-intent-quarantine.yml` tests/builds offline Rust, qualifies the native crash and inode-swap integration cases, reruns SAPPHON-283 integrated-writer regression and verifies both complete source-owned synthetic historical SAPPHON-241 fork readbacks through predecessor signed evidence.

## Crucial proof boundary
A process crash before a write and a crash after a write are **not interchangeable**. A failed process exit cannot imply that its mutation was undone. Durable attempt markers limit duplicate invocation by cooperative callers, but do not make filesystem paths immutable or lock out a hostile writer bypassing SAPPHON-284. A postwrite path swap can leave an intact ledger append and a quarantined unacknowledged intent; this is deliberately not marked successful or rolled back. Local file `fsync` is not independently measured power-loss durability. Cryptographic hashes bind **source-owned** evidence but do not authenticate external key enrollment, third-party retained bytes, trusted UTC or remote custody.

Both contradictory original epoch-11 signed branches and complete synthetic SAPPHON-241 source-owned fork bodies remain retained and unselected; no independent original SAPPHON-230 signed session custody is authenticated.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-283 final Actions / Pages | VERIFIED SUCCESS |
| Native Rust immutable intent, attempt and acknowledgment writer | COMMITTED |
| Real child-process crash and postwrite inode swap tests | COMMITTED; HOSTED EXECUTION TO VERIFY |
| Earlier inode-fenced writer regression and both historical source-owned forks | CONFIGURED |
| External durable custody and actual power-loss resistance | NOT ESTABLISHED |
| Repair of uncertain transactions, fork winner or recovery | HOLD |

`{{i}} · .dlw`

**Past retains every intention before mutation. Present distinguishes the actual appended record from the final acknowledgment. Future reserves: a missing acknowledgment must never erase history or manufacture safe recovery.**
