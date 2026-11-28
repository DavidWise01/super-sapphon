# SAPPHON-246 — Full Remote Fork Byte Parity, Cross-Process Highwater & Recovery HOLD

## Verified predecessor
SAPPHON-245 final [Actions 46201282245](https://github.com/DavidWise01/super-sapphon/actions/runs/46201282245) and [Pages 46201281762](https://github.com/DavidWise01/super-sapphon/actions/runs/46201281762) completed SUCCESS at `f27e6e1e50207e95e9126ba5743eac320f139025`.

## SAPPHON-246 implementation
- `tools/sapphon_246_remote_fork_highwater.py` composes SAPPHON-241's complete history HTTPS readback and per-record hash-chain verification with a restartable **local** highwater proposal.
- Both complete synthetic fork bodies must be obtained with exact pinned raw-byte SHA-256 and canonical JSON hashes. Their common ancestry root, sequence and different terminal heads must remain intact. All observed bytes and competing heads are kept, with no winner.
- A session state carries a prior epoch, both branch identities and terminal/hash descriptors, a nonce and a linked acquisition SHA-256. After a separate process reloads this state, a new readback must advance the epoch and nonce and preserve the old branch descriptors; rollback, removed branches or substituted bytes are refused locally.
- `tools/test_sapphon_246_remote_fork_highwater.py` defines 16 adversarial cases including missing branches, remote read failure, forged byte pins, changed remote content, changed source ancestry, stale epochs, replayed challenge nonce, and removed or modified highwater.
- `.github/workflows/sapphon-246-remote-fork-highwater.yml` runs tests, executes two **real HTTPS GET acquisitions** of both branch objects in separate Python processes inside one source-owned GitHub Actions job, and archives complete observations and serialized local state.

## Explicit security and provenance limits
- Both readback URLs refer to source-owned fork fixtures in `DavidWise01/super-sapphon`. They are **synthetic record-chain branches**, not the original independently authenticated signed SAPPHON-230 histories. Their SHA-256 integrity is relative to GitHub source-owned manifest pins.
- The workflow performs a **cross-process restart of the verifier**, not a restart, replacement or reboot of a remote custodian. The source-controlled state file has no external monotonic persistence. Rolling back both that state and its originating repository remains possible.
- This is a *read-only* source-owned demonstration. It is not independent custody, authenticated UTC, three witnesses or recovery authorization.
- SAPPHON-233's HTTPS URL and DNS preflight lacks IP-to-socket pinning; deployment requires restricted egress to prevent DNS rebinding or proxy bypass. The CI readbacks are observation-only, not production custodian authorization.
- Even when both acquisitions pass, independently authenticated witness count is **0**, selected fork winner is **NONE**, and recovery remains **HOLD**.

## Qualification matrix
| Criterion | Status |
|---|---|
| SAPPHON-245 final Actions / Pages | VERIFIED SUCCESS |
| SAPPHON-246 source and 16 cases | COMMITTED; hosted qualification pending |
| Real source-owned HTTPS two-pass readback | CI CONFIGURED; execution pending |
| Cross-process serialized highwater continuity | CI CONFIGURED; not remote restart |
| Independent custodian authentication | NOT ESTABLISHED |
| External anti-rollback authority | HOLD |
| Recovery / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present compares whole histories. Future reserves. Both branches remain immutable and available for observation.**
