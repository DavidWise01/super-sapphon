# SAPPHON-278 — Detached Rust Receipt Verification, Key Rotation & Missing-Custody HOLD

## Verified predecessor
SAPPHON-277 final hosted [Actions 46294825997](https://github.com/DavidWise01/super-sapphon/actions/runs/46294825997) and [Pages 46294826254](https://github.com/DavidWise01/super-sapphon/actions/runs/46294826254) completed SUCCESS at `fa796ae59191bc83dd082d9a69a5333430c0a6d5`.

## New evidence and implementation
- `rust/sapphon-278` adds a dependency-free Rust detached-receipt verifier with strict SAPPHON-277 receipt-schema parsing, explicit SHA-256 pin matching using Linux `sha256sum`, immutable `create_new` archival with `fsync`, and a two-receipt comparison command.
- Every inspect, archive and compare invocation runs in a separate operating-system process. The remote-looking detached directory is **on the same CI runner**, not an independent administered custodian.
- The native suite generates checkpoint generations 1 and 2, exports both distinct source-owned receipts and deliberately retains both valid but conflicting highwater claims. Replacing a latest receipt with the prior receipt is rejected; missing, truncated and substituted receipt bytes are rejected; archival overwrite is rejected.
- `tools/test_sapphon_278_detached_custody.py` exercises separate native verifier processes, unavailable receipt storage and mismatched SHA-256 pins, then uses three source-owned Ed25519 keys with three different self-declared owner roots to sign current and stale receipt bytes. It tests signer rotation, duplicate signature replay, altered public-key identity and signature forgery.
- Three distinct verified keys and three self-declared ownership roots are insufficient proof of three independently enrolled custodians. The Ed25519 signature qualification remains in the Python integration driver, not the Rust detached verifier. No external third-party key enrollment, custody challenge, or separately controlled anchor bytes are authenticated.
- `.github/workflows/sapphon-278-detached-custody.yml` runs offline Cargo tests/builds across native Rust 275–278, detached process tests, earlier 277/276 regressions and SAPPHON-274 signed-source remote readbacks of both synthetic competing SAPPHON-241 complete fork bodies. Forensic JSON artifact retention is configured for 30 days.

## Preservation and trust boundary
SAPPHON-278 retains both conflicting receipts, original contradictory epoch-11 source-owned signed checkpoint branches, nested challenge replay evidence and complete synthetic source-owned SAPPHON-241 fork bytes. None is promoted to independent custody. Different key labels and different receipt-storage directories on the same GitHub runner are not distinct organizations or trust roots. A source owner may replace its archives, signing material and snapshots together. Neither SHA-256 nor Ed25519 provides a durable external monotonic highwater without an independent trustworthy holder.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-277 final Actions / Pages | VERIFIED SUCCESS |
| Rust detached source-owned receipt verifier and offline lockfile | COMMITTED |
| Detached native process receipt/key rotation/replay tests | COMMITTED |
| Hosted Rust qualification plus inherited both-fork readbacks | CONFIGURED; EXECUTION TO VERIFY |
| External independent enrollment, custody and durable highwater | NOT ESTABLISHED |
| Recovery and competing fork selection | HOLD |

`{{i}} · .dlw`

**Past preserves two contradictory signed receipt claims. Present compares the exact detached bytes rather than self-declared ownership. Future reserves. An off-process verifier is not necessarily an independent custodian.**
