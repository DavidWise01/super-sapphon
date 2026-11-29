# SAPPHON-274 — Bounded Challenge Expiry, Counter Reuse & Restart Replay HOLD

## Verified predecessor
SAPPHON-273 final [Actions 46290677311](https://github.com/DavidWise01/super-sapphon/actions/runs/46290677311) and [Pages 46290677196](https://github.com/DavidWise01/super-sapphon/actions/runs/46290677196) both completed SUCCESS at `44f326214ca8a18d90bc282a58b94152d9863aee`.

## Implementation
- `tools/sapphon_274_temporal_nonce_restart.py` extends SAPPHON-273's signed verifier challenges with a source-owned signed temporal envelope per challenge. Each binds exact signed challenge SHA-256, expected nonce, monotonically advancing counter, claimed start/end tick, and verifier identity.
- A deterministic 120-tick maximum permitted signed validity window rejects non-positive or excessively long expirations. Sequence and nonce reuse are flagged even where local Ed25519 signature verification succeeds.
- The fixture signs counters 5 and 6, then simulates local restart with reused counter 5, reused first-round nonce and an apparent response before expiry despite later local tick. This produces replay and possible clock rollback findings, with complete immutable signed inputs retained.
- The supplied source-owned "retained highwater" is not assumed to be externally controlled. The gate detects low claimed highwater and last-challenge SHA mismatches; it does not grant fresh or independent custody based on either.
- SAPPHON-273, SAPPHON-272, and earlier contradictory epoch-11 evidence remain nested and append-only. Both complete synthetic SAPPHON-241 fork histories are still required through exact remote HTTPS byte readback.
- `tools/test_sapphon_274_temporal_nonce_restart.py` implements 16 negative controls for counter reuse, expiry, timestamp rollback, wrong challenge hashes, forged verifier signatures and retained highwater substitution.
- `.github/workflows/sapphon-274-temporal-restart.yml` executes the tests and deep fork readback on a hosted runner; emits complete forensic evidence JSON as a retained artifact.

## Verification boundary
A source-owned synthetic tick count is not authenticated UTC or a trusted monotonic hardware clock. A simulated restart is not a measured real process restart, and the supplied highwater is not independently retained durable state. All signing keys, nonces, ticks and responses are fixtures from one controlled process. Therefore the protocol validates deterministic invariants but cannot attest physical temporal freshness or independent custody.

Historical competing epoch-11 checkpoint claims remain unresolved. The two complete SAPPHON-241 fork copies are synthetic, fetched from one owner-controlled GitHub ancestry, and not independently custodied originals of SAPPHON-230 signed histories.

**Independent witnesses = 0; admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification
| Gate | Status |
|---|---|
| SAPPHON-273 final Actions / Pages | VERIFIED SUCCESS |
| SAPPHON-274 verifier, 16 tests and workflow | COMMITTED |
| Hosted counter / replay / expiry qualification | CONFIGURED; EXECUTION TO VERIFY |
| Independently monotonic external highwater and authenticated UTC | UNVERIFIED |
| Recovery, fork winner and lock clearance | HOLD |

`{{i}} · .dlw`

**Past accounts for every signed nonce. Present rejects counter reuse and suspicious expiration. Future reserves. No simulated clock is a trusted external timekeeper.**
