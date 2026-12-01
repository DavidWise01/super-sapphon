# SAPPHON-330 — Frozen Signed Challenge History, Replay Highwater & Coordinated Ledger Rewrite HOLD

## Verified predecessor
SAPPHON-329 final `633987b123278af15eff581d42207e1f64831165`; [native Rust CI 46547923996](https://github.com/DavidWise01/super-sapphon/actions/runs/46547923996) SUCCESS and [Pages 46547922460](https://github.com/DavidWise01/super-sapphon/actions/runs/46547922460) SUCCESS.

## Native Rust implementation
- `rust/sapphon-330` is a read-only historical prefix comparison over an actual SAPPHON-329 signed-dual-challenge ledger. It does not modify earlier phases.
- `capture <rust329> <signed_registry329> <current_tip329> <session_nonce64> stdout` verifies native SAPPHON-329 `audit` and `readback` against the exact caller-retained current-tip anchor. It records the exact historical prefix SHA-256, historical last consumed challenge, first dual-reference checkpoint SHA-256, row count, chain head and caller challenge in a canonical self-hashed two-line checkpoint.
- `verify <checkpoint330> <rust329> <signed_registry329> <current_tip329> <session_nonce64>` validates canonical self-hash, all mandatory HOLD fields and strict challenge match. It invokes native 329 `audit` and `readback`, then requires the complete frozen historical rows to remain an exact prefix of the current challenged receipt history.
- Returns `EXACT_SIGNED_CHALLENGE_HISTORY_HOLD` or `APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD`; rejects rollback below frozen row highwater, mismatched historical nonce, altered dual checkpoint fingerprint, rewritten historical rows, tampered checkpoint and stale detached current tip.

## End-to-end qualification
- Native Rust regression and release builds for 315, 324, 327, 328, 329 and 330. The Python qualification extends SAPPHON-329's real OpenSSL Ed25519-issued challenges across genuine dual-signed issuer A→B rotations, alongside source-owned SHA-256-valid SAPPHON-324 minority-history fixtures.
- Freeze after challenge 1, append valid challenge 2, compare first and second checkpoint to current history, test replay rejection and stale current-tip rejection.
- Test local rollback to one receipt against frozen two-row checkpoint, rehash all rows with newly substituted dual checkpoint fingerprints while retaining valid local SHA-256 links, then compare against original immutable-looking checkpoint. Both classes are rejected.
- A controller who replaces an entire local issuer/minority/challenge world and **also replaces the caller-held checkpoint** can generate a newly consistent source-owned world. A retained original reference detects the changed chain; self-hashes alone cannot prove original custody or independence.

## Limits
- SAPPHON-330 audits the structural SHA-256 chain of historical SAPPHON-329 receipt rows, not individually re-verifying every old Ed25519 signature. The end-to-end CI creates actual signed new issuer challenges in SAPPHON-329; previously stored historical rows are not self-authenticating proof of outside custody.
- Caller-retained fingerprints are not protected by a separate authenticator or remote independently controlled anchor. The read-only verification across subprocesses does not constitute an atomic distributed snapshot.
- No external trusted challenge issuer, issuer organizational independence, remote highwater, authenticated quorum, winner, admission, settlement or recovery. Every accepted result preserves `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past seals each consumed challenge. Present permits append-only continuity without replay. Future refuses recovery until protected outside custody preserves the historical reference.
