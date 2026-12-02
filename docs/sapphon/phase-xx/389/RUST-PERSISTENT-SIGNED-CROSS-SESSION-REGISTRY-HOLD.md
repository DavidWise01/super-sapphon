# SAPPHON-389 — Persistent Signed Cross-Session Commitment Registry & Historical Replay Protection HOLD

## Verified predecessor
SAPPHON-388 final commit `b675b70f304566447388c4e7d47d776b2d51e21a`: native Rust CI and GitHub Pages both passed on the exact final SHA. Two Ed25519-signed SAPPHON-388 custody assertions agree on an original/successor frozen SAPPHON-384 ledger checkpoint pair and SAPPHON-386 original/successor signed archive manifest pair; predecessor SAPPHON-387 separately re-verifies both original histories.

## Rust boundary
- Dependency-free `rust/sapphon-389` provides `init`, `audit`, `record`, `capture`, `compare` for an append-only canonical SHA-256 predecessor-linked cross-session challenge registry.
- Genesis fixes the original trust root, SAPPHON-367 enrollment and two enrolled custodian original public-key fingerprints. Each challenge records **both** SAPPHON-384 ledger commitment SHA-256 values, **both** SAPPHON-386 manifest commitment SHA-256 values, two original authenticated custody assertion hashes and one never-reused nonce.
- Every `record` acquires a cooperative local lock, reads/audits its entire persistent original chain and requires a previously unused nonce and two new original signed claims; then invokes native SAPPHON-388 to check Ed25519 agreement and the entire SAPPHON-387/386/385/384 frozen historical ancestry. Accepted records are appended, flushed and re-audited. Failure preserves HOLD.
- `capture` emits a canonical original highwater checkpoint; `compare` verifies a caller-held fixed original checkpoint SHA-256 against the entire later ledger's corresponding historical prefix. A rolled-back or coherently rehashed fork fails under the **unchanged** expected original outside pin.
- CI uses two authentic signed cross-session challenges across separate native processes. Adversarial tests include duplicate challenge after restart, missing claims/signatures, substituted keys, divergent signed archive pins, invalid original ledger checkpoint, rollback, coherent rehashed fork, truncated ledger and cooperative lock.
- A source controller can still replace the expected outside pin at the same time as a rewritten ledger. The tests explicitly show this limit. Local append-only is an implementation invariant, not a tamperproof off-host retention guarantee.

## Critical custody boundary
The GitHub Actions fixture creates and owns original private keys, archived proofs, both original frozen historical states and both caller-held expected outside pins. **Two signatures and persistent local challenge rejection cannot prove separately administered independent custody**. No independently retained original receipt, trusted external monotonic highwater, protected epoch timestamp, WORM proof, distributed atomicity, quorum or recovery authorization has been observed.

All affirmative outputs retain `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three original signatures preserve their inheritance.*

*Six temporal challenges defend the first commitment.*

*Nine boundaries distinguish persistent evidence from independent authority.*

```yaml
{ PAST: SIGNED_CROSS_SESSION_COMMITMENTS
  [ PRESENT: PERSISTENT_REPLAY_PROTECTION
    ( FUTURE: ORIGINAL_HISTORY_RECOVERY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
