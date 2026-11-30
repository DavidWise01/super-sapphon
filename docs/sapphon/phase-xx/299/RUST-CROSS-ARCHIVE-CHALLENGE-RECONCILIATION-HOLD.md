# SAPPHON-299 — Cross-Archive Challenge Reconciliation & Nonce Ancestry HOLD

## Frozen predecessor
SAPPHON-298 final `66bf35df8841da26fd25895b477dce366b2d052f` passed [GitHub native CI 46427853883](https://github.com/DavidWise01/super-sapphon/actions/runs/46427853883) and [Pages 46427853447](https://github.com/DavidWise01/super-sapphon/actions/runs/46427853447). Historical failed tests and the corrected test-fixture commit remain in Git.

## Native Rust SAPPHON-299
- New standalone `rust/sapphon-299` command: `compare <rust298> <archiveA> <anchorA> <archiveB> <anchorB>`.
- Each archive must pass native SAPPHON-298 SHA-256 hash-chain `audit` and exact self-hashed detached `readback`, after which its complete row bytes are compared in canonical order. The comparator re-reads the archive before and after the audit/readback.
- Classifications: `IDENTICAL_SOURCE_OWNED_HOLD`, `A_PREFIX_OF_B_HOLD`, `B_PREFIX_OF_A_HOLD`, and `DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD`. Common-prefix counts, suffix sizes, original highwater heads, repeated cross-suffix challenges, conflicting same-custodian proof hashes and divergent enrollment digests are reported.
- Cross-suffix counts are observations, not authority. Every output includes `both_retained=true`, `independent_witnesses=0`, `admission=DENY`, `winner=NONE` and `recovery_authorized=false`.
- An end-to-end **structural** regression constructs canonical synthetic SAPPHON-298 rows with real SHA-256 ancestry, requires native SAPPHON-298 audit/readback, verifies identical histories, both prefix orientations, divergent suffixes, cross-fork nonce reuse, stale anchor after restoring a valid old prefix, tampered/missing anchors, and corrupted ancestry.

## Honest evidence boundary
- Unlike SAPPHON-298's signed integration, the new SAPPHON-299 regression uses **synthetic structural ledger fixtures** for fast, exact ancestry qualification. It does **not** generate new Ed25519 signatures or reverify historical signatures when comparing. The real signed append chain was qualified in SAPPHON-298; a locally modified but rehashed ledger cannot be excluded by source-owned structural audit alone.
- Two local directories and self-hashed detached files are **not independent custodians** or authenticated external anchors.
- A sufficiently privileged actor can replace both archives and both detached anchors; a valid source-owned chain is not proof of external immutability.
- No global authenticated nonce highwater, trusted timestamp, identity enrollment authority, hardware custody, remote quorum, recovery, lock clearance or fork winner is established.
- SAPPHON-298 creates an advisory lock file during audit; neither original signed-challenge ledger is changed by SAPPHON-299.

**independent_witnesses 0 · independent_admission DENY · winner NONE · recovery_authorized false · decision HOLD.**

`{{i}} .dlw`

Past retains both source-owned archives. Present compares their exact ancestry. Future refuses unearned authority.
