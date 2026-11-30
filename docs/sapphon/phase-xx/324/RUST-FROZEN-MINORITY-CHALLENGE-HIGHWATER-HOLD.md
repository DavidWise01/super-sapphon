# SAPPHON-324 — Frozen Minority Challenge Replay & Retained Outside-Reference Comparison HOLD

## Qualified predecessor
SAPPHON-323 final commit `180f0e2c34d7236ffc32857c7ab6dd2e77584f6b`; [final Rust CI 46518752923](https://github.com/DavidWise01/super-sapphon/actions/runs/46518752923) SUCCESS; [Pages deployment 46518751518](https://github.com/DavidWise01/super-sapphon/actions/runs/46518751518) SUCCESS.

## Native Rust
- `rust/sapphon-324` implements a persistent, bounded 1,024-entry challenge register over the frozen C-minority SAPPHON-323 ancestry assessment. Each successful source-owned observation is bound to a caller-supplied challenge and a **caller-pinned** SHA-256 digest of the original SAPPHON-323 minority freeze.
- `observe <registry> <expected_head64> <outside_freeze_sha256> <challenge64> <rust323> <freeze323> <original_cpC> <original_refC> <rust322> <rust320> <rust319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` acquires an advisory Linux lock and validates the complete previous sequence/hash chain, the exact expected highwater, nonce uniqueness, fixed original C freeze digest across all history, and a native-SAPPHON-323 minority assessment over each three-copy state. It checks result security fields and rechecks the source-owned freeze/assessment before appending a canonical SHA-256-chained row.
- `audit <registry> [expected_head]`, `capture <registry> stdout`, `readback <registry> <anchor>` expose local structural ancestry and detached source-owned highwater comparison.
- Every observation and rejection preserves `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

## Adversarial regression
- Uses synthetic, SHA-256-valid SAPPHON-319 receipt rows with native 319/320/322/323/324 binaries. No new historical Ed25519 signature independence is claimed.
- Retains two distinct challenges across successive minority observations while A/B have been coordinately rewritten and original C stays frozen. Rejects challenge replay across process restarts and stale expected ledger tips.
- Rejects a substituted freeze against the original caller-retained fingerprint, detects current highwater rollback against a detached anchor, and rejects minority-C replacement against the unchanged C ancestry.
- Shows that a hostile controller controlling *both* original historical material and the caller-supplied outside digest can create a newly consistent source-owned world. No external authenticator, protected remote source or independent custody is implemented.

## Trust boundary
- The so-called outside pin is a **caller-provided expected SHA-256**; no off-host pin-retention service or external source is contacted. It is not an independently authenticated outside witness.
- The challenge is supplied by the caller, not an authenticated separate issuer. Advisory `flock` is for cooperating local processes only; these checks are not an atomic distributed transaction. Historic receipt signatures are not cryptographically reverified on every audit.
- A valid local signed or hashed record cannot authorize quorum, branch winner or recovery.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains an unchanged minority. Present consumes a new challenge once. Future demands an independently held historical reference.
