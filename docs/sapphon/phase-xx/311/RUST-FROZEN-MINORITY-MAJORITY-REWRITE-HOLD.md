# SAPPHON-311 — Frozen Minority Evidence, Coordinated Majority Rewrite & Quorum HOLD

## Verified predecessor
SAPPHON-310 final commit `d8bfc9fc68d8bef69ae3ebfab9a916b7e19be76a`; [native Rust CI 46461168809](https://github.com/DavidWise01/super-sapphon/actions/runs/46461168809) SUCCESS; [Pages 46461167552](https://github.com/DavidWise01/super-sapphon/actions/runs/46461167552) SUCCESS.

## New Rust implementation
- `rust/sapphon-311` evaluates three separately supplied SAPPHON-307 receipt histories, native SAPPHON-308 checkpoint ancestry and detached current tip, against an unchanged caller-retained freeze manifest.
- `freeze <cpA> <tipA> <cpB> <tipB> <cpC> <tipC> stdout` produces a canonical, self-hashed four-line source-owned freeze with exact SHA-256 digests of all three checkpoint files and corresponding tip anchors.
- `assess <rust308> <rust307> <freeze> <archiveA> <tipA> <cpA> <archiveB> <tipB> <cpB> <archiveC> <tipC> <cpC>` strictly parses the freeze, runs native 308 verification for each history, flags changed checkpoint and tip references, and retains the complete vector of three heads, challenges and row counts.
- The synthetic regression begins with three identical, valid hash-linked source-owned histories. An attacker rewrites **A and B** to a new mutually agreeing history, including new local checkpoints and detached tips, while C and the original freeze manifest are retained unchanged.
- The output `TWO_REWRITTEN_MATCH_ONE_FROZEN_MINORITY_HOLD` records the majority agreement and the surviving minority, without selecting a winner or granting any authority.
- The same test then replaces the caller-retained freeze manifest with a new locally consistent version. All local reference comparisons can pass, but **independent_witnesses remains 0**. Tampered freeze formats and old checkpoints over changed source-owned logs are rejected. Complete replacement of all three histories is also tested.

## Security boundary
- The freeze manifest is self-hashed and caller retained. It is NOT an authenticated external custodian, protected monotonic checkpoint, remote identity or independent witness.
- Two-of-three structural agreement does not establish that any controller is distinct, independently operated or honest. The minority is retained but not automatically declared correct.
- This phase uses synthetic SHA-256-valid SAPPHON-307 ledger entries, not fresh independently signed Ed25519 receipts. Prior SAPPHON-306/307 phases cover signature qualification.
- Native 308 checks happen sequentially, not atomically across hosts. Hostile rollback and restore between observations, compromise of the manifest holder, or simultaneous source rewrite is not excluded.
- No branch winner, quorum, admission, source-controller attestation, quarantine release or recovery authorization is implemented.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past is frozen evidence. Present is majority challenged. Future requires truly independent custody.
