# SAPPHON-323 — Frozen Minority C Survival Across Reconciliation Sessions HOLD

## Qualified predecessor
SAPPHON-322 final commit `ed7590d02a65269cb26c91b28f28ec2b541291a6`; [Rust CI 46511624460](https://github.com/DavidWise01/super-sapphon/actions/runs/46511624460) SUCCESS and [Pages 46511621611](https://github.com/DavidWise01/super-sapphon/actions/runs/46511621611) SUCCESS.

## Native Rust implementation
- `rust/sapphon-323` adds an immutable-looking, **caller-retained but not independently authenticated** historical minority-C freeze over SAPPHON-322 three-copy six-direction ancestry reconciliation. Older phases remain unchanged.
- `freeze <original_cpC320> <original_refC322> <nonce64> stdout` emits a canonical two-line SHA-256 self-hashed freeze binding exact original C checkpoint and detached reference bytes plus a challenge. This is a reference manifest, not external authentication.
- `assess <freeze323> <original_cpC> <original_refC> <rust322> <rust320> <rust319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` checks frozen bytes and their canonical freeze, invokes native SAPPHON-322 reconciliation, then separately invokes native SAPPHON-320 to check **the original C prefix** against the current C archive and detached current C tip. This prevents replacing a minority checkpoint with an attacker-rewritten checkpoint while retaining the original freeze.
- Native result is `FROZEN_MINORITY_C_SURVIVES_HOLD` with the three-copy classification, independent witness count zero, no quorum, no admission and no recovery.
- The test first retains exact original C across a coordinated A+B rewrite; detects A/B as a matching source-owned fork vs unchanged C; rewrites C and verifies the original C ancestry is rejected. It then substitutes frozen checkpoint/reference bytes and verifies the original frozen manifest refuses them.
- Finally it substitutes every local archive, checkpoint, reference and freeze; that resulting internally consistent source-owned world passes the verifier but **still has zero independently authenticated witnesses**.

## Verification boundary
- Native ancestry uses actual SAPPHON-319/320/322 SHA-256 structural verification. Python regression uses synthetic hash-valid canonical SAPPHON-319 entries, not new Ed25519 signatures. Historical signatures were tested in predecessors, not reauthenticated per row by this phase.
- All references in CI are caller-controlled synthetic files. No true outside trust anchor, externally held minority record, protected monotonic timestamp, cross-host atomic transaction, independently authenticated custodian or recovery is established.
- Multiple agreeing copies do not constitute independent quorum. Every result retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past retains the frozen minority. Present confronts rewritten majority ancestry. Future awaits an independently protected witness.
