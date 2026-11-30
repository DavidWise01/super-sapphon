# SAPPHON-321 — Detached Historical Receipt Checkpoint Exchange, Two-Copy Reconciliation & Coordinated Replacement HOLD

## Verified predecessor
SAPPHON-320 final `a64d9f1e3834f457b09e040c2ac4e0ececeedfee`; [native Rust CI 46503776118](https://github.com/DavidWise01/super-sapphon/actions/runs/46503776118) SUCCESS; [GitHub Pages 46503774304](https://github.com/DavidWise01/super-sapphon/actions/runs/46503774304) SUCCESS.

## Native Rust
- `rust/sapphon-321` compares two separate caller-retained SAPPHON-320 checkpoint/reference pairs against one live, native-SAPPHON-319-audited receipt ledger.
- `reference <A|B> <checkpoint320> stdout` emits a canonical two-line SHA-256 self-hashed, detached reference binding exact checkpoint bytes, slot, row count, SHA-256 chain head and session challenge.
- `compare <rust320> <rust319> <archive319> <current_tip319> <cpA> <refA> <cpB> <refB>` independently validates both checkpoints' exact canonical fields and their slot-typed detached references; runs SAPPHON-320 native `verify` against each checkpoint's own session challenge; revalidates the historical prefix against the same latest SAPPHON-319 archive and source-owned detached tip.
- Results: `MATCHED_RECEIPT_CHECKPOINT_ANCESTRY_HOLD`, `A_ANCESTOR_OF_B_HOLD`, `B_ANCESTOR_OF_A_HOLD` and `CROSS_SESSION_CHALLENGE_DISAGREEMENT_HOLD`. Any result is observational and maintains HOLD.
- Regression checks two matching copies, both ancestor directions, append-only extension, distinct challenges, wrong slot, altered reference and checkpoint, rollback and coordinated rewriting. An attacker able to replace both retained checkpoints and their references as well as the underlying receipt archive can create matching locally self-consistent claims.
- The verifier compares against one source-owned current archive; it does not implement an atomic cross-host or multi-controller election. A matching pair of caller-held references is NOT two verified independent witnesses.

## Limits
- The Python regression uses canonical synthetic SHA-256-valid SAPPHON-319 ledger records to isolate historical prefix comparison. No new Ed25519 signing authority or independently held outside key was introduced. Prior SAPPHON-318/319 qualify the actual signed receipt path.
- Caller-retained detached references are self-hashed but not remotely authenticated or protected from same-controller rewriting. A controller controlling the entire set of archive and retained copies can rewrite and re-seal all files without detection in this source-owned boundary.
- No independently authenticated custodians, quorum authority, winner selection, admission, settlement, quarantine release or recovery.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains both signed-receipt checkpoints. Present compares their ancestry without selecting a winner. Future requires custody beyond the source controller.
