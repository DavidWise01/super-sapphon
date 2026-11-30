# SAPPHON-310 — Three-Session Checkpoint Reconciliation, Minority Preservation & No-Quorum HOLD

## Verified predecessor
SAPPHON-309 final `47af3293db46072320654636bfcda6f70e287de6`; [Rust CI 46457673731](https://github.com/DavidWise01/super-sapphon/actions/runs/46457673731) SUCCESS and [Pages 46457672834](https://github.com/DavidWise01/super-sapphon/actions/runs/46457672834) SUCCESS.

## Native Rust
- `rust/sapphon-310` extends two checkpoint comparisons to three source-owned checkpoints A, B, C.
- CLI `triangulate <rust309> <rust308> <rust307> <archive> <current_tip> <cpA> <refA_A> <cpB> <refB_A> <refB_B> <cpC> <refC_B>`. B requires both A-slot and B-slot references because native 309 enforces slot-specific retained-reference binding.
- Invokes native SAPPHON-309 three times (AB, AC, BC), retaining classifications, rows, heads, challenge digests. SAPPHON-309 calls native 308 and 307 to verify both checkpoint ancestors against the current audited archive tip.
- Validates all mandatory HOLD fields in each upstream response, checks pair classifications are consistent with rows/heads/challenges, and rejects mismatched observations of the same checkpoint across pairs.
- Classifies `THREE_MATCHED_CHECKPOINTS_HOLD`, `TWO_MATCHED_ONE_DISTINCT_NO_QUORUM_HOLD`, `THREE_DISTINCT_CHECKPOINT_PREFIXES_HOLD` and `THREE_SESSION_CHALLENGE_DISAGREEMENT_HOLD`. A structural majority remains non-authoritative; the minority and mismatched challenges are always retained.
- Native regression uses synthetic SHA-256-valid structural SAPPHON-307 history; tests three exact references, each valid prefix ordering, two matching plus a minority, three distinct prefixes, mismatched challenges, stale references, rollback, and coordinated history-plus-reference replacement.

## Qualification boundaries
- Three checkpoint references and even three different claimed controller labels are **not three independent authenticated witnesses**. External custody, authenticated identity and protected monotonic highwater remain unverified.
- No new Ed25519 signatures are generated or revalidated in this regression; the signed-receipt logic is qualified in earlier SAPPHON-306/307 phases and structural ancestry is rechecked here.
- A single privileged controller that rewrites the ledger, all three checkpoints, and every retained local reference can create a new self-consistent apparent agreement. Preserving an unchanged outside-scope reference is a necessary precondition for detecting it.
- Cross-pair process invocations are not an atomic distributed snapshot. Consistent head readback narrows observed discrepancies but cannot defend against malicious rollback-and-restore between invocations.
- No quorum admission, custody certification, recovered branch selection, winner, quarantine clearance or recovery authorization.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains every checkpoint. Present triangulates ancestry. Future is not chosen by a source-owned majority.
