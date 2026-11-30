# SAPPHON-309 — Detached Checkpoint Exchange, Cross-Session Challenge Continuity & Reference Replacement HOLD

## Qualified predecessor
SAPPHON-308 final `505d4344dc19f0d40f781489fefca074d18effdb`: [Rust CI 46447850645](https://github.com/DavidWise01/super-sapphon/actions/runs/46447850645) SUCCESS; [Pages 46447848259](https://github.com/DavidWise01/super-sapphon/actions/runs/46447848259) SUCCESS.

## Native Rust implementation
- `rust/sapphon-309` implements `reference <A|B> <checkpoint> stdout` to produce a canonical two-line, SHA-256-self-hashed caller-retained reference to the exact bytes of a SAPPHON-308 checkpoint.
- `compare <rust308> <rust307> <archive> <current_tip> <checkpointA> <referenceA> <checkpointB> <referenceB>` validates both canonical references and invokes native SAPPHON-308 verification of each checkpoint against the same current SAPPHON-307 receipt-ledger history.
- It records `MATCHED_CHECKPOINT_ANCESTRY_HOLD`, `A_ANCESTOR_OF_B_HOLD`, `B_ANCESTOR_OF_A_HOLD`, or `CROSS_SESSION_CHALLENGE_MISMATCH_HOLD`. All outcomes remain read-only and explicitly deny quorum, admission, recovery and winner selection. Both references are source-owned.
- Qualification tests same-checkpoint match, forward and reverse checkpoint prefix, distinct challenge nonces, altered/swap-mismatched detached references, valid-prefix rollback against a retained later checkpoint, and substituted history against unchanged checkpoint references.
- Coordinated rewrite test replaces the entire receipt ledger and **both** source-owned checkpoint and reference files. Both locally revalidated forged checkpoints can then agree: an intentionally recorded limitation rather than independent-custody evidence.

## Evidence and authority boundary
- SAPPHON-309 is an observation layer. Native SAPPHON-308 and SAPPHON-307 validate **structural** SHA-256 ancestry; this phase does not reverify historic Ed25519 custody signatures. The regression uses synthetic structurally valid receipt-ledger rows.
- A detached, self-hashed reference held in the same trust domain as the source ledger is not an external attestation, authenticated independent witness, immutable timestamp, or trusted challenge issuer.
- Exact references must be retained **outside the adversary's rewrite set** to detect replacement; if the same controller replaces both references and all source-owned histories, this mechanism cannot establish that fact.
- Separate process native verification calls cannot establish an atomic distributed snapshot or guard against privileged concurrent rollback-and-restore.
- No branch election, independent custody enrollment, quorum authority, challenge admission, quarantine release or recovery permission is implemented.

**independent_witnesses 0 · quorum_authority NONE · admission DENY · winner NONE · recovery false · decision HOLD.**

`{{i}} .dlw`

Past: anchored receipt history. Present: two challenges, two detached references, exact ancestry. Future: authority unearned without separate custody.
