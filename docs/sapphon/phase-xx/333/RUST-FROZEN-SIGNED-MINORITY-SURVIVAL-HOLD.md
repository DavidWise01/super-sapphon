# SAPPHON-333 — Frozen Signed-Challenge Minority C Survival Across Three-Copy Sessions HOLD

## Verified predecessor
SAPPHON-332 final `1d6be1cc18b543205b0b01948e707955340fd31b`; native Rust [run 46549928349](https://github.com/DavidWise01/super-sapphon/actions/runs/46549928349) successful, Pages [run 46549928102](https://github.com/DavidWise01/super-sapphon/actions/runs/46549928102) successful.

## Native Rust
- New dependency-free `rust/sapphon-333` preserves the original C signed-challenge historical checkpoint and its slot-bound SAPPHON-332 source-owned reference across successive source-owned three-copy sessions.
- `freeze <original_checkpointC330> <original_referenceC332> <nonce64> stdout` produces a canonical two-line self-hashed frozen minority manifest binding exact checkpoint and reference bytes, caller session challenge and permanent HOLD security fields.
- `assess <freeze333> <original_cpC> <original_refC> <rust332> <rust330> <rust329> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` rechecks the original frozen manifest, invokes native SAPPHON-332 across all three historical signed-challenge archives, then separately verifies the **original** C checkpoint against C's current native-SAPPHON-329-audited history through native SAPPHON-330. This distinguishes original minority preservation from an attacker swapping in a newly valid C checkpoint.
- A matching rewritten A/B pair may fork from original C and never creates a quorum. If C itself is rewritten, its original prefix fails. A substituted caller-owned freeze or original C checkpoint fails against the unchanged freeze manifest.
- Freshly replacing all three source-owned archives and *also replacing the original C freeze and both checkpoints/references* can create another locally consistent world. That demonstrates the need for actual outside custody, not independent witness satisfaction.

## Regression boundary
- Native Rust 329–333 tests and builds, plus Python adversarial regression covering 3 equal signed-histories, six ancestry directions, valid descendant, A/B coordinated rewrite against frozen C, later C rewrite, altered or wrong-slot references, stale current tip, and full local re-pinning.
- The Python structural fixture uses synthetic SHA-256-valid SAPPHON-329 ledger rows to isolate ancestry. It does not freshly reauthenticate Ed25519 signatures of every historical signed challenge. Earlier SAPPHON-329/330 workflow qualifications covered actual signed challenge issuance.
- The frozen manifest and all references are source-owned caller-held files. This is not an off-host custodian or separately authenticated witness. No distributed atomic snapshot, authentic outside pin service, cryptographically proven organizational identity independence, quorum, winner or recovery.
- Every success retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past keeps the signed minority. Present confronts a rewritten majority with six comparisons. Future demands protected custody beyond the controller's reach.
