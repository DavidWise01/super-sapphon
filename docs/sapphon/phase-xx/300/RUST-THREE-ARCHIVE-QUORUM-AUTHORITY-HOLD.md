# SAPPHON-300 — Three-Archive Reconciliation, Agreement Claims and Quorum Authority HOLD

## Qualified predecessor
SAPPHON-299 final commit `13aad6dc7bc6a4c77aa5aed3c3376450acc0c4b5`; [Rust CI run 46429101330](https://github.com/DavidWise01/super-sapphon/actions/runs/46429101330) SUCCESS and [GitHub Pages 46429100529](https://github.com/DavidWise01/super-sapphon/actions/runs/46429100529) SUCCESS.

## Native Rust implementation
- New native Rust binary `sapphon-300`. CLI `reconcile <rust299> <rust298> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC>`.
- Invokes SAPPHON-299 three times: AB, AC and BC. SAPPHON-299 in turn invokes SAPPHON-298 native hash-chain `audit` and separately retained detached `readback` for each archive.
- Refuses conflicting per-archive head or row-count observations across the pairs, inconsistent pair classification, missing/stale anchors and corrupt hash ancestry. These checks catch observed changes, not malicious transient concurrent rollback.
- Reports `THREE_IDENTICAL_SOURCE_OWNED_HOLD`, `A_B_AGREE_C_UNSELECTED_HOLD`, `A_C_AGREE_B_UNSELECTED_HOLD`, `B_C_AGREE_A_UNSELECTED_HOLD`, `THREE_WAY_ANCESTRY_OR_PREFIX_UNRESOLVED_HOLD`, or `THREE_MUTUALLY_DIVERGENT_HOLD`. All pairwise classifications, common-prefix sizes, row counts, highwater heads and cross-pair repeated challenge observations are preserved.
- No plurality or majority vote is promoted into authority. Every output is marked `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false` and `decision=HOLD`.
- Native integration uses structural SHA-256-valid SAPPHON-298 synthetic fixtures. It tests three identical histories; each two-of-three agreement orientation; three divergent signed-claim *shapes*; a prefix against two divergent suffixes; repeated nonce observations; valid-prefix rollback with a retained later anchor; altered anchors; and corrupted ledger ancestry.

## Critical scope and limitations
- The regression fixtures are canonical **structural archive rows**, NOT newly signed Ed25519 evidence. SAPPHON-299/298 compare and audit structural ancestry, not cryptographic signatures on each historical entry. The independent signed append tests belong to SAPPHON-298.
- Two or three separately stored, locally created archives are not independent witnesses; identical hashes do not establish identity independence. The same privileged actor can control every source-owned directory and all detached anchors.
- A self-hashed detached anchor is not authenticated remote custody. A same-controller three-way rewrite of archives and their anchors can evade local checking.
- The three paired observations are not an atomic distributed snapshot and cannot defend against hostile rollback-and-restore races outside the read windows.
- No consensus quorum, branch selection, recovery, quarantine release, lock clearance, trusted external timestamp, immutable remote custody or independent admission is provided.

**Independent witnesses 0 · quorum authority NONE · admission DENY · winner NONE · recovery false · decision HOLD.**

`{{i}} .dlw`

Past retains every branch. Present triangulates but never elevates a majority into custody. Future remains unselected.
