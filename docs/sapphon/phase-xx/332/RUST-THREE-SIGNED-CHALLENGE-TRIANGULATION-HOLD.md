# SAPPHON-332 — Three-Copy Signed Challenge Triangulation & Coordinated Majority Rewriting HOLD

## Verified predecessor
SAPPHON-331 final `49719103b7ddad0c9623cadd096719c701c0b2c8` with [native CI 46549472347](https://github.com/DavidWise01/super-sapphon/actions/runs/46549472347) successful and [Pages 46549470234](https://github.com/DavidWise01/super-sapphon/actions/runs/46549470234) deployed.

## Native Rust stage
- `rust/sapphon-332` compares **three distinct source-owned SAPPHON-329 signed-challenge archive directories** A/B/C, each using its own current SAPPHON-329 detached tip, frozen SAPPHON-330 prefix checkpoint and source-owned SAPPHON-332 slot-specific detached reference.
- `reference <A|B|C> <checkpoint330> stdout` creates a two-line canonical SHA-256 self-hashed reference binding exact original checkpoint bytes, slot, row count, ancestry head and session challenge. It does not authenticate outside custody.
- `triangulate <rust330> <rust329> <checkpointA> <referenceA> <registryA> <tipA> <checkpointB> <referenceB> <registryB> <tipB> <checkpointC> <referenceC> <registryC> <tipC>` verifies every slot's reference and SAPPHON-330 frozen prefix against that slot's native SAPPHON-329 audited archive. It then compares the full canonical archive rows in all six directions AB, BA, AC, CA, BC, CB. Equal history, exact ancestor/descendant and fork are distinguished with no authority implied by a matching pair.
- `THREE_MATCHING_SOURCE_OWNED_HOLD` and `TWO_MATCHING_AB_DIVERGENT_C_HOLD` etc. remain purely observational. No automatic majority election, winner, admission, quorum or recovery is allowed.

## Adversarial CI qualification
- Native Rust tests and release binaries for SAPPHON-329 to 332; Python fixtures use **synthetic SHA-256-valid canonical SAPPHON-329 receipt rows** to test structural ancestry precisely. Fresh Ed25519 historical signature validation is NOT exercised here; actual signed issuances were tested in SAPPHON-329/330.
- Verify three exact matching archives and six `EQUAL` directions; legitimate descendant B and all six directional ancestor relations.
- Coordinated attacker rewrites A and B into the same independently rehashed two-row history. C retains the original one-row checkpoint and source-owned archive. The pair agrees but both **FORK** with C and `majority_is_quorum=false`.
- Original A reference detects the substituted archive; slot swap, changed reference and stale current B tip are rejected. Rewriting C causes its unchanged original checkpoint to reject. Replacing **all three** history archives plus local checkpoints and references creates a locally consistent result that remains non-authoritative with zero independent witnesses. Malformed archive content is rejected before ancestry comparison.

## Security boundary
- No distributed atomic snapshot; each distinct native 330/329 subprocess checks its own source-owned archive. Controller-local hashes can be rewritten together with their retained references.
- Three copies do not prove three independent custodians, signers or operators. No external immutable pin, protected hardware monotonic highwater, independent identity, quorum, winner, admission or recovery.
- Every success retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Three copies preserve what they claim. Six directions expose a fork. Nine boundaries refuse to convert local agreement into sovereignty.
