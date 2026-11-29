# SAPPHON-264 — Deep DAG Cycle Injection, Cross-branch Replay & Graph Conservation HOLD

## Verified predecessor
SAPPHON-263 final [Actions 46276913158](https://github.com/DavidWise01/super-sapphon/actions/runs/46276913158) and [Pages 46276912573](https://github.com/DavidWise01/super-sapphon/actions/runs/46276912573) completed SUCCESS at `fd9efd10cfe5423f80db4686b89bc80e2243e608`.

## Deep ancestry construction
- `tools/sapphon_264_deep_dag_mutation.py` composes the authoritative SAPPHON-259 dual-signed rotation verifier and locally retains every signed predecessor claim.
- The test graph is `A → B, A → C, B → D, C → D, D → E, D → F, E → G, F → G`. It has eight signed links and two generations of multi-parent ancestry. An ancestral signed equivocation under A is retained and propagated as historical taint to all seven observed labels.
- A cryptographically valid G → A declaration is an attempted long cycle but is not promoted to ancestry. A replay of B → D and a source-owned signed renamed, unobserved X → G declaration are independently preserved in a forensic attack register.
- The auditor distinguishes signed attempt from qualified edge, detects a path-closing ancestor cycle, disallows duplicate declarations, and rejects omitted qualified links or observed-fork loss. The original A contradiction remains a permanent immutable observation.
- A canonical evidence fingerprint is derived from sorted qualified graph edges, signed receipt identities, sorted historical conflicts and complete transitive historical taint. Reordering the rotation declarations must not alter this graph fingerprint.
- Each stage retrieves both complete synthetic SAPPHON-241 competing fork bodies with bounded remote HTTPS and exact byte pins. Both branches remain retained and unselected.
- `tools/test_sapphon_264_deep_dag_mutation.py` defines 16 negative controls. `.github/workflows/sapphon-264-deep-dag.yml` executes the regressions and a hosted full remote readback/graph permutation qualification, preserving the forensic evidence artifact.

## Trust boundary
All custodian labels, keys, rotations, injected declarations and network readbacks are source-owned synthetic observations. Signature validity does not establish independent trust, out-of-band key enrollment, durable external highwater, separate custodian administration or authenticated UTC. The remotely acquired complete SAPPHON-241 source-owned fork histories are not proof of independent retention of the complete original signed SAPPHON-230 histories.

Cycle and replay declarations are retained for observability, but are never accepted into the qualified rotation DAG. No automatic fork winner, custody promotion or recovery authority is implemented.

**Witnesses independently authenticated = 0; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Gate matrix
| Gate | Status |
|---|---|
| SAPPHON-263 final hosted Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-264 verifier and 16 adversarial tests | COMMITTED |
| Hosted deep DAG, mutation, long-cycle and fork readback qualification | CONFIGURED; RESULT TO VERIFY |
| Independent custodian and externally durable highwater | NOT ESTABLISHED |
| Independently authenticated witness roots | 0 |
| Fork winner, recovery or lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes every signed conflict. Present preserves every qualifying parent and hostile claim separately. Future reserves. A reordered graph cannot launder its ancestry.**
