# SAPPHON-263 — Signed Cycle Injection, Parent Replay & Immutable Ancestry HOLD

## Verified predecessor
SAPPHON-262 final [Actions 46275656371](https://github.com/DavidWise01/super-sapphon/actions/runs/46275656371) and [Pages 46275656780](https://github.com/DavidWise01/super-sapphon/actions/runs/46275656780) both completed SUCCESS at commit `553e725565d35f0a8ed1fa395cf4f9c2b61b24a4`.

## Phase 263 implementation
- `tools/sapphon_263_rotation_cycle_injection.py` composes SAPPHON-262's qualified, multi-parent B/C → D DAG with a separate forensic register of every submitted new rotation declaration, including invalid or cryptographically sound but unqualified attempts. The two evidence classes are intentionally never merged.
- In the canonical negative-control fixture, D and A sign a would-be D → A declaration. The key pair can verify, but the rotation lacks a qualifying advancing-epoch receipt at A. Independently of qualification, the declared edge would form a directed ancestry cycle; the forensic audit flags both the attempted cycle and its binding failure, without adding the edge to the approved source-owned DAG.
- The fixture also resubmits a fully qualified B → D declaration verbatim and introduces a separate signed E → D declaration with E absent from the observed custodian receipt inventory. Both are retained as explicit replay or disconnected-parent faults without silently gaining DAG membership.
- Each stage reuses the bounded full-byte verification of both source-owned synthetic SAPPHON-241 competing fork histories. Both remain retained and without selection. The original A historical signed equivocation remains visible at D through the existing B and C edges.
- `tools/test_sapphon_263_rotation_cycle_injection.py` defines 16 negative controls; `.github/workflows/sapphon-263-rotation-cycle.yml` executes these and archives the full signed attack declarations alongside the unchanged valid DAG and both full fork readbacks.

## Trust boundary and safety
All custodian identities, keys, signatures, forged histories, attacked ancestry links, and fork readbacks are source-owned synthetic test artifacts. A valid local Ed25519 signature does not demonstrate a trusted custodian enrollment, independently durable external highwater, actual live network partition, authenticated UTC, or ownership distinct from this repository. The two complete SAPPHON-241 synthetic fork branches remain part of one GitHub ownership ancestry; this is not independent custody of the original complete SAPPHON-230 signed session histories.

The forensic attack register retains malicious claims for detection but **never promotes those claims to trusted ancestry**. No destructive conflict resolution or automatic recovery follows a signature, rotation, or re-merge.

**Independently authenticated witnesses = 0; NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gate
| Gate | Status |
|---|---|
| SAPPHON-262 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-263 cycle forensic verifier | COMMITTED |
| 16 signed cycle, replay and disconnected-parent regressions | AUTHORED |
| Hosted full DAG, attempted cycles and both synthetic fork readbacks | CONFIGURED; RESULT TO VERIFY |
| Independent external custody, durable highwater, authenticated UTC | NOT ESTABLISHED |
| Independent authenticated witness roots | 0 |
| Recovery / fork winner / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes every fork. Present retains even hostile evidence without accepting it. Future reserves. A signed cycle attempt is not a qualified ancestry path.**
