# SAPPHON-239 — Cross-Restart Replay, Signer Rotation & Signed Fork Preservation HOLD

## Verified predecessor
SAPPHON-238 final hosted [Actions 46190272066](https://github.com/DavidWise01/super-sapphon/actions/runs/46190272066) and [Pages 46190272087](https://github.com/DavidWise01/super-sapphon/actions/runs/46190272087) completed SUCCESS on commit `bdd38c10a00c669c9464cfb5d4b9aa02d410a0eb`. These are source-owned test and deployment verification, not proof of independent custody.

## SAPPHON-239 implementation
- `tools/sapphon_239_replay_rotation_forks.py` audits signed detached checkpoints, maintains a **proposed** session-local checkpoint highwater and set of observed SHA-256 checkpoint hashes, and rejects replayed checkpoint bytes or a checkpoint at or below previously observed sequence.
- A new session must explicitly link to the prior proposed highwater. Missing or incorrect predecessor hash remains a blocker. The state is not independently persisted or authoritative; every result sets `replay_state_externally_committed=false`.
- A signer-key rotation between adjacent checkpoints requires a precisely bound transition signed separately by the outgoing and incoming Ed25519 keys. One signature, altered transition bytes, or duplicate rotation candidate does not qualify.
- Multiple cryptographically valid checkpoint hashes at the same checkpoint sequence are retained together, with a no-winner fork disposition. The qualification never erases or promotes a candidate.
- `tools/test_sapphon_239_replay_rotation_forks.py` defines 16 adversarial local regressions: replay, cross-session restart proposal, dual-signature rotation, malformed and replaced signatures, altered binding, counter rewind, valid same-counter forks, malformed checkpoint, bad prior state and deterministic report digest.
- `.github/workflows/sapphon-239-replay-rotation.yml` executes these regressions and emits synthetic qualification artifacts for rotation, replay and preserved fork states.

## Boundaries
A replay-state proposal cannot prevent rollback when an actor can restore the previous input checkpoint and the entire proposed replay-state file. Dual signing does not prove the key owners are independently controlled. A GitHub Actions result cannot prove out-of-band custody, externally persistent monotonic highwater, physical retention, authenticated UTC, or human-authorized recovery. A same-sequence conflict is preserved, not adjudicated.

## Status
| Criterion | Status |
|---|---|
| SAPPHON-238 final hosted workflow | VERIFIED SUCCESS |
| SAPPHON-238 final Pages deployment | VERIFIED SUCCESS |
| SAPPHON-239 replay and rotation verifier | COMMITTED |
| 16 adversarial regression cases | AUTHORED; HOSTED RESULT TO VERIFY |
| Dual-signature synthetic key rotation | IMPLEMENTED; HOSTED RESULT TO VERIFY |
| Signed same-counter fork retention | IMPLEMENTED; HOSTED RESULT TO VERIFY |
| Independent external custodians | 0 VERIFIED |
| External monotonic anti-rollback | HOLD |
| Recovery authority / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present challenges history. Future reserves. Neither witness labels nor local signatures create independent authority.**
