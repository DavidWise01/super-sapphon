# SAPPHON-260 — Chained Signer Rotation, Identity Laundering & Transitive Equivocation HOLD

## Verified predecessor
SAPPHON-259 final hosted [Actions 46270934007](https://github.com/DavidWise01/super-sapphon/actions/runs/46270934007) and [Pages 46270933856](https://github.com/DavidWise01/super-sapphon/actions/runs/46270933856) both completed SUCCESS at `aa12cbd4b6033871ca85cd30856d8fe9859e1d81`.

## Implementation
- `tools/sapphon_260_transitive_rotation.py` composes the dual-signed SAPPHON-259 authoritative rotation verifier with a required source-owned A → B → C chain. It conservatively retains *every* signed old and new receipt, checks each chain edge against locally valid old/new Ed25519 signing keys, exact envelope SHA-256 pins and incrementing claimed escrow epoch.
- No silently inserted custody identity is accepted as a successor of an observed signed-history root. A missing, forged, replayed or disconnected edge produces an explicit fault. A cycle, identity substitution or missing rotation endpoint cannot transfer trust.
- A historical same-height signed contradiction at identity A persists as inherited historical taint at B and C, even when each successive identity has a later claimed signed checkpoint. This **attribution** is not proof of independently administered custody.
- Every stage reuses the bounded readback verifier for both complete, conflicting, source-owned synthetic SAPPHON-241 fork histories, preserving both terminal histories and refusing automatic fork winner selection.
- `tools/test_sapphon_260_transitive_rotation.py` supplies 16 adversarial cases and `.github/workflows/sapphon-260-transitive-rotation.yml` qualifies them on the hosted GitHub runner, retaining an evidence artifact.

## Hard qualification limits
Old and new signing keys, source ancestry, identity names and all alleged escrow epochs are generated within one **source-owned synthetic** test environment. Valid paired signatures prove correspondence to those keys and payloads, not third-party identity, out-of-band trust anchor enrollment, operator separation, actual external retention or protection from common-administrator rollback.

Readbacks for both complete forks use the same owner-controlled GitHub ancestry. The observed SAPPHON-241 synthetic forks are not independent custody of the original complete signed SAPPHON-230 session histories. Physical custodian restart, genuinely durable outside highwater, secure externally issued nonce and authenticated UTC are not established.

All results must keep `independently_authenticated_witnesses=0`, `reconciliation=NO_WINNER_SELECTED`, `recovery_authorized=false`, `lock_cleared=false`, `decision=HOLD`. No cleanup of contradictory signed evidence is permitted.

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-259 final Actions + Pages | VERIFIED SUCCESS |
| SAPPHON-260 transitive verifier | COMMITTED |
| 16 dual-signed rotation/ancestry regressions | AUTHORED |
| Hosted live source-owned fork readbacks | CONFIGURED; EXECUTION TO VERIFY |
| Historical contradiction inherited A → B → C | DESIGNED; HOSTED RESULT TO VERIFY |
| Independently authenticated custody roots | 0 |
| External independent durable highwater | UNVERIFIED |
| Recovery and lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present binds ancestry and preserves permanent fault history. Future reserves. A new label cannot launder old signed contradictions.**
