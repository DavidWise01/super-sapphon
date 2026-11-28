# SAPPHON-242 — Complete Signed-History Verification, Fresh Fork Challenge & Custody HOLD

## Verified predecessor
SAPPHON-241 final [Actions 46196375452](https://github.com/DavidWise01/super-sapphon/actions/runs/46196375452) and [Pages 46196375031](https://github.com/DavidWise01/super-sapphon/actions/runs/46196375031) completed SUCCESS at commit `3fbb3be8e2c551fbc6964383d34af515f99d883f`.

## Implementation
- `tools/sapphon_242_signed_history_readback.py` reuses the SAPPHON-230 cryptographic complete-session verifier, including Ed25519-signed terminal session heads and full ACK/session ancestry, rather than relying solely on SAPPHON-241's simplified synthetic branch record format.
- All competing valid signed candidates and their complete original bytes are retained. Both source-owned challenge nonces bind expected session-set SHA-256 and a readback including the complete signed candidate.
- Mutation, nonce mismatch or reuse, substituted complete history, stale or altered signed original, duplicate readback, wrong expected digest, missing branch and invalid candidate inventory remain explicit blockers.
- `tools/test_sapphon_242_signed_history_readback.py` defines 14 adversarial synthetic cases.
- `.github/workflows/sapphon-242-signed-history.yml` independently runs these tests on GitHub and archives a source-owned full signed fork preservation record, if successful.

## Trust boundary
The two locally generated full histories are cryptographically verifiable against keys supplied with the test provenance. These are regression fixtures. Fresh source-owned nonces do not prove any external challenge transport, actual remote byte readback, independent custodian key provisioning, separate physical retention, machine-restart survival or a global highwater. This work is a cryptographic full-history qualification and not an independent custody demonstration. The original SAPPHON-230 complete signed fork assessment remains the verified predecessor logic.

A future independent witness test must fetch BOTH actual retained complete signed histories after a fresh challenge from a different administrative domain, verify original signatures and byte hashes, link checkpoint ancestry, and preserve conflicting branches without automatic selection. No recovery authority is granted by this code.

## Phase status
| Gate | Result |
|---|---|
| SAPPHON-241 final CI / Pages | VERIFIED SUCCESS |
| Full signed session verifier | COMMITTED |
| 14 adversarial challenge cases | AUTHORED; HOSTED RESULT TO VERIFY |
| Both complete signed competing histories | SOURCE-OWNED FIXTURES |
| Actual independent remote custody readback | NOT PERFORMED |
| Three independent authenticated witnesses | 0 |
| External durable monotonic highwater | HOLD |
| Recovery / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present authenticates. Future reserves. No history is discarded.**
