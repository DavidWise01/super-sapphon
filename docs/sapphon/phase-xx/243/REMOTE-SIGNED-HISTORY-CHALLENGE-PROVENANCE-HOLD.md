# SAPPHON-243 — Remote Signed-History Challenge Transport & Provenance HOLD

## Verified predecessor
SAPPHON-242 final [Actions run 46196886011](https://github.com/DavidWise01/super-sapphon/actions/runs/46196886011) and [Pages run 46196885259](https://github.com/DavidWise01/super-sapphon/actions/runs/46196885259) completed SUCCESS on commit `3cf9c6196893a0059abc7f286c6521bf04425cce`.

## Implemented
- `tools/sapphon_243_remote_challenge_transport.py`: HTTPS POST challenge-client interface for both complete signed competing histories. Challenges bind a fresh random nonce, candidate identity and expected complete signed-session digest; signed Ed25519 reply envelopes bind the nonce and return the full candidate.
- The transport imposes HTTPS shape validation, no HTTP redirect, size limits, TLS verification by the platform HTTPS handler and a network timeout. URL shape validation **does not pin DNS to a connected IP** and therefore is not a comprehensive SSRF defense; deployment requires externally restricted network egress.
- Each received signed envelope is checked against the expected caller-supplied key, original SAPPHON-230 complete signed history, expected candidate ID, nonce and session-set digest. Both fully signed original histories and their responses are preserved without election of a winner.
- `tools/test_sapphon_243_remote_challenge_transport.py`: 16 synthetic/mock-transport tests for valid readbacks, nonce substitution and repetition, signer mismatch, candidate substitution, absent endpoint, malformed JSON/envelope, unreachable endpoint, private-IP URL, and no-promotion invariant.
- `.github/workflows/sapphon-243-remote-challenge.yml`: replays the 16 tests and exports a report containing both complete synthetic Ed25519-signed histories and mock transport readback evidence.

## Important boundary
**No independently operated custodian challenge endpoint was available or contacted in this qualification.** The HTTPS POST implementation supports future real integration, but hosted CI runs a mocked transport. Two independently named HTTPS endpoints or source-owned signing keys must not be interpreted as two independent custodians. The GitHub Actions evidence proves local protocol behavior only.

An independently provisioned custodian must prove authenticated custody key ancestry, accept a verifier-generated nonce over an egress-restricted channel, return complete unmodified signed histories after independently controlled storage and machine restart, and expose a durable monotonic highwater with retained conflicting branches. Even then recovery requires a separate non-destructive authorization policy; this phase never authorizes recovery.

## Gates
| Requirement | State |
|---|---|
| SAPPHON-242 final hosted qualification and Pages | VERIFIED SUCCESS |
| HTTPS POST challenge client | COMMITTED |
| 16 adversarial mocked-transport cases | AUTHORED; HOSTED EXECUTION TO VERIFY |
| Both source-owned complete signed histories | PRESERVED IN SOURCE VERIFIER |
| Real independent remote challenge execution | NOT PERFORMED |
| Authenticated independent witness count | 0 |
| External custody, restart retention, authenticated UTC | HOLD |
| Global anti-rollback and recovery | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes; present challenges; future reserves. Neither endpoint names nor signed test responses grant recovery authority.**
