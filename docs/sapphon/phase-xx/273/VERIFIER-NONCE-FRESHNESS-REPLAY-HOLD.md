# SAPPHON-273 — Verifier Nonce Provenance, Signed Reply Replay & External-Custody HOLD

## Verified predecessor
SAPPHON-272 final hosted [Actions 46287868002](https://github.com/DavidWise01/super-sapphon/actions/runs/46287868002) and [Pages 46287867973](https://github.com/DavidWise01/super-sapphon/actions/runs/46287867973) both completed SUCCESS at `635604d85b76afa1f3a413c934b0ecc52712e761`.

## Implementation
- `tools/sapphon_273_nonce_freshness.py` retains multiple source-owned simulated verifier challenge rounds with full signer public key, canonical signed challenge payload, source-owned key pin, challenge nonce, sequential index and signed target epoch-13 checkpoint SHA-256. The supplied expected nonce sequence is checked independently of signature validity, and the signed challenge is explicitly bound to each round.
- Each response signs the exact custodian identity, challenge nonce, checkpoint receipt SHA-256, and claimed retained byte digest. The audit detects validly signed but **stale responses** when a prior round's bytes are replayed under a newer challenge, as well as exact response replay and duplicate/mutated verifier challenges.
- An example has **two signature-valid verifier challenges** and **six cryptographically valid source-owned custodian responses**, yet one response is a verbatim copy from the earlier round. The replay is flagged despite valid Ed25519 verification, because it is not bound to the newer nonce.
- Fake verifier nonce provenance, altered challenge sequence, key-pin substitution, forged responses, wrong target checkpoint, unavailable custodian and claimed retained-byte digest substitution are retained as faults. A digest claim cannot prove the byte content exists without independent, exact external readback. The mocked nonce challenge is **not** an authenticated independently issued live challenge.
- SAPPHON-272's complete source-owned enrollment and fork evidence is preserved, as are both competing epoch-11 checkpoint histories, the original historical contradiction, and both complete synthetic SAPPHON-241 remote fork-body readbacks.
- `tools/test_sapphon_273_nonce_freshness.py` defines 16 regression tests. `.github/workflows/sapphon-273-nonce-freshness.yml` executes them and archives full negative-control evidence, including signed challenges and source-owned remote fork readbacks.

## Strict verification boundary
Every verifier key, nonce expectation, custodian response, alleged third-party enrollment and retained-byte digest is controlled by the same source-owned fixture environment. A local challenge signature can verify cryptographic correspondence only; it does not demonstrate nonce issuance outside the operator's control, independent enrollment, third-party custody, exact independently retained bytes, authenticated UTC, durable outside highwater, or actual physical restart. The two complete synthetic SAPPHON-241 fork histories share the same owner-controlled GitHub ancestry and are not independently retained originals of the complete SAPPHON-230 signed session history.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-272 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-273 nonce freshness verifier + 16 tests | COMMITTED |
| Hosted six-signature, two-challenge replay and full fork readbacks | CONFIGURED; RESULT TO VERIFY |
| Independently issued challenge / verifier-controlled external nonce provenance | NOT ESTABLISHED |
| Independent exact byte retention / enrolled custodians | UNVERIFIED |
| Recovery, fork resolution and lock clearance | HOLD |

`{{i}} · .dlw`

**Past observes every response. Present tests freshness against the actual challenge it claims. Future reserves. A valid signature on an old nonce is not a current custody proof.**
