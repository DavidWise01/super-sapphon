# SAPPHON-251 — Persistent Nonce Ledger, Enrollment Pin Gate & Recovery HOLD

## Verified predecessor
SAPPHON-250 final hosted [Actions 46211613784](https://github.com/DavidWise01/super-sapphon/actions/runs/46211613784) and [Pages 46211613382](https://github.com/DavidWise01/super-sapphon/actions/runs/46211613382) completed SUCCESS on commit `acefad5abfa771a5809154f984b457000f402783`.

## SAPPHON-251 implementation
- `tools/sapphon_251_nonce_persistence.py` composes SAPPHON-250's Ed25519-signed challenge-response and highwater verification with a serializable append-only local nonce ledger.
- Each accepted row links its ordinal, parent row SHA-256, custodian label, unique challenge nonce, escrow receipt SHA-256 and checkpoint sequence to a new row SHA-256. The verifier checks row ancestry, ordering, unique nonces, no per-custodian highwater rollback, and exact head/highwater parity.
- Before any append, every challenged custodian must present a matching separately supplied enrollment fingerprint pin and a locally valid signature. The verifier refuses stale nonces from prior persisted rows, missing or inconsistent pins, failed signed requests, over-capacity writes and malformed prior state. On failure it retains the prior ledger and proposes no new rows.
- `tools/test_sapphon_251_nonce_persistence.py`: 16 local tests covering first and second append, persisted nonce replay, highwater rollback, invalid Ed25519 signature, pin mismatch/absence, row hash/parent/head mutation, false highwater, bounded capacity and unconditional no-recovery.
- `.github/workflows/sapphon-251-nonce-ledger.yml` runs the tests and uses two separate Python processes to load a source-owned JSON nonce ledger and append a second fixture round, retaining all six entries and resulting local evidence.

## Independent custody boundary
- The test's enrollment pin inventory is source-owned, not an out-of-band authenticated independent custodian trust root.
- **Local** nonce persistence detects replay only while the local ledger survives. Restoring both the ledger and application state can erase previously consumed nonces; external durable highwater and nonce custody have not been proven.
- This qualification does not execute a remote live custodian challenge, authenticate UTC, observe a physical restart or retrieve complete original signed histories from external independent custody. Source-controlled fixture operators, even with distinct synthetic keys, are not independent witnesses.
- All outputs retain `independently_authenticated_witnesses=0`, `NO_WINNER_SELECTED`, `recovery_authorized=false`, and `lock_cleared=false`. No fork winner can be selected by nonce evidence.

## Gate matrix
| Gate | State |
|---|---|
| SAPPHON-250 final hosted CI / Pages | VERIFIED SUCCESS |
| SAPPHON-251 verifier and 16 tests | COMMITTED |
| Cross-process persisted local nonce ledger | CI CONFIGURED; RESULT TO VERIFY |
| Independently authenticated key enrollment | NOT ESTABLISHED |
| Real external custodian nonce replay protection | NOT ESTABLISHED |
| Complete original signed forks independently retained | UNVERIFIED |
| External durable monotonic highwater | HOLD |
| Recovery / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes; present retains signed challenges without replay; future reserves. Local continuity does not create an external witness.**
