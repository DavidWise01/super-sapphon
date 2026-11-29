# SAPPHON-252 — Whole Nonce-Ledger Rollback Against Retained Signed Escrow HOLD

## Verified predecessor
SAPPHON-251 corrected hosted [Actions 46213021691](https://github.com/DavidWise01/super-sapphon/actions/runs/46213021691) and final [Pages 46213021301](https://github.com/DavidWise01/super-sapphon/actions/runs/46213021301) completed SUCCESS at `afb37977f7908db2eaa74f00f571a61a33576db6`.

## Source implementation
- `tools/sapphon_252_nonce_escrow_rollback.py` compares a restored local SAPPHON-251 append-only nonce ledger with an independently **supplied**, but not independently *authenticated*, newer retained ledger.
- A synthetic Ed25519-signed escrow envelope binds the retained ledger digest, row count, head SHA-256, per-custodian highwaters, an alleged custody epoch, a challenge nonce and raw-byte hashes for both complete synthetic SAPPHON-241 fork histories.
- Detects an older local complete ledger that forms an exact prefix of a longer retained ledger, divergent chains, lost history, malformed digest ancestry, stale receipts, changed fork hashes, key-pin mismatches and absent remote fork byte readbacks. The report retains all local and escrow records and complete observed conflicting fork branches.
- `tools/test_sapphon_252_nonce_escrow_rollback.py` includes 16 adversarial synthetic regression cases.
- `.github/workflows/sapphon-252-nonce-escrow.yml` qualifies these cases and archives a read-only signed retention comparison on GitHub's hosted Actions runner, fetching both source-owned synthetic fork histories over HTTPS.

## Explicit security boundary
A retained ledger supplied from a different local object can reveal rollback of an older local snapshot **relative to the later ledger**, provided the later ledger remains available and its provenance can be trusted. Here, both ledger copies, all signing keys, nonce challenges and escrow pins are source-owned test fixtures. There is no independently controlled custodian endpoint, independently authenticated enrollment or durable external nonce highwater. An attacker able to roll back both local state and this source-controlled escrow evidence may conceal the rollback.

The fork histories are source-owned synthetic SAPPHON-241 records. They are not authenticated independent copies of the original fully signed SAPPHON-230 session histories. An HTTPS fetch from GitHub is an observation of bytes, not an independent witness.

**Independently authenticated witnesses = 0. No fork winner. No recovery authority. No lock clearance.**

## Qualification status
| Gate | State |
|---|---|
| SAPPHON-251 final CI / Pages | VERIFIED SUCCESS |
| SAPPHON-252 assessment engine | COMMITTED |
| 16 rollback, signature and parity regression cases | AUTHORED; HOSTED RESULT TO VERIFY |
| Signed retained nonce highwater comparison | SOURCE-OWNED SIMULATION |
| Real remote fork bytes | CI CONFIGURED; LIVE RESULT TO VERIFY |
| Independent custodian retention and enrollment | NOT ESTABLISHED |
| Out-of-band durable anti-rollback / actual restart | HOLD |
| Recovery authorization and lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present compares retained evidence. Future reserves. Whole-local rollback is detectable only while trustworthy later evidence survives.**
