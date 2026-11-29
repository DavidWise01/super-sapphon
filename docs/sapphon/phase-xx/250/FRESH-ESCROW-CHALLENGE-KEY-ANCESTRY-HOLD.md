# SAPPHON-250 — Fresh Escrow Challenge, Key Ancestry & Highwater HOLD

## Verified predecessor
SAPPHON-249 final hosted [Actions 46210846357](https://github.com/DavidWise01/super-sapphon/actions/runs/46210846357) and [Pages 46210846299](https://github.com/DavidWise01/super-sapphon/actions/runs/46210846299) completed SUCCESS at commit `1c3ef4b26ca01060b2bd32d21da7ee6862bb5d4c`.

## Implementation
- `tools/sapphon_250_fresh_escrow_challenge.py` verifies Ed25519-signed challenge replies that bind a verifier nonce, custodian label, escrow receipt digest, checkpoint sequence, both fork digests and response session ID.
- A caller supplies signed reply public keys and key enrollment records. The verifier checks key-fingerprint consistency, matching challenge nonce/receipt hash and a supplied minimum checkpoint sequence and prior highwater. It detects repeated request nonces, duplicate response identities, signer key reuse across claimed custodians and a common declared ancestry root.
- `tools/test_sapphon_250_fresh_escrow_challenge.py` defines 16 regression cases including signature mutations, replayed challenges, receipt substitution, key pin alteration, highwater rollback and a three-label one-key provenance collapse.
- `.github/workflows/sapphon-250-fresh-challenge.yml` executes the regressions and archives a **source-owned synthetic** qualification in which three signed responses share one signer and one source ancestry.

## Trust limits
This phase **does not generate or transport live remote network challenges**; its challenge objects and responses are generated for tests and fed to a local verifier. A syntactically fresh nonce in a source-owned fixture cannot prove verifier-originated freshness, durable replay prevention or independent custodian retention. The keys and enrollment pins are source-owned. Matching SHA-256 and Ed25519 checks authenticate only correspondence to supplied material, not physical custody or independent key provisioning.

GitHub Actions runs, GitHub Pages, and GitHub raw URLs are one owned provenance group, not three witnesses. The original SAPPHON-230 complete signed histories and the synthetic SAPPHON-241 fork histories remain separate; this phase does not promote claimed fork digests to remote complete signed-history bytes.

Neither highwater monotonicity across destroyed local state, authenticated UTC nor machine-restart durable external custody has been established. The response never exposes a recovery capability.

## Qualification
| Gate | Status |
|---|---|
| SAPPHON-249 final CI and Pages | VERIFIED SUCCESS |
| SAPPHON-250 challenge verifier | COMMITTED |
| SAPPHON-250 16 adversarial regressions | AUTHORED; HOSTED RESULT TO VERIFY |
| One signer / one ancestry / three custodian labels negative control | CI CONFIGURED |
| Live independent custodian challenge | NOT PERFORMED |
| Independently authenticated witnesses | 0 |
| Independently durable highwater | HOLD |
| Recovery authority and lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present challenges signatures and source ancestry. Future reserves. No recovery grant.**
