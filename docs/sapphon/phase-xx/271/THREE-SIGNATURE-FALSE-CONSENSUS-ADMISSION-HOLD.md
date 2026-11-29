# SAPPHON-271 — False Three-Witness Consensus & Independent-Custody Admission HOLD

## Verified predecessor
SAPPHON-270 final hosted [Actions 46286317826](https://github.com/DavidWise01/super-sapphon/actions/runs/46286317826) and [Pages 46286317557](https://github.com/DavidWise01/super-sapphon/actions/runs/46286317557) both completed SUCCESS at `0dcd93f32935bbe547669c939eacb6810b75761c`.

## Implementation
- `tools/sapphon_271_witness_admission.py` composes SAPPHON-270's source-owned, contradictory signed epoch-11 ancestry and false epoch-13 convergence readbacks. It verifies independent Ed25519 signatures and SHA-256 signer key pins for each submitted witness claim, exactly bound to the same signed epoch-13 checkpoint hash, challenge nonce and claimed retention epoch.
- Three different source-owned Ed25519 keys sign three separately named custodian claims. All claim independence but share one self-declared origin root. The gate preserves the full signed claims, groups signer pins, claimed identities and owner roots, detects duplicate keys/claims and refuses to promote any self-declared provenance to independently authenticated custody.
- Even three different claimed organization roots are merely signed labels. Genuine independent enrollment, out-of-band control of retained checkpoint bytes and authenticated custodial isolation are absent. As a result the admission gate is always `DENY`, the authenticated witness count is **zero**, and no signed triple constitutes reconciliation.
- The original contradictory epoch-11 branches, distinct false-convergence link declarations and both complete source-owned synthetic SAPPHON-241 competing fork histories remain fully retained and unselected.
- `tools/test_sapphon_271_witness_admission.py` contains 16 negative controls: three valid signatures, duplicate identity, same key under multiple aliases, replay, forgery, substituted checkpoint, mismatched key pin, missing witness, distinct self-declared roots and permanent prior signed contradiction.
- `.github/workflows/sapphon-271-witness-admission.yml` runs the suite and full remote fork-byte readback qualification on hosted GitHub Actions. Retains complete source-owned forensic JSON artifact for 30 days.

## Provenance and qualification limits
Each signer, key pin, label, owner root, supplied claim and nominal custody is part of the same source-controlled test environment. A valid signature proves only that the signing key signed the canonical payload; it does not establish a trusted third-party institution, independent enrollment, out-of-band retention, externally durable highwater, authenticated UTC or physical custodian restart. The complete conflicting synthetic SAPPHON-241 fork bytes are fetched from a single owner-controlled GitHub source. Independent custody of the original complete signed SAPPHON-230 histories remains unverified.

**Zero independently authenticated witnesses; admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Status |
|---|---|
| SAPPHON-270 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-271 source verifier and 16 tests | COMMITTED |
| Hosted triple-signature admission and complete fork readback | CONFIGURED; EXECUTION TO VERIFY |
| Independent witness enrollment / external durability | UNVERIFIED |
| Reconciliation authority | DENIED |
| Recovery / lock clearance | HOLD |

`{{i}} · .dlw`

**Past preserves both signed branches. Present distinguishes signatures from independently authenticated custody. Future reserves. Three keys from one source are not three witnesses.**
