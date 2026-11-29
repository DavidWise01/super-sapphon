# SAPPHON-255 — Custody Partitions, Conflicting Highwaters & Fork-Preserving HOLD

## Verified predecessor
SAPPHON-254 final [Actions 46218319310](https://github.com/DavidWise01/super-sapphon/actions/runs/46218319310) and [Pages 46218319098](https://github.com/DavidWise01/super-sapphon/actions/runs/46218319098) completed SUCCESS on `d7fbd6fa77df28307128b2e7feef67cd756b5719`.

## Qualification design
- `tools/sapphon_255_partition_highwater.py` assesses a bounded inventory of source-owned custodian observations with three explicit statuses: AVAILABLE, PARTITIONED and DELAYED. It retains every submitted observation and does not interpret silence as consent.
- AVAILABLE receipts must pass SAPPHON-252 Ed25519 signature verification against supplied key pins and the supplied challenge nonce. Advertised checkpoint row count is compared with the signed row count; source ancestry roots, key fingerprints and highwater claims are recorded without automatically conferring operator independence.
- Signed equal-epoch and equal-row-count receipts asserting contradictory ledger head/digest values raise `CONTRADICTORY_SIGNED_HIGHWATER`. Signed receipts lagging the highest presented sequence or claimed retention epoch raise separate stale-highwater faults. A duplicate signer across custodians or a common ancestry root raises anti-promotion faults.
- The verifier reads back both complete synthetic SAPPHON-241 fork bodies via the existing bounded HTTPS protocol, requires both and preserves the competing heads. Disappeared, altered or unavailable branches cause HOLD. All competing signed claims are retained; no fork winner can be selected.
- `tools/test_sapphon_255_partition_highwater.py` contains 16 adversarial scenarios; `.github/workflows/sapphon-255-partition-highwater.yml` executes the tests and a composite negative control with contradictory signed claim, stale claim, partitioned custodian and delayed custodian.

## Provenance and limitations
All partition statuses, custodian identities, source roots, escrow private signing keys and challenge nonces are **synthetic source-owned fixtures**. A workflow PASS shows correct detection of the simulated conditions, not that a real independent custodian went offline or that three independent operators attest the same highwater. GitHub, GitHub Pages and source-owned GitHub raw URLs are one ancestry. There is no independently provisioned key trust root, authenticated UTC, actual remote custodian restart or external monotonic highwater.

The two complete observed fork bodies are synthetic source-owned SAPPHON-241 record-chain histories and not independently retained copies of the complete original SAPPHON-230 signed histories. Read-only HTTP byte observations are not custody attestations. In particular, identical signed values are not proof of independent agreement.

**Independently authenticated witnesses = 0; recovery authorization = false; lock cleared = false; reconciliation = NO_WINNER_SELECTED; decision = HOLD.**

## Gate matrix
| Gate | State |
|---|---|
| SAPPHON-254 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-255 assessment and 16 tests | COMMITTED |
| Hosted partition and conflict negative control | CONFIGURED; EXECUTION TO VERIFY |
| Both complete source-owned fork histories | READBACK CONFIGURED |
| Independent signed custody under real partition | NOT DEMONSTRATED |
| External durable highwater / authenticated UTC | HOLD |
| Fork reconciliation and recovery | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present retains every conflict. Future reserves. Silence, duplication and disagreement never authorize recovery.**
