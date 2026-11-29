# SAPPHON-256 — Partition Healing, Delayed Receipt Convergence & Highwater HOLD

## Verified predecessor
SAPPHON-255 final [Actions 46219487971](https://github.com/DavidWise01/super-sapphon/actions/runs/46219487971) and [Pages 46219487735](https://github.com/DavidWise01/super-sapphon/actions/runs/46219487735) both completed SUCCESS at `f912f874b2ab546ea3d79594005d1718d3f592fc`.

## Implementation
- `tools/sapphon_256_partition_healing.py` accepts bounded ordered source-owned observation stages. It delegates each stage's signature, advertised checkpoint and complete fork readback checks to SAPPHON-255, retains every signed claim, and maintains claimed per-custodian highwaters without deleting earlier evidence.
- Delayed or partitioned custodians are not silently counted as consenting. Healing requires a later **locally valid signed receipt**. Missing or invalid healing evidence remains a blocker.
- Raises `HEALED_HIGHWATER_ROLLBACK` for a post-partition signed sequence below a previously observed sequence, `HEALED_ESCROW_EPOCH_ROLLBACK` for a lowered escrow epoch, and `HEALED_SAME_HEIGHT_CONTRADICTION` for changed signed state at unchanged height. Disappeared custodians, new partitions and omitted full fork histories remain visible.
- Every stage independently retrieves the complete source-owned SAPPHON-241 fork bodies through bounded HTTPS, validates exact byte digests, retains both competing terminal histories and declines winner selection.
- `tools/test_sapphon_256_partition_healing.py` contains 16 adversarial cases. `.github/workflows/sapphon-256-partition-healing.yml` executes these and archives a synthetic healed-partition readback report.

## Source ancestry limitations
The stages, custodian labels, signer keys, partition events and supposed healing are **source-controlled test fixtures**, not observations of a physically independent external custodian. Even two signature-valid readbacks do not establish a separate operator or independently durable monotonic highwater. The remote fork histories originate from the same source-owned GitHub repository; they are synthetic SAPPHON-241 histories, not externally retained original complete SAPPHON-230 signed session histories.

A successful test establishes bounded algorithmic behavior for these fixtures only. Real deployment still requires independently enrolled custody, secure network transport, authenticated UTC, physical restart evidence, externally durable anti-rollback and provenance-distinct witnesses. No such claim is inferred from GitHub Actions or Pages.

## Qualification matrix
| Gate | State |
|---|---|
| SAPPHON-255 final Actions / Pages | VERIFIED SUCCESS |
| SAPPHON-256 stage verifier and 16 tests | COMMITTED |
| Hosted CI and full fork readback | CONFIGURED; AWAITING EXECUTION |
| Partition healing / signed highwater fault detection | IMPLEMENTED IN SOURCE |
| Independent custodian / external highwater | UNVERIFIED |
| Three authenticated independent witnesses | 0 |
| Recovery / fork selection / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present retains delayed evidence. Future reserves. Healing does not erase conflict or create a witness.**
