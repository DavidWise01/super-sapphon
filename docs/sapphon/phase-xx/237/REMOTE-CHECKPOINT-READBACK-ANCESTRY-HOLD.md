# SAPPHON-237 — Remote Checkpoint Receipt Retrieval & Custody Ancestry HOLD

## Verified predecessor
SAPPHON-236 final Actions [46186724627](https://github.com/DavidWise01/super-sapphon/actions/runs/46186724627) and Pages [46186724387](https://github.com/DavidWise01/super-sapphon/actions/runs/46186724387) both completed SUCCESS at `593797486e0e04a8a0441342608550417a93d087`.

## New implementation
- `tools/sapphon_237_remote_checkpoint.py` combines bounded HTTPS byte acquisition with SAPPHON-236 detached Ed25519 checkpoint verification and SAPPHON-235 local journal auditing. It captures byte SHA-256, byte count, declared source ancestry, optional pinned expected hash, signature status and ledger comparison relation.
- On an actual signed checkpoint, the comparison classifies exact match, whole-ledger rollback, valid fork, unanchored extension or invalid history. A public-key hash supplied by the same process is not an independently provisioned custody anchor.
- `tools/test_sapphon_237_remote_checkpoint.py` contains 17 mocked adversarial and positive comparisons. Two URLs to the same owned corpus remain a single *declared* ancestry. Three claimed ancestry roots never become independently authenticated witnesses.
- `qualification/sapphon-237-remote-targets.json` pins a real SAPPHON-236 Markdown report at an immutable GitHub commit. This is a deliberately **negative** checkpoint control: live HTTPS bytes can be retrieved, but the report is not a signed checkpoint JSON envelope.
- `.github/workflows/sapphon-237-remote-checkpoint.yml` executes all 17 tests, performs the real GitHub HTTPS negative-control fetch, and archives a source-owned observation report. Network availability, execution and final Pages status must be separately checked.

## Authority limitations
A successful HTTPS fetch proves observation of bytes at one endpoint at one moment. A valid Ed25519 signature can prove possession of a private key without proving independently provisioned operator identity. A valid signed checkpoint compared against a source-controlled local journal is not a globally authoritative highwater. Source-owned GitHub and any mirrors share ancestry and do not count as independent witnesses. The proof requires independently controlled custody, separately authenticated keys, an independently retained monotonic checkpoint, authenticated retrieval across machine restarts, and an explicit non-destructive fork adjudication process.

## Phase gate
| Criterion | Status |
|---|---|
| SAPPHON-236 hosted tests | VERIFIED SUCCESS |
| SAPPHON-236 Pages | VERIFIED SUCCESS |
| SAPPHON-237 verifier and 17 test cases | COMMITTED |
| Real pinned owner-source negative-control fetch | CONFIGURED; EXECUTION TO VERIFY |
| Independent custody witnesses | 0 VERIFIED |
| Independent monotonic highwater | HOLD |
| Recovery authority and lock release | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes; present fetches and compares; future reserves. Recovery HOLD.**
