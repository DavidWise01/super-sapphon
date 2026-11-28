# SAPPHON-241 — Complete Fork Readback, Custody Ancestry & Restart-Safe Recovery HOLD

## Verified predecessor
SAPPHON-240 final Actions run [46194632947](https://github.com/DavidWise01/super-sapphon/actions/runs/46194632947) and final Pages run [46194633014](https://github.com/DavidWise01/super-sapphon/actions/runs/46194633014) completed SUCCESS on source commit `a8a6f916dbf31160882d7eca90eed5f2217f3fc8`.

## SAPPHON-241 implementation
- `tools/sapphon_241_full_fork_readback.py`: bounded HTTPS acquisition of complete branch JSON (not merely a claimed digest), SHA-256 byte-pin verification, record order, predecessor hashes, complete per-record digest continuity, same-ancestry same-sequence fork detection and lossless preservation of full observed branch bodies.
- `qualification/sapphon-241-alpha.json` and `qualification/sapphon-241-beta.json` are two *synthetic* complete two-record branches. They share a common first record but have distinct, digest-verified terminal records. Their full JSON bytes and branch digests are pinned to immutable source commit `0a4b233fe6188eff944c2fe97799a51ad7628c33`.
- `qualification/sapphon-241-remote-manifest.json` explicitly labels both URLs as `DavidWise01/super-sapphon` ancestry. The two URLs, two branch identities and two acquisition session labels do NOT represent independent custodian control.
- `tools/test_sapphon_241_full_fork_readback.py` includes 16 synthetic tests of whole-branch preservation, record-order and digest changes, HTTPS failure, private-IP rejection, duplicate targets, ancestry labels, absent branch and deterministic report digests.
- `.github/workflows/sapphon-241-full-fork.yml` runs the tests, makes two live HTTPS requests for the complete branch bytes and archives the full observation-only report when available.

## Precise evidence boundary
The synthetic branch record hashes prove only the locally specified chain format and byte integrity relative to source-owned pins. These fixtures are NOT independent Ed25519-signed SAPPHON-230 session histories and do not supersede the separately retained SAPPHON-230 signed branches. The workflow demonstrates acquisition of complete synthetic fork objects, **not** cryptographic proof of an independent remote custodian or of a cross-machine restart.

SAPPHON-241 deliberately never infers physical persistence, authenticated third-party key provisioning, an independent durable highwater, human authorization to adjudicate, or recovery eligibility from repository-hosted bytes. Every detected same-sequence conflict remains `PRESERVE_ALL_NO_WINNER`.

## Acceptance status
| Gate | State |
|---|---|
| SAPPHON-240 final CI / Pages | VERIFIED SUCCESS |
| Complete two-branch source fixtures | COMMITTED |
| Exact remote byte pins and ancestry map | COMMITTED |
| 16 synthetic tests | AUTHORED; HOSTED EXECUTION TO VERIFY |
| Live remote complete readback | WORKFLOW CONFIGURED; EXECUTION TO VERIFY |
| Independent custody / externally signed original fork readback | 0 VERIFIED |
| Machine-replacement durability / global monotonic highwater | HOLD |
| Human-authorized fork reconciliation | HOLD |
| Recovery and lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Complete history is necessary evidence; it cannot authenticate its own custodian.**
