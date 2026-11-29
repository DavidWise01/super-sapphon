# SAPPHON-247 — Signed Escrow Receipts, Complete Fork Byte Parity & Rollback HOLD

## Verified predecessor
SAPPHON-246 final hosted [Actions 46203457553](https://github.com/DavidWise01/super-sapphon/actions/runs/46203457553) and [Pages 46203458037](https://github.com/DavidWise01/super-sapphon/actions/runs/46203458037) completed SUCCESS on commit `ae89bfbb111e165ea43a14f8d8015378e83fc5bf`.

## SAPPHON-247 implementation
- `tools/sapphon_247_signed_escrow_parity.py` verifies a source-owned Ed25519-signed escrow receipt that binds checkpoint sequence, SHA-256 of *both* complete fork bytes, a verifier-provided challenge nonce, a state digest, a claimed custodian and the previous signed escrow-receipt digest.
- Full synthetic fork bodies are re-fetched via SAPPHON-241's bounded HTTPS acquisition and validated against exact pinned byte hashes. Both conflicting fork heads and complete histories remain preserved in the report. The source and manifest belong to one GitHub owner ancestry.
- Compares receipt sequence against a supplied SAPPHON-246 serialized local highwater. A restored local epoch *below* a signed escrow sequence raises `LOCAL_ROLLBACK_RELATIVE_TO_SIGNED_ESCROW`; an advanced local epoch without matching escrow raises `LOCAL_AHEAD_OF_ESCROW_UNANCHORED`. Removed or mutated local fork digests, an altered receipt chain, signer changes and nonce mismatches are explicit blockers.
- `tools/test_sapphon_247_signed_escrow_parity.py` defines 16 adversarial test cases. `.github/workflows/sapphon-247-escrow.yml` runs these tests and fetches two complete source-owned histories while checking a synthetic locally signed escrow receipt; qualification evidence is archived for inspection.

## Limitations and safety gates
- The synthetic receipt signer key and matching key pin are supplied by source-owned test fixtures. No independently provisioned external escrow has been connected, no remote custodian restart has been observed, and no third-party receipt has been retained out of band.
- A signed receipt can identify local rollback **relative to that receipt when it remains available and trustworthy**. It cannot detect rollback of both the local ledger and the only retained copy of the receipt. Its actual durable external custody is unverified.
- The complete synthetic SAPPHON-241 fork records are not the original fully signed SAPPHON-230 histories. Reconciliation of competing signed original histories is still a separately gated matter.
- A successful workflow is *source-owned CI evidence*, not three independent witness roots or authenticated UTC. Every report sets `independently_authenticated_witnesses=0`, `NO_WINNER_SELECTED`, `recovery_authorized=false` and `lock_cleared=false`.

## Qualification status
| Gate | State |
|---|---|
| SAPPHON-246 final CI / Pages | VERIFIED SUCCESS |
| SAPPHON-247 verifier and tests | COMMITTED |
| 16 adversarial regressions | AUTHORED; HOSTED RESULT TO VERIFY |
| Real HTTPS source-owned fork parity | CI CONFIGURED; RESULT TO VERIFY |
| Independently retained escrow | NOT ESTABLISHED |
| Out-of-band signer-key provenance | NOT ESTABLISHED |
| Cross-machine durable anti-rollback | HOLD |
| Recovery authority / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present preserves both branches and compares receipts. Future reserves. The only safe recovery decision remains HOLD.**
