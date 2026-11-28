# SAPPHON-238 — Signed Remote Checkpoint Acquisition & Cross-Session Custody Continuity HOLD

## Verified predecessor

SAPPHON-237 final Actions [46189314237](https://github.com/DavidWise01/super-sapphon/actions/runs/46189314237) and final Pages [46189314129](https://github.com/DavidWise01/super-sapphon/actions/runs/46189314129) completed SUCCESS at source `844ec3e2319223256da7e675f36f52b15a62e6ff`. The prior remote readback was a Markdown negative control and did **not** establish a detached signed checkpoint.

## Implemented SAPPHON-238

- Two actual signed, synthetic source-owned checkpoint JSON files: `qualification/sapphon-238-checkpoint-0.json` and `qualification/sapphon-238-checkpoint-1.json`. Their Ed25519 signatures bind canonical checkpoint sequence, empty test ledger highwater, identity label, prior checkpoint digest, and retention label. Sequence 1 binds the canonical SHA-256 of checkpoint 0.
- Both fixture files are pinned to immutable commit `9af7b26167c3ba681733d80595118cf8380be7e3` in `qualification/sapphon-238-remote-manifest.json`. The manifest pins expected exact remote-file SHA-256 and public-key fingerprint. **The public-key pin is source-owned, NOT independently provisioned.**
- `tools/sapphon_238_signed_remote_continuity.py` acquires pinned HTTPS bytes, checks byte digests, validates each Ed25519 signature, checks fingerprint continuity, checkpoint monotonic sequence, previous-checkpoint ancestry, repeated checkpoint digests, source-declared ancestry and missing network evidence. Each step emits observation-only state.
- `tools/test_sapphon_238_signed_remote_continuity.py`: 14 adversarial and positive cases including byte pin mismatch, forged signed payload, same-checkpoint replay, reversed sequence, key pin mismatch, network failure, private IP denial and false claims of multiple ancestry roots.
- `.github/workflows/sapphon-238-signed-remote.yml` runs the tests, makes two **actual** pinned remote HTTP requests, and requires both signed readbacks and canonical continuity to pass. GitHub Actions evidence remains owned by the repository's workflow.

## Limits and witness classification

**Two successful signed HTTPS readbacks are not two independently operated custodians.** They are the same owned GitHub repository served over two immutable-commit URLs. The fixture public key was provisioned as test material in this source-owned process. The test private key is not committed, but that alone does not create an independent custodian. The signer never demonstrated physically independent durable retention, out-of-band authenticated provisioning, trusted UTC, freshness challenge, or an externally persistent monotonic highwater.

A complete audit would require a separately administered custodian, an independently authenticated public-key trust anchor, fresh challenge/response from actual retained bytes, cross-restart readback, and a durable anti-rollback checkpoint. Until then, **independently authenticated witnesses = 0, reconciliation = NO_WINNER_SELECTED, recovery = HOLD, lock cleared = FALSE.**

## Phase qualification

| Gate | State |
|---|---|
| SAPPHON-237 final Actions / Pages | VERIFIED SUCCESS |
| Two signed source-owned checkpoint fixture files | COMMITTED |
| Pinned immutable source URLs and byte hashes | COMMITTED |
| 14 synthetic signed readback and replay tests | AUTHORED; HOSTED EXECUTION TO VERIFY |
| Two actual signed HTTPS readbacks | CI CONFIGURED; RESULT TO VERIFY |
| Independently provisioned external signer | NOT ESTABLISHED |
| Independent custodians / global highwater | HOLD |
| Recovery authority / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present authenticates bytes and ancestry. Future reserves. No history is erased or elected.**
