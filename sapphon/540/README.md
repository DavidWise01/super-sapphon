# SAPPHON-540 — Separate-Principal Custody Authorization & One-Use Journal

**Phase CLXX · 2026-12-06 · AUTHORITY HOLD**

## Actual selected qualification

- **15/15** new SAPPHON-540 principal-registry cases PASS (`new540.log`).
- **14/14** SAPPHON-539 third-party anchor cases PASS (`thirdparty540.log`).
- **165/165** selected SAPPHON-538 and earlier regression cases PASS (139 inherited, 12 transport, 14 provisioning; `replay-*` logs).
- **194/194 selected tests PASS across five suites**. This is NOT a full automatic-discovery qualification; no second host was commissioned.

## Protocol

`principal540.py` binds each one-use admission to the original SAPPHON-539 historical anchor and nonce-bound signed reply. A distinct Ed25519 principal key signs a one-use grant and a persisted chained receipt. A SQLite `BEGIN IMMEDIATE` transaction, unique nonce and request digest constraints, and `synchronous=FULL` provide serialized local admissions. Recovery is read-only: read an existing signed receipt by its original request digest; never create a new receipt during recovery. A separate public-key-only Python process verified the retained journal.

The principal identity is cryptographically distinct from the origin and remote keys. It is **not demonstrated to have independent administrator or hardware custody**. Local fixtures create all signing keys under one test administrator.

## What the adversarial tests show

- Valid admission, distinct nonces, replay HOLD, restart readback, two database connections and duplicate rejection.
- Forged principal grant, wrong receipt signer, substituted request/response, changed anchor and corrupt row HOLD.
- Surviving principal journal and historical anchor can be read after origin-side ledger rollback.
- **Known counterexamples:** deleting the *last* journal row is not detected without an independently retained journal tip; deleting the entire local journal allows fresh initialization. Shared-root control can still replace every trusted historical record. These are explicitly tested and leave **AUTHORITY HOLD**.

## Reproduce

```bash
cd sapphon540
python test_principal540.py
python test_thirdparty539.py
python run539.py
sha256sum -c SHA256SUMS
```

The SAPPHON-538 inherited runner reads frozen regression case names from `/mnt/data/sapphon538` in this local test environment; for a standalone replay, copy the provided inherited logs into the expected location or adjust the runner to the included manifest. The new 15/15 tests and 14/14 third-party tests require no such external path.

## Publication boundary

This release contains source code, tests, selected execution logs and a checksum manifest. A GitHub commit and live GitHub Pages deployment must be separately verified. Cryptographic separation is not proof of administrative independence. No externally held, non-replaceable ordinal checkpoint and no multi-host deployment were observed.

## Next — SAPPHON-541

**Separately Retained Principal-Journal Tip & Historical Deletion Challenge.** Pin the principal journal's sequence/digest with a separately administered authority. Reject deletion of the final receipt and total journal replacement against a surviving historical witness. Retain HOLD for shared-root administration.

**Hegemonic. Diodic. Temporal.**