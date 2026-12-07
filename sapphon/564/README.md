# SAPPHON-564 — Cross-Ledger Consumption Reconciliation

**Qualification:** 16/16 new tests PASS, resource-warning clean (`python -W error::ResourceWarning -m unittest -v test_reconcile564`). 18/18 inherited highwater tests PASS (`python -m unittest -v test_highwater561`). Selected completed total: 34/34. The larger inherited suite was attempted but timed out and is **not** qualified.

## Protocol

- `reconcile564.py`: `RetainedReceipts564` stores immutable, operator-signed SAPPHON-563 admission envelopes in an independent SQLite *file*, alongside the source request hash, nonce, and pinned historical highwater.
- `Reconciler564` compares the source challenge admission ledger and retained receipts by nonce, signed historical response hash, and optionally externally pinned SHA-256 inventory digest.
- Missing committed receipts, orphan receipts, mismatched bytes, duplicate retention, untrusted signers, changed historical tip, and interrupted `PENDING` admissions all return **HOLD**.
- No automatic reconstruction, rollback, retry, or repair of historical consumption is authorized.
- Cross-file writes are **not atomic**. The retained database is a local reference, not independently administered archival custody.

## Counterexample

Joint deletion of the admission and retained databases appears as an empty history **unless** the original inventory digest survives in an independently pinned verifier. Demonstrated in tests 13 and 14.

## Verification

`python -W error::ResourceWarning -m unittest -v test_reconcile564`

`python -m unittest -v test_highwater561`

**AUTHORITY HOLD** until a separate custodian and historical verifier pin survive full originating-administrator compromise.

**Hegemonic. Diodic. Temporal.**