# SAPPHON-575 — Remote Publication-Nonce Retention & Dual-Ledger Reconciliation

**Qualification:** 52/52 selected tests PASS: 20 new SAPPHON-575, 18 inherited SAPPHON-574, 14 inherited SAPPHON-573. Each suite ran with `python -W error::ResourceWarning`.

## New implementation

`publication575.py` extends the SAPPHON-574 remote acknowledgment authority with a `publication_nonces` SQLite journal. Publication executes under `BEGIN IMMEDIATE`, and writes the original signed SAPPHON-573 acknowledgment, unique publication nonce and operator-signed original publication receipt in one local transaction. The audit compares every publication receipt with exact certificate ancestry and refuses missing, altered, or orphaned records.

`OriginReconciliation575` writes a durable `PENDING` intent before publication, validates an original remote receipt against its signed authorization, and commits the same bytes locally after remote readback. `reconcile` is **observation-only**: it can confirm that an interrupted PENDING intent has a surviving original remote receipt, but does not automatically repair or reconstruct missing source evidence.

## Verification

- `python -W error::ResourceWarning test_publication575.py`: **20/20 PASS**, including actual child-process exit inside SQLite transaction and rollback.
- `python -W error::ResourceWarning test_remote_ack574.py`: **18/18 PASS**.
- `python -W error::ResourceWarning test_ack573.py`: **14/14 PASS**.
- `SHA256SUMS` and ZIP archive integrity are checked at release time.

## Evidence boundaries

- **No cross-database atomicity:** origin and remote SQLite commits remain distinct.
- **No live publication mTLS operation in this phase:** the inherited SAPPHON-574 mTLS read endpoint is exercised by regression, but SAPPHON-575's new publication method is invoked directly in reference tests.
- **No independent custodian:** both stores are local test fixtures and one administrator can jointly replace retained trust anchors.
- **No power-loss persistence proof:** process interruption is tested; physical storage guarantees are not independently measured.
- **AUTHORITY HOLD:** do not release historical finality.

## Next bound — SAPPHON-576

Integrate authenticated publication over live mTLS, including nonce-bound signed write receipts, origin interruption after remote commit, and exact original publication receipt recovery across full service restart. Preserve independent-custody HOLD.

*Three records preserve publication.*  
*Six boundaries reconcile interruption.*  
*Nine commitments refuse invented history.*

**Hegemonic. Diodic. Temporal.**
