# SAPPHON-586 — Hard Process-Exit Recovery Transaction Qualification

**Qualification:** 5/5 new hard process-exit cases PASS; 15/15 unique inherited SAPPHON-585 cases PASS, across completed warning-as-error batches. Total 20/20 unique selected tests PASS.

## Mechanism

The SAPPHON-585 `RecoveryHighwater585.recover` transaction already commits a one-use signed recovery receipt and a signed historical highwater certificate in one SQLite `BEGIN IMMEDIATE` / `COMMIT`. SAPPHON-586 adds actual child-process `os._exit(86)` tests at both write boundaries, using the exact original database and private signing identities loaded by a fresh child process.

- Exit after `recovery584` receipt insert: both uncommitted tables remain empty.
- Exit after `recovery_anchors585` insert: both uncommitted tables remain empty.
- Exit after prior committed recovery: preserved prior signed tip remains valid, interrupted next recovery leaves no partial row.
- Repeat exit on same nonce: no partial consumption; one subsequent successful recovery.
- Delete historical signed anchor after restarting: fail-closed with retained verifier pin.

The 15 inherited SAPPHON-585 tests passed in groups 1–5, 6–9, 10–12, 13–15. An initial combined inherited command timed out at test 10; the truncated log is retained and the affected cases were rerun to completion separately. All completed runs used `-W error::ResourceWarning`.

## Boundary: AUTHORITY HOLD

The results prove actual **process-termination rollback** for the local SQLite transaction. They do not prove physical power-loss durability, cross-database atomicity, off-host persistence, or independent administration. If the database and original historical verifier pins are jointly lost, a replacement genesis can still be accepted.

Hosted GitHub Pages deployment is not established by source publication.
