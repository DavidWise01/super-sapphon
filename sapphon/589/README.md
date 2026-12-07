# SAPPHON-589 — One-Use Pending-Acknowledgment Reconciliation

**Qualification:** 24/24 selected tests PASS (12 new `test_reconcile589.py` and 12 inherited `test_succession588.py`), across six separate completed batches, all run with `-W error::ResourceWarning`.

**AUTHORITY HOLD.** Both the original and custody SQLite databases, historical verifier pins, and all signing keys remain locally administered. A cross-database commit is not atomic and physical power-loss durability is not qualified.

## New reference implementation

`reconcile589.py` adds `PendingReconciliation589(PinSuccession588)` with an original-origin-signed reconciliation challenge. The challenge binds a one-use nonce, original recovery nonce, exact original signed anchor SHA-256 identity, exact original recovery response SHA-256, enrolled origin, floor, and the separately retained custody predecessor tip.

Reconciliation reads the already committed original source transaction as a snapshot, checks all previously acknowledged anchors byte-for-byte, demands **exactly one** trailing unacknowledged original recovery anchor and matching original response, validates Ed25519 signatures and the complete new predecessor relationship, then atomically appends the *unchanged original anchor bytes*, custodian-signed acknowledgment, and one-use reconciliation receipt in **one custody database transaction**. The source is never edited or reconstructed.

Failed or replayed challenges must remain HOLD. An interrupted custody transaction cannot leave only a newly consumed reconciliation nonce or a half-written acknowledgment. A successful response is a locally signed documentary custody receipt; it is **not independent finality**.

## Tested coverage

- New reconciliation tests 01–12, three 4-case batches: 12/12 PASS.
- Inherited signed succession tests 01–12, 3 + 4 + 5-case batches: 12/12 PASS.
- Tests cover exact original evidence, replay, restart, missing original rows, substituted anchor bytes, bad origin signature, stale predecessor, injected pre-commit exception rollback, missing retained custody certificate, corrupted reconciliation receipt, and no pending anchor.
- `SHA256SUMS` verifies archive payload bytes. All release files include source, tests, README, green status HTML, and execution evidence.

## Open boundaries

The custody journal has a separately retained *caller-provided* expected tip, but reference deployment is **one administrative domain**. Source and custody databases are not transactionally coupled. This phase's injection is a controlled in-process exception, **not a hard `os._exit` or sudden power failure** inside the reconciliation transaction. A hostile administrator replacing both source/custody journals, keys, and every verifier pin can manufacture new genesis. The one-use journal lives in the same custody SQLite database as acknowledgment records, and there is no independent physical retention.

**Next proposed bound — SAPPHON-590:** hard-process-exit reconciliation recovery; externally challenge the retained historical pin across custody restart, and independently verify that the original acknowledgment is never invented.
