# SAPPHON-590 — Hard Exit / Retained Pin Replay (HOLD)

Boundary: original recovery commit -> local custody acknowledgment -> signed acknowledgment response. This phase adds POSIX child termination test cases and a fresh-process-style verifier wrapper around the frozen SAPPHON-589 implementation.

## Qualification status

**NOT QUALIFIED / AUTHORITY HOLD.** These are committed test designs, not reported executed results. The tests require a POSIX runtime with cryptography installed and SAPPHON-589 source paths on PYTHONPATH. Run: `PYTHONPATH=sapphon/590:sapphon/589:sapphon/588:sapphon/585:sapphon/584:sapphon/574:sapphon/492 python -m unittest sapphon/590/test_crash_replay590.py` (adapt inherited module search paths to repository layout).

Cases 01–03 test killing the process before commit, killing it after committed acknowledgment before response delivery, and withholding the externally retained tip. Case 04 tests receipt erasure against an explicitly *externally retained reconciliation count*. The inherited `_audit_reconciliation_db` checks present receipts but cannot establish that every custody row was produced by reconciliation. The new verifier requires the retained count to detect a deleted reconciliation receipt. This count is caller-supplied, not independently stored or signed by this phase.

For cases 01–04, the acknowledgment response-loss case requires recovery of a trustworthy external pin and reconciliation count. Reading the custody tip from the same SQLite database is only a test fixture and does not establish independent custody.

### Required follow-on fix

Prove a bijective association between the custody rows specifically issued by reconciliation and durable reconciliation receipts, without retroactively assuming that historical SAPPHON-588 acknowledgment rows were reconciliations. Independently sign and persist the newly required reconciliation count alongside the custody tip. Retain a signed transition marker or a separately committed initial ordinal floor to classify rows. Then test adversarial truncation under externally retained highwater.

Neither `os._exit` nor `PRAGMA synchronous=FULL` establishes power-loss resilience or independence of custody authority.

Finality => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY. This phase remains HOLD.
