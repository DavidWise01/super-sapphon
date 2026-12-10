# SAPPHON-673 — durable one-use recovered acknowledgment admission

A separate SQLite WAL/FULL journal consumes one uniquely verified SAPPHON-672
acknowledgment branch. Its exact original signed witness bytes, selected
SAPPHON-671 journal, acknowledgment challenge, recovery commitment, sequence,
predecessor highwater, and one-use admission nonce are retained and audited
against the original SAPPHON-670 admission.

New controls #501–508 test valid one-use admission, challenge replay across
restart, new-challenge same-highwater rejection, exact original readback,
forged retained commitment, conflicting predecessor, a competing internally
consistent acknowledgment history, and retained signed-byte tampering.

**INDEPENDENT FINALITY: HOLD.** External highwater pins and signing keys
are local CI fixtures. Neither independent remote custody nor power-loss
resilience nor cross-database transaction atomicity is established.
