# SAPPHON-658 — crash-interrupted witness admission reconciliation

Two test subprocesses terminate at explicit SQLite transaction boundaries:
after signed receipt INSERT but before COMMIT (exit 83), and after COMMIT
but before returning acknowledgment (exit 84). A new journal connection
must find no uncommitted admission in the first case and exactly one
previously committed signed admission in the second. Reconciliation never
consumes or inserts a second admission; it compares original signed bytes,
receipt digest and caller-provided retained admission commitment.

Eight controls cover both exits, replay after lost acknowledgment, a
fresh token trying to reconsume the same checkpoint, substituted trusted
commitment, altered original bytes, repeated readback, and retained-row
tampering.

**Trust limitations:** the pins and signing identities are CI fixtures.
Process termination is not physical power loss. There is no independently
enrolled remote custodian, no cross-database distributed transaction, and
no attested independent retention. **Independent finality: HOLD.**
