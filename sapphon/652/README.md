# SAPPHON-652 — durable, one-use recovery admission

The 651 branch verifier selects a unique signed journal matching an
authenticated retained highwater, exact sequence and predecessor. SAPPHON-652
records a one-use admission token and the complete selected original receipt
bytes in one SQLite WAL/FULL transaction. It checks for replay after restart,
a second token for the same receipt, altered stored bytes and retained
admission digest conflicts.

**External trust:** The trusted branch highwater and retained admission
digest in the CI tests are local fixtures. External custody is not enrolled.
The admission transaction is atomic only within the 652 database, not across
649/650 candidate databases or remote storage. Filesystem substitution races,
power-loss durability and separately operated retention remain unverified.

**Independent finality: HOLD.**
