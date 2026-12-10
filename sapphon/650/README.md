# SAPPHON-650 — crash-interrupted signed succession qualification

Two new tests spawn a separate Python process and terminate it with
`os._exit(73)` after a SQL INSERT but before COMMIT, and `os._exit(74)`
after COMMIT but before application acknowledgment. They reopen the same
SQLite WAL journal under the inherited enrollment and verify, respectively,
that the uncommitted row is absent and the committed signed row survives
byte-for-byte. Both hard-exit hooks are gated behind an explicit CI-only
environment variable and never run in normal admission.

The other tests cover replay after acknowledgment loss, two successors
after restart, stale externally supplied predecessor pins, conflicting
external custody highwater, signed-row tampering, and readback mismatch.

**Limitations:** This validates process termination and SQLite transactional
recovery on the hosted CI filesystem, not abrupt power loss, hardware failure,
storage durability on independent hosts, or a real remote custodian. No
independently operated custodian has been enrolled.

**Independent finality: HOLD.**
