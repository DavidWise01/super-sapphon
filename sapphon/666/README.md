# SAPPHON-666 — interrupted one-use recovery-acknowledgment admission

The SAPPHON-665 selected recovery acknowledgment is tested across the
exact SQLite transaction boundary in a separate subprocess. Exit 83 occurs
after the admission INSERT but before COMMIT. Exit 84 occurs after COMMIT
but before acknowledgment. Reopening the original WAL/FULL journal must
yield no admission for exit 83 and one exact signed original for exit 84.

Tests #445–452 cover precommit rollback, postcommit exact byte recovery,
lost-acknowledgment token replay, new-token same-checkpoint replay, false
retained commitment, substituted original bytes, read-only repeated
reconciliation and retained signed-byte corruption.

## Provenance and limitations

The witness private key and external retention pins are CI fixtures.
A subprocess os._exit is not physical power loss, and the separate
original admission and acknowledgment databases do not share a distributed
atomic transaction. No independent custodian has authenticated these
pins. **Independent finality: HOLD.**
