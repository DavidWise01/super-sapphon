# SAPPHON-587 — Fresh-Process Original Receipt Readback & Recovery Pin Survival

**Qualification:** 11/11 new fresh-process mTLS cases PASS (3+4+4); 5/5 inherited SAPPHON-586 real hard-exit cases PASS. **16/16 selected tests PASS** with `-W error::ResourceWarning`.

## Mechanism

`server587.py` starts a **fresh OS process** running the unchanged `RecoveryHighwater585` witness against the original SQLite database, with pinned key material and historical read/recovery tips. `test_server587.py` launches, kills and restarts the witness, recovering the exact signed original response using a new mTLS challenge and without reconsuming the original read nonce.

The test fixture explicitly advances its retained recovery tip after validating a successful remote recovery. This fixture advancement is **not independent historical custody**; there is no separate administrator or cloud deployment.

## Qualified cases

- Fresh server process restarted twice with exact original response bytes preserved.
- Repeated hard termination does not consume the original read nonce again.
- Replayed recovery challenge rejected after server restart.
- Incorrect pinned recovery highwater causes service startup to fail closed.
- Missing original recovery receipt, signed anchor, or original read response cause startup to fail closed.
- Substituted TLS certificate fingerprint and incorrect origin key rejected.
- Full recovery-ledger deletion is rejected when an original recovery tip survives.
- **Counterexample:** deleting both recovery tables and resetting the verifier recovery pin to genesis allows a consistent empty recovery history.

All 11 new tests finished in three warning-as-error batches (3, 4, 4); five inherited process-exit tests passed separately.

## AUTHORITY HOLD

The witness process and original SQLite records are administered by the same local test fixture. The historical key material appears in a test-only process-launch configuration; this is **not a production secret-management design**. Independent custodian, externally retained pin, physical power-loss durability, cross-host finality, and hosted GitHub Pages remain unverified. `SIGKILL` of a server process is a process-interruption test, not a power-loss test.
