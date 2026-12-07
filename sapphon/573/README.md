# SAPPHON-573 — Durable Signed Inventory Acknowledgments

**Qualification:** 32/32 selected tests PASS: 14 new persistent-acknowledgment tests and 18 inherited SAPPHON-572 pin-gate tests. Both executed with `python -W error::ResourceWarning`.

## Implemented boundary

`ack573.py` introduces a persistent SQLite `acknowledgments` journal. Each operator-signed certificate binds the enrollment digest, historical floor tip, signed inventory checkpoint ordinal and tip, prior inventory tip, acknowledgment sequence, and predecessor acknowledgment digest. Journal auditing validates complete ancestry, signatures, deterministic serialization, and an optional separately supplied historical acknowledgment tip. `PersistentGate573` reloads the last acknowledged inventory checkpoint at startup. New nonce consumption remains HOLD until the prior inventory is exactly verified; a newly consumed nonce requires an explicit durable successor acknowledgment before more consumption.

## Evidence and adversaries

- PASS: 14 new cases test missing enrollment, persistent signed bootstrap, live admission, strict one-write gate, explicit successor acknowledgment, full server restart, stale writers, retained-tip deletion detection, origin reset, corrupt journal digest, duplicate enrollment, conflicting predecessor, and shared-admin reset counterexample.
- PASS: 18 inherited SAPPHON-572 cases validate prior pin gate, live mTLS challenge, sequential consumption, rollback rejection, and historical readback.
- HOLD: The acknowledgment journal is a *local reference*, not an independently administered authority. Without a surviving externally held acknowledgment tip, deletion of all history can make an empty replacement database appear internally consistent. Cross-host atomicity, publication highwater custody, power-loss persistence, and independent administration remain unverified.
- Important: `pinned_ack_tip` must be supplied by a separately preserved trust context to detect entire acknowledgment-ledger replacement. Its presence freezes the admitted historical head until the external verifier explicitly updates its retained expectation; this module does not update external trust pins.

## Reproduce

```sh
python -W error::ResourceWarning test_ack573.py
python -W error::ResourceWarning test_gate572.py
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**
