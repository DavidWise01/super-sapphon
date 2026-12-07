# SAPPHON-571 — Atomic Consumed-Nonce Inventory Floor

**Qualification:** 17/17 new SAPPHON-571 adversarial tests PASS with `-W error::ResourceWarning`; 14/14 inherited SAPPHON-570 tests PASS with the same warning policy. **31/31 selected PASS.**

## New boundary

The custodian records the consumed nonce, exact original signed response, and an operator-signed ordinal inventory certificate in **one SQLite `BEGIN IMMEDIATE` transaction**. The inventory certificate binds the request digest, original response digest, consumed witness digest, predecessor tip, ordinal, pinned enrollment, and floor tip.

A full audit rejects missing/corrupt rows, divergent inventory order, bad signatures, and mismatched ancestry. An externally supplied immutable verifier pin detects total local rollback while that pin survives. The service refuses to reconstruct missing receipts. A child-process `os._exit(71)` between original-receipt and inventory inserts verifies rollback of all three writes.

## Qualification boundary

- **PASS:** local one-database transactional coupling, restart, real process exit, anti-replay, matching signed ancestry, pinned rollback detection.
- **HOLD:** independent administration, off-host storage, atomicity across client and custodian, physical power-loss verification, recovery of a lost external trust pin.
- **Known counterexample:** joint deletion of consumed, originals and inventory rows appears as empty genesis if no verifier retains the old tip. Never interpret locally reconstructed genesis as finality.

## Run

```sh
python -W error::ResourceWarning test_inventory571.py
python -W error::ResourceWarning -m unittest test_atomic570.Atomic570Tests
sha256sum -c SHA256SUMS
```

The selected inherited tests in `inherited571.log` are the 14 uniquely declared `test_570_*` cases, not every inherited method automatically collected by unittest.

**Hegemonic. Diodic. Temporal.**