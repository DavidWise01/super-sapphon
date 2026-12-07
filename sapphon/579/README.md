# SAPPHON-579 — Externally Pinned Historical Enrollment

**Selected qualification:** 36/36 PASS: 18 new tests and 18 inherited SAPPHON-578 custody tests. Both executed with `python -W error::ResourceWarning`. This is a local reference, **NOT** an independently administered external custodian.

## What changed

`independent579.py` defines `HistoricalEnrollment579`: an install-once signed enrollment binding the origin identity, witness signing key, custodian signing key, enrollment marker and historical-floor signer. An append-only SQLite floor chain carries the retained original custody tip and monotonic ordinal. A caller-held original enrollment digest and historical floor tip detect replacement, truncation and rollback after restart.

- Preserve the original custody checkpoint only after re-auditing its signed history.
- Reject changed signing identities, stale predecessors and corrupt signed floor certificates.
- Reject complete deletion of locally retained custody when the original historical pin survives.
- Retain a counterexample: joint reset of all databases and all verifier pins can bootstrap a false empty history.
- No attempt to repair lost historical evidence or to issue substitute source receipts.

## Verification boundary

This code runs under a **single local administrator** and does not provision a second host, security domain, hardware-backed key, independently held enrollment credential, or immutable remote publication. The separate SQLite file provides a model of historical retention but **does not establish independent custody**. Physical power-loss durability is not qualified. AUTHORITY HOLD.

## Run

```bash
python -W error::ResourceWarning test_independent579.py
python -W error::ResourceWarning test_escrow578.py
sha256sum -c SHA256SUMS
```

Source and tests: `independent579.py`, `test_independent579.py`.
Evidence: `focused579.log` and `inherited579.log`.

**Next natural bound — SAPPHON-580:** Admin-disjoint custodian provisioning and signed external enrollment readback with separately protected verifier pins. Do not release finality without external custody evidence.

Hegemonic. Diodic. Temporal.
