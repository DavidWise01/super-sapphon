# SAPPHON-577 — Persistent Recovery-Evidence Highwater

**Local reference qualification: 34/34 selected PASS** (18 new SAPPHON-577 tests; 16 inherited SAPPHON-576 tests). Both suites ran with `PYTHONWARNINGS=error::ResourceWarning`.

## What changes

`highwater577.py` extends SAPPHON-576 live mTLS original-receipt recovery with a durable `recovery_highwater` checkpoint journal. Every admitted signed recovery challenge and its operator-signed checkpoint commit together in **one SQLite transaction**. The checkpoint binds ordinal, predecessor, recovery nonce, exact request digest, preserved original receipt digest, and the historical publication identity. Independent readback uses the authenticated mTLS channel and a separate one-use signed readback nonce.

The verifier checks the TLS peer pin, operator signature, full returned predecessor chain, and the previously retained highwater tip. Missing or corrupted original receipts and orphan recovery challenges fail closed. Historical readback does not reconstruct certificates or alter the recovery journal.

## Tests and reproduction

Run inside this source directory:

```bash
PYTHONWARNINGS=error::ResourceWarning python test_highwater577.py
PYTHONWARNINGS=error::ResourceWarning python test_live576.py
sha256sum -c SHA256SUMS
```

18 focused cases cover live TLS readback, full witness restart, replayed recovery/readback challenges, stale pins, substituted signing identities, deleted checkpoint or consumption records, damaged original receipts, two recoveries and later publication, and a deliberate **joint-reset counterexample**. 16 inherited SAPPHON-576 cases include real originating-client `os._exit(76)` after remote publication.

## Qualification boundaries

**AUTHORITY HOLD.** The remote witness is a loopback mTLS test service under the same administrator, not independent custody. The highwater journal and recovery nonce journal share a SQLite transaction but not an independent authority. Losing both journals **and** every previously retained verifier pin permits a new empty genesis. Physical power-loss/fsync durability, distributed consensus, and hosted GitHub Pages deployment are not qualified. No independent finality is claimed.

**Next: SAPPHON-578 — Independently Retained Recovery Highwater & Cross-Host Readback.**

*Three records retain the original. Six boundaries authenticate recovery. Nine witnesses refuse invented history.*

**Hegemonic. Diodic. Temporal.**
