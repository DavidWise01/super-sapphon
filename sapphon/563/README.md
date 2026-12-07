# SAPPHON-563 — Persistent Remote Challenge Admission

**2026-12-06 · 79/79 selected tests PASS · AUTHORITY HOLD**

SAPPHON-563 adds a durable admission journal to the authenticated SAPPHON-562 highwater witness. A signed challenge is verified, its nonce and request digest are reserved in SQLite `PENDING`, and the inherited remote witness independently consumes the source challenge. After the signed historical response is prepared, the journal records its SHA-256 digest as `COMMITTED` and returns a new operator-signed admission receipt. A retry after interruption remains rejected; a `PENDING` challenge is not automatically rolled back.

The client checks the TLS certificate fingerprint on the same connection as receipt acquisition; validates the operator signature, request digest, nonce, historical receipt, current checkpoint tip, ordinal, deployment digest, source identity, and out-of-band pinned highwater. Persistent challenge records are audited for malformed state and foreign tips before each admission.

## Qualification

- `python -W error::ResourceWarning -m unittest -v test_admission563`: **31/31 PASS**, including 14 new cases and 17 inherited SAPPHON-562 cases. New test file imports the inherited test class, which is intentionally discovered as part of this command.
- `python -m unittest -v test_highwater561 test_deployment560 test_remote559`: **48/48 PASS**.
- **Selected total: 79/79 PASS.** The whole historical SAPPHON program is not rerun.

## Explicit limitations

1. This remains a loopback/self-administered mTLS reference. Separate process and client authentication do not establish independent custody.
2. The 563 admission journal and inherited operator-consumption journal are not transactionally atomic across their distinct SQLite databases. A failure after reserving the nonce leaves a non-retriable `PENDING` state.
3. Deletion of the 563 journal destroys its committed receipt history; the inherited operator ledger still rejects already-consumed nonces, but cannot reconstruct the original 563 receipts. No anti-rollback protection is shown against jointly replacing every trust pin and ledger.
4. The highwater pointer is held constant for this qualification. Future advancement requires separate authenticated pin renewal and explicit checkpoint succession.
5. Physical power-loss durability and independently operated network hosting are not qualified.

## Files

- `admission563.py`: journal, mTLS service integration and client verifier.
- `test_admission563.py`: adversarial tests.
- `new563.log`, `inherited563.log`: exact qualification logs.
- `index.html`: phosphor-green static status visualization.
- `SHA256SUMS`: all release payload hashes (excludes itself).

**Next natural bound — SAPPHON-564: Independently retained challenge-consumption receipts and cross-ledger reconciliation without historical repair.**

Hegemonic. Diodic. Temporal.
