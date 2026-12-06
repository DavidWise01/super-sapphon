# SAPPHON-548 — Remote Response-Signing-Key Succession & Retained Highwater

**Phase CLXXVIII · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **16/16 PASS** new service signing-key tests, including exact interrupted commit recovery.
- **17/17 PASS** inherited SAPPHON-547 live mTLS epoch-consumption tests.
- **33/33 PASS** selected qualification, rerun with ResourceWarning treated as errors; not a full historical suite.
- Tests run with Python unittest and cryptography in one local environment. No second administrative host was used.

## Implemented reference boundary

`service548.py` introduces a separate service-key succession chain in `service.sqlite`, backed by a distinct local `retained.sqlite` highwater. Each service-key transition requires signatures from the old key, successor key, and operator over one certificate binding the remote epoch tip and nonce. Both journals verify ordered digest and signature ancestry before admission. A fresh, signed readback authenticates the active service key. A single interrupted commit after the local journal but before the retained witness can reconcile the exact original signed transition using the successor key, without creating a new certificate.

This is **not yet wired into the live SAPPHON-547 mTLS handler**. In particular, TLS certificate rotation and remote signing-key rollover are not end-to-end qualified by the new 548 tests. They qualify the offline service-key registry; the inherited 547 suite separately verifies existing mTLS remote epoch consumption. The transition's `remote_epoch_tip` is frozen to the observed original remote tip; changing the remote epoch while prior service-key transitions remain installed causes HOLD in this strict reference implementation until a designed epoch-aware migration exists.

## Cleanup correction

SQLite connections are closed if PRAGMA initialization or the second audit connection raises. The corrected 33-test run uses `PYTHONWARNINGS=error::ResourceWarning` and passed without such warnings.

## Adversarial results

- Restart with successor key PASS; restart with retired key HOLD.
- Changed remote epoch floor HOLD; corrupt retained certificate HOLD.
- Local journal deletion or retained-tip deletion HOLD while the other survives.
- Exact one-commit recovery PASS, replayed keys and wrong recoverer HOLD.
- Joint deletion of both service-key ledgers **and replacement of trusted enrollment** admits a plausible new genesis. This counterexample is deliberately tested and prevents finality claims.

## Reproduce

Run in the extracted `sapphon547/` directory:

```sh
python -m unittest test_service548 test_live547 -v
```

The archive contains the complete inherited source set and SHA-256 manifest. GitHub publication of a README or status page does not itself prove deployment or custody.

## Next natural bound — SAPPHON-549

Integrate service signing-key transitions into the actual mTLS response path with cross-key proof validation, certificate rollover, and independently retained expected highwater. Test interrupted TLS rollover and key-revocation semantics. Retain AUTHORITY HOLD until a separately administered source verifies custody.

**Hegemonic. Diodic. Temporal.**
