# SAPPHON-558 — Out-of-Band Custodian Enrollment & Historical Retention

**Qualification:** 17/17 new tests PASS (`python -W error::ResourceWarning -m unittest -v test_custody558`); 18/18 SAPPHON-557 inherited tests PASS (`python -m unittest -v test_detached557`). Total selected **35/35**. The new test suite is warning-clean; inherited multiprocessing logging not separately qualified warning-clean.

## Protocol

- Freeze a signed custodian enrollment record by exclusive file creation (`O_EXCL`) and exact canonical-byte readback.
- Bind a trusted SHA-256 enrollment digest out of band, along with a custodian domain, the original signed escrow certificate, operator identity, and origin identity.
- Challenge a retained SAPPHON-557 operator floor with an origin-signed unique nonce; validate the signed historical reply against the independently supplied pins.
- Reject local origin history replacement, missing or corrupted enrollment, wrong keys, stale challenges, and altered operator records.
- Flush and `fsync` enrollment content and containing directory where supported. This is not proof of power-loss durability or immutable hardware custody.

## Verification boundary

All execution is a local reference fixture. The test of origin replacement succeeds at detecting rollback **only when the authentic external pins and witness database survive**. A joint attacker who replaces the operator key, witness database, and all verifier pins can reestablish a consistent false genesis; the counterexample is retained as an expected test. No independently operated custodian, separate host, protected hardware, or public Pages deployment has been established. **AUTHORITY HOLD.**

## Run

```sh
python -W error::ResourceWarning -m unittest -v test_custody558
python -m unittest -v test_detached557
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**