# SAPPHON-580 — Authenticated External Enrollment Readback

**Selected qualification:** 32/32 PASS: 14 new SAPPHON-580 mTLS enrollment-readback cases and 18 inherited SAPPHON-579 enrollment/custody cases, both run with `python -W error::ResourceWarning`.

## Protocol

`remote580.py` provisions `ExternalReadback580` with a separate response-signing key, a durable read-nonce SQLite journal, an original SAPPHON-579 enrollment pin, and a previously frozen floor pin. `RemoteEnrollmentServer580` requires mutual-TLS client authentication. `EnrollmentClient580` pins the server certificate fingerprint and both the SAPPHON-579 historical signer and SAPPHON-580 response signer; every challenge carries a fresh nonce and the exact enrollment/floor identities.

A verified reply includes the exact signed historical-floor chain and count, bound to the request digest. Read nonces are consumed durably and replay is rejected after restart. Failed or missing historical source rows result in HOLD, not reconstruction.

## Qualified observations

- **14/14 new tests PASS:** authenticated readback, replay and restart persistence, deletion of origin custody while independently stored enrollment survives, original enrollment deletion, floor truncation, key and TLS substitution, changed pins, database corruption, and a deliberately retained joint-reset counterexample.
- **18/18 inherited tests PASS:** SAPPHON-579 floor history and surviving-pin boundary.
- Both suites were run with resource warnings treated as errors.
- TLS is loopback only; keys and databases are still under one local administrative context.

## Independent authority remains HOLD

**A separate key, database, or process does not establish administrative independence.** An administrator who can jointly replace custody, enrollment, and verifier pins can still bootstrap replacement history. Physical power loss, deployment on a genuinely independent host, HSM-bound enrollment, and out-of-band receipt survival are unverified.

## Reproduce

```bash
python -W error::ResourceWarning test_remote580.py
python -W error::ResourceWarning test_independent579.py
sha256sum -c SHA256SUMS
```

Next natural bound: **SAPPHON-581 — independently administered provisioning receipt and cross-host trust survival**.

*Three signatures preserve the source. Six boundaries retain ancestry. Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
