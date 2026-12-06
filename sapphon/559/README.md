# SAPPHON-559 — Remote Custodian Readback & Pinned Historical Receipt

**Qualification:** 16/16 new mTLS tests PASS with `ResourceWarning` treated as error; 35/35 inherited SAPPHON-557/558 tests PASS; **51/51 selected PASS**. Inherited `fork()` deprecation warning is retained. **AUTHORITY HOLD.**

## Protocol

1. Provision a SAPPHON-558 signed enrollment and its SHA-256 digest out-of-band to the verifier.
2. Retain an original signed historical certificate and nonce-consumption ledger behind a custodian readback service.
3. Authenticate the origin with mTLS and verify an origin-Ed25519-signed challenge, including a separate native SAPPHON-557 challenge bound to the same nonce and retained tip.
4. Reject wrong enrollment digest, wrong origin key, TLS identity substitution, altered historical receipt, reused nonce and missing retained history.
5. Sign remote readback with the enrolled operator key and bind it to the exact signed request digest, nonce and historical certificate.
6. Fail closed on unavailable custodians; no privileged remote modification endpoints are exposed.

## Boundaries and limitations

- mTLS service and client are real sockets in a **loopback local fixture**. They are not independently administered hosts or hardware-backed immutable storage.
- A wholly replaced operator signing key, historical database, enrollment, and *all* verifier pins can still accept a newly fabricated genesis; test 16 explicitly preserves this counterexample.
- Pin distribution via a protected separate channel, independently held historical material, power-loss durability, public independent custody, and remote production deployment are **not verified**.
- A crash between the external nonce-ledger commit and reply can consume a challenge without returning it; retry requires a new nonce, not historical repair.
- The inherited `fork()` test emits a Python multiprocessing deprecation warning; this is not a warning-clean full-regression claim.

## Reproduce

```bash
python -W error::ResourceWarning -m unittest -v test_remote559
python -m unittest -v test_custody558 test_detached557
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**
