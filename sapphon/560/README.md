# SAPPHON-560 — Signed Remote Deployment Receipt & Cross-Authority Trust Survival

**Qualification:** 14/14 new deployment tests PASS (resource warnings as errors); 51/51 inherited remote custodian / enrollment / detached operator tests PASS. **65/65 selected PASS.** Inherited multiprocessing `fork()` warning remains. **AUTHORITY HOLD** for independently administered custody.

## Implementation

1. `deployment560.py` issues an operator-Ed25519-signed deployment receipt binding the immutable SAPPHON-558 enrollment SHA-256 pin, historical tip, custodian identity, deployment identifier, operator signing key and exact SHA-256 fingerprint of the presented mTLS server certificate.
2. `FrozenDeployment560` supports install-once signed receipt persistence and checks against a separately supplied pinned receipt digest. O_EXCL is a local concurrency boundary, **not tamperproof storage**.
3. `PinnedRemoteClient560` validates the signed receipt at construction and verifies the TLS peer's DER certificate fingerprint **on the same authenticated TLS session** in which the signed historical challenge is sent. It then verifies the signed reply, request binding, old history certificate and nonce.
4. In the release's copy of `remote559.py`, the server catches expected peer-disconnect `OSError` and `ssl.SSLError` while reading the request, avoiding an inherited server traceback when a client correctly rejects the certificate before submitting a challenge.

## Adversarial evidence

The 14 new cases include valid remote readback, install-once idempotence, receipt tampering, rejected receipt pins, operator substitution, remote restart, nonce replay, full local historical replacement, corrupted and missing retained receipts, and a **CA-valid but unexpectedly fingerprinted TLS peer**. The test also preserves the deliberate **joint trust-anchor replacement counterexample**: if an administrator can substitute the signed deployment receipt *and the out-of-band trusted digest*, the altered enrollment can be accepted.

The 51 inherited cases from SAPPHON-557, 558 and 559 pass. This qualification remains a **loopback, self-administered fixture**; no independently controlled remote service, protected out-of-band pin distribution, actual independent operator, or power-loss durability is claimed.

## Reproduction

```bash
python -W error::ResourceWarning -m unittest -v test_deployment560
python -m unittest -v test_remote559 test_custody558 test_detached557
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**