# SAPPHON-581 — Frozen Historical Enrollment Readback

**Qualification:** 29/29 selected PASS: 15 new SAPPHON-581 cases and 14 inherited SAPPHON-580 mTLS cases. Both suites use `-W error::ResourceWarning`.

## Verified reference behavior

- `provision581.py` installs a canonical signed historical snapshot exactly once, storing its SHA-256 alongside the original bytes.
- An authenticated loopback mTLS server responds to signed, nonce-bound requests using a distinct provisioner response key.
- The verifier pins the original SAPPHON-579 enrollment signer, frozen history digest, predecessor-linked floor certificates, service-signing key, and TLS peer fingerprint.
- After the original SAPPHON-578 custody rows and SAPPHON-579 enrollment rows are deleted, the frozen copy still serves the original signed floor history. This is evidence survival, **not** independent custody.
- Corrupted frozen bytes, changed historical tips, forged signing keys, and missing history fail closed when the original pins survive.

## Known failure boundary

**Test 13 intentionally demonstrates replay after deleting the local `reads` journal.** The stored frozen bytes can survive while consumption history does not. A separately retained nonce highwater is required before replay protection could survive whole-database replacement. The joint replacement of the frozen history and all verifier pins remains unqualified.

Local databases, keys and mTLS certificates are controlled by the same administrator. Independent host administration, physical power-loss testing, production remote deployment and GitHub Pages delivery are not demonstrated.

## Reproduce

```sh
python -W error::ResourceWarning test_provision581.py
python -W error::ResourceWarning test_remote580.py
sha256sum -c SHA256SUMS
```

**Next natural bound:** SAPPHON-582 — retained replay-nonce highwater and cross-restart read-admission ledger.

*Three witnesses preserve the original. Six boundaries authenticate inherited history. Nine commitments refuse reconstructed custody.*

**Hegemonic. Diodic. Temporal.**
