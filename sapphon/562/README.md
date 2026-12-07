# SAPPHON-562 — Live mTLS Highwater Admission & Cross-Restart Verification

**Qualification:** 65/65 selected tests PASS — 17 new live-mTLS highwater tests (`python -W error::ResourceWarning -m unittest -v test_live562`) and 48 inherited tests (`python -m unittest -v test_highwater561 test_deployment560 test_remote559`). **INDEPENDENT AUTHORITY: HOLD.**

## Implemented boundary

`live562.py` extends the SAPPHON-559 custodian with an authenticated highwater endpoint. The server validates the origin-signed challenge through the inherited persisted nonce ledger, audits the full operator-signed SAPPHON-561 highwater ancestry, and signs a response binding the challenge nonce, exact request digest, inherited historical receipt, enrollment digest, deployment digest and complete highwater report.

The client verifies the peer's SHA-256 certificate fingerprint **on the same mTLS connection**, validates the nested Ed25519 receipts and the complete signed highwater chain against externally supplied tip/ordinal pins. Stale, unexpectedly advanced, truncated, absent or corrupted retained history fails closed. Service restarts retain the same signed highwater history and replay prevention.

Tests deliberately include an alternate-trust-graph counterexample. A verifier provisioned with *entirely new* signing roots and pins can accept substituted records. Nothing here proves a separately administered host, durable physical media, or independent key control.

## Reproduce

```bash
python -W error::ResourceWarning -m unittest -v test_live562
python -m unittest -v test_highwater561 test_deployment560 test_remote559
sha256sum -c SHA256SUMS
```

The selected suites are not a complete SAPPHON-517–561 regression. The new 17-test suite is warning-clean. GitHub Pages hosting is independently unverified.

**Hegemonic. Diodic. Temporal.**

*Three witnesses retain the source.*

*Six boundaries authenticate historical admission.*

*Nine commitments hold without independent custody.*