# SAPPHON-550 — Dual-Key TLS Enrollment & Atomicity-Aware Rollover

**Phase CLXXX · December 6, 2026 · AUTHORITY HOLD**

## Qualification

- **45/45 selected tests PASS** (12 new SAPPHON-550 TLS-binding tests + 17 SAPPHON-549 live signing-key tests + 16 SAPPHON-548 signing-key tests).
- New `tls550.py` and `test_tls550.py` were executed in a Linux Python environment using real loopback mutual-TLS sockets and ephemeral test certificates.
- The combined test command returned exit code 0, but some tests emit `BrokenPipeError` server-side diagnostic logs when a client intentionally rejects a certificate. It is not a clean warning/error-log run.
- The prior full 63-test SAPPHON-547 regression was not rerun in this phase. The 45-test selected qualification must not be construed as a clean all-historical regression.

## New boundary

1. A SHA-256 fingerprint of the original TLS server certificate is pinned independently of its CA chain, while the prior Ed25519 application response-signing key remains pinned.
2. `SAPPHON-550-tls-v1` is a signed TLS enrollment binding the new TLS certificate fingerprint, the exact triple-signed SAPPHON-548 application-key transition, the predecessor digest and remote epoch floor.
3. The server's TLS context is replaced for *new* connections only after the new enrollment has been audited and committed to the local SQLite succession registry. The mTLS CA continues to require client certificates.
4. Client adoption is explicit: the signed application-key transition and signed TLS enrollment must verify against the originally pinned keys before the client accepts both new identities.
5. A restart can activate the exact enrolled successor certificate, and rejects activating a retired or mismatched certificate.
6. An interruption between application-key change and TLS-context change returns HOLD to old clients; this is non-atomic rollover, not a distributed transaction.

## Fail-closed tests and limits

The new suite exercises CA-valid but unapproved TLS certificate replacement, forged operator approval, wrong certificate bytes, reused epoch enrollment, changed historical floor, truncated receipt, and post-restart identity binding.

**AUTHORITY HOLD:** The originating administrator still owns all files and enrollment keys. Deleting the TLS succession journal without an externally retained highwater can reset its locally observed genesis. Server TLS credentials rotate, but there is no independent certificate authority/custodian or cross-host historical finality. The code exercises a two-step local rollover; it does not provide atomic synchronization of transport credential activation and application signing-key activation. Existing TLS connections may still use their previously negotiated context.

## Reproduction

```sh
cd sapphon547
python -m unittest test_tls550 test_live549 test_service548 -q
cd ..
sha256sum -c SHA256SUMS-550
```

Do not execute tests against production certificates or databases. The test suite generates its own temporary CA and credentials.

## Next natural bound — SAPPHON-551

Persist the transport-activation intent and independent retained checkpoint before swapping TLS credentials; recover interrupted active-context changes with an authenticated readback from a separate administrator. Qualify existing-connection and new-connection behavior at the rollover boundary.

**Hegemonic. Diodic. Temporal.**