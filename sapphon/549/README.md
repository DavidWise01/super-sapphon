# SAPPHON-549 — Live mTLS Response-Signing Key Rollover

Phase CLXXIX — reference qualification on December 6, 2026.

## Qualification

- **50/50 selected tests PASS**: 17 new `test_live549` cases, 16 inherited `test_service548`, 17 inherited `test_live547`.
- New live mTLS authority signs each response using the active key from SAPPHON-548's audited succession registry.
- Clients hold a pinned old service public key until accepting a triple-signed old/new/operator transition. They reject an unsolicited new-key response.
- Signed response binds operation, nonce, query digest and audited epoch state.
- Missing/rolled-back retained key ledger returns HOLD. Interrupted key rotation can recover exactly the previously committed receipt.
- New remote input validation catches missing SQLite history and returns HOLD rather than a traceback.

## Adversarial coverage

1. Old-key clients reject unadopted new responses.
2. Forged operator signatures and changed predecessor or remote tip are rejected.
3. Retired-key signer is rejected on restart.
4. Wrong mTLS hostname or offline server is rejected.
5. Local/retained registry truncation causes HOLD.
6. Replacing all histories and the original enrollment together under shared administration remains a demonstrated counterexample.

## Limits

**AUTHORITY HOLD.** The TLS server is local and keys remain under one administrator. This rotates the Ed25519 **application response-signing key**; it does **not** rotate the TLS server certificate or independently managed custody credentials. The key registry is bound to a fixed remote epoch floor and cannot yet migrate with simultaneously advanced epoch history. The selected 50-case test run finished PASS but emitted SQLite `ResourceWarning`s in inherited cleanup; it is **not** warning-clean. No independently retained historical highwater, external host, or production deployment is demonstrated.

## Reproduce

Run from the release package's `sapphon547/` directory with `cryptography` installed:

```sh
python -m unittest test_live549.Live549Tests test_service548.Service548Tests test_live547.Live547Tests -v
```

## Next natural bound — SAPPHON-550

Atomicity-aware dual-key TLS/response-signature overlap, explicitly pinned application-key transition and durable encrypted certificate-enrollment readback, without trusting a locally replaceable genesis.

**Hegemonic. Diodic. Temporal.**
