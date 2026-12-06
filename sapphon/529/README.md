# SAPPHON-529 — Signed Remote Custody Challenge & Retained Floor

**Phase CLIX · December 6, 2026 · AUTHORITY HOLD**

## Local qualification

- **59/59 tests PASS** in one run: 34 inherited SAPPHON-527 Linux UID tests, 11 SAPPHON-528 outboard tests, and 14 newly introduced TCP authority tests.
- `remote529.py` implements an Ed25519 origin-signed, fresh-nonce TCP challenge and a separately signed remote response bound to the exact request digest and fifth-head sequence/tip.
- The remote service verifies a separately provisioned checkpoint floor against its existing outboard SQLite journal before any admission.
- Rollback below the retained floor, forged key, stale fifth head, invalid origin signature, corrupted journal, and service outage all return HOLD.
- The service accepts *admission only* after enrollment; observation and advancement require an external operator action. This deliberately disallows a local origin from silently moving the historical floor.
- A fresh SQLite connection per socket request avoids cross-thread DB reuse.

## Boundary: what has **not** been proven

The TCP endpoint is tested on loopback, using locally generated keys and records controlled by the same test administrator. **No independent remote host/account, remote custody agreement, key escrow, HSM, WORM storage, external network failure simulation, TLS/mTLS, or external immutable floor deployment has been established.** Ed25519 authenticates application messages but does not encrypt them: do not expose this plaintext socket to a public network. No comprehensive live SAPPHON-521/522 source-to-finality integration is claimed. A root adversary who replaces both the outboard journal *and its enrolled floor* can still reconstruct an apparently valid history. The vulnerability is deliberately covered by test 14.

The current floor requires manual re-enrollment for every new head. This favors fail-closed behavior over automatic publication. No remote trust or FINALITY is claimed from local passing tests.

## Reproduce

```sh
python -m unittest test_remote527.CrossUid527Tests test_outboard528.Outboard528Tests test_remote529.Remote529Tests -v
sha256sum -c SHA256SUMS
```

Linux UID tests require an isolated root-capable environment. Cryptography package and Python 3 are required. The code is a reference protocol and must not be exposed directly as a network-facing production service.

## Next natural bound — SAPPHON-530

Provision an actual independently controlled remote operator and persistent historical floor, add authenticated encrypted transport and a remote-held enrollment authority. Qualify full local-store replacement while remote history survives; test refused admissions during network partitions and proof against recovery through locally substituted signing keys. Finality remains HOLD until there is independent, observed custody.

**Hegemonic. Diodic. Temporal.**