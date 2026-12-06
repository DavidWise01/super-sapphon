# SAPPHON-536 — Sealed Witness Enrollment & Cross-Process Public Readback

**Phase CLXVI · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **140/140 selected local Python tests PASS**, including 12 new `Seal536Tests` checks, 30 inherited SAPPHON-535 cases replayed under the 536 fixture, and 98 selected baseline tests. See `tests536.log`.
- The first combined run encountered a race in an inherited SAPPHON-535 test fixture, caused by constructing concurrent clients while a different writer was between commits. The fixture in this archive enters with `allow_pending=True`; each `consume()` then acquires the existing interprocess file lock and performs a full aligned check. The rerun passed 140/140. This is a test harness correction, not proof of atomic multi-host admission.
- A second Python interpreter independently validates the retained SQLite seal chain using **only public keys and pinned enrollment**; the verifier never receives the sealer signing key.
- Python SHA-256 manifest included; local manifest checked on the finished archive tree.

## SAPPHON-536 implementation

`seal536.py` adds:

1. An **administrator-provisioned signed enrollment certificate** binding a pinned witness public key, external-tip public key, handoff tip, and sealer public key.
2. A separately signed SQLite `seals` chain, binding each head to the exact witness ordinal and signed tip digest.
3. Strict increasing ordinal admission, original signed witness-head verification, predecessor chaining, and a signed, nonce-bound, **read-only** challenge/response.
4. `verify_database_without_signer()`: public-key-only verification in a new OS process.
5. Explicit `check_witness()` failure when the originating history is rolled back while the sealed record survives.

## Adversarial cases

Enrollment identity substitution; old reply used with fresh nonce; restart persistence; corrupted sealed certificate; replayed witness tip; witness advancement without new seal; local registry/witness rollback with a surviving seal; read-only challenge nonmutation; public-only cross-process verification; complete joint erasure counterexample.

## Critical limits — remain HOLD

- **No independent administrative host was deployed.** All signing keys, checkpoint files and the test process still belong to the same sandbox operator; the separated signers represent a *protocol role*, not demonstrated third-party custody.
- **Complete joint rollback remains possible** if the same administrator removes originating ledgers **and** the sealed ledger and resets the verifier's pinned floor. The test reproduces this counterexample.
- The cross-process test is a **local second interpreter**, not a cross-host TLS integration. No independent remote service availability, network transport, hardware power-loss qualification, external timestamp/attestation, or full SAPPHON-521/522 original-ledger integration was demonstrated.
- No Rust migration, hosted GitHub Pages validation, or externally retained finality is claimed.

## Reproduce

```bash
cd sapphon536
python -m unittest \
  test_anchor531.Anchor531Tests \
  test_handoff532.Handoff532Tests \
  test_nonce533.Consumption533Tests \
  test_external534.External534Tests \
  test_concurrent535.Concurrent535Tests \
  test_seal536.Seal536Tests -v
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-537

Run a distinct remote witness service controlled by another principal; pin its enrollment out of band and verify readback over authenticated encrypted transport. Independently recover the historical floor after replacing all originating ledgers, while preserving HOLD if the external principal's control cannot be demonstrated.

**Hegemonic. Diodic. Temporal.**