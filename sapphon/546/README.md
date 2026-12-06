# SAPPHON-546 — Live mTLS Epoch Readback, Durable Nonce Consumption & Retained Highwater

**Phase CLXXVI · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **16/16 PASS** new local succession, retained-tip, interruption, and cross-epoch nonce tests (`new546.log`).
- **2/2 PASS** integration tests against actual `TLSClient544.read` and its running local mTLS witness (`live546.log`). The TLS witness's enrollment is not rotated by this integration.
- **14/14 PASS** SAPPHON-545 succession tests (`inherited545-546.log`).
- **14/14 PASS** explicitly selected SAPPHON-544 mTLS/genesis tests (`inherited544-546-selected.log`).
- **46/46 PASS** selected tests. This is **not** all tests discoverable in the inherited archive. A broad discovery accidentally selected inherited mixin cases and timed out with failures; see `inherited544-546.log` for that nonqualification.

## Protocol

`epoch546.py` binds the prior triple-consent rotation record to a persistent cross-epoch `consumed_nonces` index and a separate retained epoch SQLite ledger. Both histories use FULL synchronous SQLite commits and are independently reaudited. The origin transition and nonce-consumption row commit in the *same local transaction*. The retained anchor is then written in a second transaction. If interrupted between them, `recover_one()` replays **the exact signed committed transition**, never consumes a fresh nonce or synthesizes a historical certificate.

A supplied `readback()` callback is verified against a pinned SHA-256 digest **before** rotation, **after** the local commit and on recovery. `test_live546.py` supplies a real `TLSClient544.read` method, whose transport verifies mutual TLS, nonce-bound signed responses and the enrolled remote floor. This remote floor remains frozen; SAPPHON-546 does **not** update the TLS witness's public-key enrollment after rotating the local epoch.

## HOLD boundaries

1. **Not independent administration.** The two SQLite histories and TLS fixture remain within the same test administrator. Joint replacement of local and retained epoch records plus trusted enrollment accepts a new genesis (negative test 15).
2. **Not atomic distributed finality.** There is a durable interval after local commit and before external pin. Recovery accepts only one historically committed pending epoch; successful recovery is necessary before further admission.
3. **Not live remote key succession.** `TLSClient544.read` authenticates a *fixed, frozen* witness floor, not the new succession epoch. No end-to-end remote witness rotation or remote epoch-highwater authority is qualified.
4. **Migration HOLD.** An existing SAPPHON-545 database without matching durable consumed-nonce index is rejected; no historical migration or reconstruction is authorized.
5. The generic `readback` adapter is a dependency-injection boundary: passing a fabricated callback is not evidence of network authentication. The two live tests use actual loopback mTLS.
6. Hardware power failure, concurrent multi-host writers, externally retained highwater and separate credential administration remain unverified.

## Reproduce

In an isolated Python environment with `cryptography` installed and the bundled source files:

```sh
python -m unittest test_epoch546.Epoch546Tests -v
python -m unittest test_live546.LiveAdapter546Tests -v
python -m unittest test_succession545.Succession545Tests -v
# Run the 14 test_544_ cases explicitly; unrestricted discovery inherits other suites.
python run546.py
sha256sum -c SHA256SUMS
```

`run546.py` builds a narrow, stable suite of the 46 selected cases.

## Next — SAPPHON-547

Apply each signed epoch transition to a separately administered mTLS witness enrollment and to its independently retained epoch-highwater before recognizing succession as final. Adversarially test competing remote writers, interrupted dual publication, certificate rotations, and independent historical tip readback. Keep **AUTHORITY HOLD** until separate administrative control is demonstrated.

**Hegemonic. Diodic. Temporal.**