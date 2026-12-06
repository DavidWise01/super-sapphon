# SAPPHON-561 — Persistent Deployment Highwater & Retained Trust Pin

**Qualification:** 83/83 selected tests PASS (18 new warning-clean + 65 inherited with a multiprocessing `fork()` deprecation warning). **INDEPENDENT AUTHORITY: HOLD.**

## Boundary

`highwater561.py` adds a persistent SQLite highwater log with `BEGIN IMMEDIATE` transactional admission, unique nonce and ordinal, Ed25519 operator signature, full-history ancestry readback, and exact deployment / enrollment binding. `PinnedHighwaterVerifier561` requires a separately supplied historical hash and ordinal. Unexpected advancement fails closed, pending an independently authenticated pin update.

The 18 new tests cover persistent restart readback, duplicate nonces, incorrect operator keys, corrupted rows, truncation, enrollment / deployment / signing-key substitution, and the joint root replacement counterexample. The inherited 65 tests exercise historical mTLS readback and earlier detached operator / escrow behavior.

### Limits

- This is a **local reference**, not an independently administered host or hardware-backed monotonic counter.
- Source administrator can replace *both* retained history and all externally provisioned verifier pins; the deliberate counterexample accepts that replacement under new roots.
- SQLite `synchronous=FULL` alone does not establish power-loss survival or physical storage guarantees.
- No live SAPPHON-560 mTLS endpoint integration for new SAPPHON-561 highwater report. That integration is a next bound.
- 65 inherited tests PASS but retain an upstream `multiprocessing` fork warning.
- GitHub Pages deployment and externally held keys must be verified separately.

## Run

```bash
python -W error::ResourceWarning -m unittest -v test_highwater561
python -m unittest -v test_deployment560 test_remote559 test_custody558 test_detached557
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**

*Three signatures preserve the original.*

*Six boundaries authenticate inherited deployment history.*

*Nine commitments retain HOLD until independent custody survives.*
