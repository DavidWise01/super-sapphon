# SAPPHON-557 — Detached Operator Challenge & Origin Replacement Qualification

**Phase CLXXXVII · December 6, 2026 · AUTHORITY HOLD**

## Verified local results

- **18/18 PASS** new detached-operator tests, including actual child OS process readback (separate PID).
- **15/15 PASS** inherited SAPPHON-556 operator-escrow cases.
- **33/33 selected PASS**, not the entire historical SAPPHON suite.
- The new 18-case run is warning-clean under `python -W error -m unittest test_detached557 -v`.
- Repeated test challenge nonces are persisted in a SQLite `consumed` ledger using `BEGIN IMMEDIATE`; original signed responses are retained. Audit catches corrupt consumption rows.
- The detached floor is install-once, signed, and pinned to a digest and public key provisioned separately from origin data. Repeated identical enrollment is idempotent; conflicting enrollment fails closed.
- Surviving detached evidence rejects missing or substituted local escrow records and verifies nonce-bound operator signatures after an OS process restart.

## Security and authority limits

The detached service uses another **process, not an independently administered remote host**. It is not deployed over a live remote network or mTLS in this phase; the 556 suite separately includes loopback mTLS evidence. The test subprocess inherits key material through a Linux fork and is not an independent custodian. The same administrator can erase both detached records and the verifier's out-of-band pins, provision replacement signing keys, and create an apparently valid new genesis; a dedicated adversarial test reproduces this counterexample. If an external verifier retains its original pins, that substituted history is rejected.

The signed consumption table prevents repeated nonce use in tested scenarios but is not a globally distributed atomic registry. SQLite FULL synchronous protects normal commit semantics; hardware power-loss and separate-host durability are not qualified. The original source reservation and completion ledgers are not included in this selected end-to-end test.

**No independent finality claimed.** The HOLD boundary requires a remote administrator with independently controlled keys and retained immutable checkpoint evidence.

## Reproduction

```sh
python -W error -m unittest test_detached557 -v
python -m unittest test_escrow556 -v
sha256sum -c SHA256SUMS
```

Linux `fork` is required for the cross-process test. The reference includes `detached557.py`, `test_detached557.py`, inherited SAPPHON-556 modules, exact test logs, and a checksum manifest.

## Next natural bound — SAPPHON-558

**Out-of-Band Independent Custodian Provisioning & Remote Immutable Historical Tip.** Move the signed floor and enrollment keys onto an independently administered host or retention service, require mutually authenticated network readback, preserve the original public key and historical commitment in a distinct authority domain, and challenge complete origin-host replacement without silently rebinding pins.

**Hegemonic. Diodic. Temporal.**
