# SAPPHON-584 — Original Read-Receipt Recovery & Cross-Restart Verification

**Qualification:** 17/17 new tests PASS (completed batches 10 + 7); 15/15 inherited SAPPHON-583 tests PASS (completed batches 8 + 7). **32/32 selected PASS.** Each completed command used `-W error::ResourceWarning`.

## Scope

`recovery584.py` adds a signed `recover` operation to SAPPHON-583's atomic read/highwater database and exposes it through the existing mTLS server's `respond` dispatch. A recovery challenge has its **own nonce** and signs an original read nonce, retained highwater tip and original enrollment/floor identity. The remote custodian retrieves the exact stored original signed response from the committed `reads` row, matches its SHA-256 to the signed `atomic_anchors` row, verifies signatures, then issues a separately committed signed recovery response.

The client checks the server TLS certificate fingerprint, recovery signature, original read signature and original atomic-anchor signature. It returns the **original** signed read response; it does not execute the original read challenge again.

## Tests and reproduction

```sh
cd sapphon584
python -W error::ResourceWarning run584.py 0 10
python -W error::ResourceWarning run584.py 10 17
python -W error::ResourceWarning run583.py 0 8
python -W error::ResourceWarning run583.py 8 15
sha256sum -c SHA256SUMS
```

- Original response survives mTLS service restart with its original nonce unchanged.
- Reusing a recovery challenge nonce fails; an unknown original nonce fails.
- Tampered/missing original read and anchor records fail closed.
- Wrong TLS fingerprint, signing identity, anchor key, historical tip, or origin signer fails.
- The recovered original is not reconstructed from missing history.

## Explicit non-qualifications

- A crash **after the original SAPPHON-583 commit but before its transport response** is modeled through persisted-row recovery and restart; this release does **not** include a new physical process-crash injection at that exact post-commit point.
- The recovery journal is a separate local transaction, without independently held recovery-nonce highwater. Complete local journal deletion and loss of verifier pins remain a replay/finality gap.
- The source and the mTLS test service remain under one administrator; independent custody **HOLD**.
- Physical power-loss durability and full distributed atomicity remain unverified.
- GitHub Pages hosted deployment must be checked separately from source publication.

**Next: SAPPHON-585 — Recovery-Nonce Highwater & Cross-Journal Tamper Admission.**

*Three records preserve the original. Six boundaries authenticate recovery. Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
