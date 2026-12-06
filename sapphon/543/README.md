# SAPPHON-543 — Separate-Process Historical Witness

**Phase CLXXIII · December 6, 2026 · AUTHORITY HOLD**

## Verified qualification

**72/72 selected local tests PASS**: SAPPHON-539 (14), 540 (15), 541 (18), 542 (12) and 543 (13). Reproduction log, complete source, dependencies, and SHA-256 manifest are included in the SAPPHON-543 reference archive supplied with this qualification.

SAPPHON-543 adds a loopback TCP witness operating in a distinct Python process. It owns an Ed25519 signing operation and an append-only SQLite historical floor. The client pins the service public key, sends a fresh 256-bit nonce, and validates a signed response binding the request digest, operation, nonce, and historical certificate. The witness verifies the enrolled original SAPPHON-541 pin signature before advancing its ordinal.

## Adversarial outcomes

- Matching source pin and retained checkpoint: accepted.
- Sequential remote floor and idempotent repeat readback: accepted.
- Forged source pin certificate, altered pin digest, substituted witness key: HOLD.
- Origin journal and source pin rollback while witness history survives: HOLD.
- Service outage or missing historical floor: HOLD.
- Restart of witness and public-key-only checkpoint readback: PASS.
- **Negative security result**: joint rollback of origin, pin, and witness under the same administrator permits a replacement genesis. Test deliberately reproduces this remaining vulnerability.

## Authority boundary

The remote witness is **not a separately administered remote host**. It runs on loopback; TCP transport is **not encrypted** and must not be exposed publicly. The test administrator can still access the service key and both sides of the persisted history. There is no end-to-end original SAPPHON-517 live-ledger acquisition or distributed atomicity proof in this phase. **Independent finality remains HOLD.**

## Reproduction

Run from the complete SAPPHON-543 archive after extraction with Python 3 and cryptography:

```bash
python test_thirdparty539.py
python test_principal540.py
python test_tip541.py
python test_external542.py
python test_remote543.py
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-544

Separate administrative custody on a remote host, independently provisioned mTLS credentials, externally frozen genesis, and challenge/readback that survives full originating administrator replacement.

**Hegemonic. Diodic. Temporal.**