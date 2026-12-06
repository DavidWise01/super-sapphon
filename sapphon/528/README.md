# SAPPHON-528 — Outboard Historical Checkpoint & Five-Ledger Rollback Qualification

**Phase CLVIII · December 6, 2026 · AUTHORITY HOLD**

## Local qualification

- **45/45 PASS**: 34 inherited five-UID SAPPHON-527 cases and 11 new outboard checkpoint cases.
- `outboard528.py` verifies the signed SAPPHON-527 fifth tip, retains a separate signed SQLite checkpoint head, enforces sequence and exact-certificate digest replay, and requires a separately provisioned pinned outboard Ed25519 public key before admission.
- With its outboard journal surviving, rollback of all five original local histories to genesis fails admission.
- **Adversarial limitation reproduced:** the same administrator can delete the outboard journal as well, and a common rollback to genesis then succeeds. The vulnerability test passes only because it correctly detects this limitation.
- Tests cover signed observation, restart survival, shared-admin rollback, exact replay, substituted fifth key, substituted outboard key, ledger corruption, valid sequential tips, stale tip, conflicting sequence, and outboard erasure.

## Verification boundary

This is an **outboard authority interface and single-host local test harness**, NOT an independently administered remote custodian. Neither external hosting, independent account control, mTLS, out-of-band key enrollment, HSM/WORM storage, durable power-loss recovery, complete live original SAPPHON-521/522 source acquisition, nor release finality were proven. The outboard verifier's signing key and SQLite journal remain within the test administrator's control. The source completion sidecar also remains non-atomic with original reservation records.

**RELEASE FINALITY: HOLD.**

## Reproduction

Run only in an isolated root-capable Linux container with `cryptography` installed:

```sh
python -m unittest test_remote527.CrossUid527Tests test_outboard528.Outboard528Tests -v
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-529

Run the outboard authority in a separately administered host/account with independently provisioned pinned keys; test remote disconnect, endpoint impersonation, remote journal rollback, local five-ledger erasure, and fail-closed admission against a historical checkpoint retained outside the origin administrator.

**Hegemonic. Diodic. Temporal.**