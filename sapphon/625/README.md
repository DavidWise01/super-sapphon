# SAPPHON-625 — Authenticated Highwater Custody Challenge & Durable One-Use Response

**Hosted qualification: 24/24 PASS. Independent external custody: HOLD.**

## Implemented boundary

SAPPHON-625 authenticates an exact signed SAPPHON-624 highwater checkpoint and corresponding original SAPPHON-623 recovery acknowledgment **before** consuming a recovery challenge. A caller-signed Ed25519 request binds a fresh challenge nonce, historical checkpoint ordinal, exact current signed highwater SHA-256 and the hash of the previous signed SAPPHON-625 response.

The local challenge authority verifies the current checkpoint and optional original SAPPHON-622 consumption journal, pins server/client/highwater signing identities, and uses SQLite `BEGIN IMMEDIATE` plus `synchronous=FULL` to commit an **exact signed response and unique consumed challenge in one local transaction**. Each response binds its ordinal, one-use nonce, current checkpoint, previous response, enrolled client and server key fingerprints, and monotonic response sequence.

Cross-session response verification requires the caller's retained last **signed** response. If the service journal has been reset or rolled back to an older valid SQLite snapshot, a newer trusted response prevents further admission. Missing, altered or symlinked retained checkpoints, missing original exported recovery acknowledgments, changed source rows, substituted signing keys and replayed nonces fail closed. Pre-validation failures do not consume the nonce.

## Hosted evidence

- [Implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/625/custody_challenge625.py)
- [24 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/625/test_custody_challenge625.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon625.yml)
- [GitHub Actions run 48203164963](https://github.com/DavidWise01/super-sapphon/actions/runs/48203164963) — **SUCCESS, 24/24 PASS** with no ResourceWarning diagnostics.

Qualification covers genesis response, signed next-response ancestry, persistence on restart, replay and missing predecessor refusal, forged prior, wrong client signature, challenge substitution, wrong highwater or ordinal, missing original export and signed checkpoint, forged checkpoint, missing source row, denial without challenge consumption, corrupted signed response bytes/digest, signer enrollment substitution, restored older valid SQLite snapshot, deleted database against a trusted response, forged response mutation, cross-session replay, and explicit custody HOLD.

## Limits

- All signing keys, original exports, source journals, checkpoint directories and pinned client response fixtures are under **one GitHub Actions administrator**. This does not qualify independent signing, immutable third-party retention or separate operator control.
- The response receipt lives only in a local SQLite journal. A future frozen signed response export will be needed for recovery after interruption and independently administered readback.
- Physical sudden-power-loss durability, hardware-backed signing, native Rust parity and multi-domain atomic finality remain unverified.
- Authentic historical SAPPHON-566 and SAPPHON-569 original source files remain unavailable, so original SAPPHON-610/612 chain integration remains HOLD.

## Next natural bound — SAPPHON-626

**Frozen Signed Challenge-Response Export & Retained Authentication.** Freeze exact original SAPPHON-625 responses in a create-only, fsynced export after local admission. Reconcile interrupted export from committed original bytes without re-signing and retain external-highwater HOLD until an actual separate custodian is observed.

```text
CURRENT SAPPHON-624 SIGNED HIGHWATER
                │
       PINNED ORIGINAL ACK
                │
      CLIENT-SIGNED NONCE
                │
      LAST SIGNED RESPONSE
                │
       ONE SQLITE COMMIT
           ┌────┴─────┐
          PASS       REPLAY / ROLLBACK
           │                │
       SIGNED ACK          HOLD
           │
   INDEPENDENT CUSTODY
          HOLD
```

*Three originals preserve identity.*

*Six historical links retain ancestry.*

*Nine witnesses refuse rollback.*

**Hegemonic. Diodic. Temporal.**
