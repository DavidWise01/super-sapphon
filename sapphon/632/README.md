# SAPPHON-632 — Frozen Signed Challenge Response & Non-Reconstructive Recovery

**Hosted qualification: 160/160 PASS. Independent external custody: HOLD.**

## Implemented boundary

SAPPHON-632 extends the signed SAPPHON-631 highwater challenge protocol with a detached, create-only **frozen original signed response export**. SAPPHON-631 commits the consumed one-use challenge and original Ed25519-signed acknowledgment together in SQLite, using `BEGIN IMMEDIATE` and `synchronous=FULL`. The export occurs **after** that transaction.

Publication uses a canonical copy of the *original committed signed response bytes*, a private same-directory stage, file and directory fsync, a non-overwriting hardlink, and an exact final-file readback. The on-disk export adds only a final newline. If interrupted before or after publication, `reconcile632` requires the current caller-retained original signed response, authenticates its enrolled key and history, and compares it byte-for-byte to the committed SAPPHON-631 source row. An exact existing final file is retained unchanged; conflicting final files and divergent or symlinked stages fail closed. Recovery never invokes the signing key, re-consumes a nonce, invents a missing original receipt, or overwrites a conflicting export.

The one-use transaction and detached filesystem publication remain **two separate storage operations**, not distributed atomic persistence. A valid older SQLite snapshot cannot produce the missing newer committed original signed response when a newer signed response is independently supplied as a trusted comparison value.

## GitHub Actions qualification

- [Implementation — frozen_custody_response632.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/632/frozen_custody_response632.py)
- [160-case adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/632/test_frozen_custody_response632.py)
- [Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon632.yml)
- [Hosted run 48335616897](https://github.com/DavidWise01/super-sapphon/actions/runs/48335616897): **SUCCESS, 160/160**, no unclosed SQLite ResourceWarnings.

All **140 inherited SAPPHON-631 checks** were preserved. The 20 new cases cover original signed bytes, stage cleanup, post-commit/pre-export interruption, restart reconciliation, **no re-signing**, idempotent exact readback, missing/forged current original, missing/altered original source row, changed digest, conflicting final files, prefix-stage recovery, divergent stage, symlinked stage and final, failed hardlink recovery, post-export interruption, two historical signed responses and restored older valid SQLite snapshot denial. The inherited destructive database snapshot test closes the new export connection first to maintain exact WAL fixture isolation.

## HOLD boundary

The signer keys, caller-retained signed responses, original journal, frozen export and checkpoint directories are controlled by **one GitHub Actions administrator**. Independent durable external retention, separate custodian approval, cross-domain atomicity, physical power-loss testing and native Rust parity remain unverified. The authentic original SAPPHON-566/569 source files and original SAPPHON-610/612 ledger integration remain unverified.

## Next natural bound — SAPPHON-633

**Signed Frozen-Custody-Response Highwater & Cross-Session Original Readback:** enroll a distinct signed checkpoint authority over the exact SAPPHON-632 frozen response, retain predecessor hashes, require an explicitly pinned current checkpoint and compare the original SAPPHON-631 journal against it. All same-admin CI fixtures continue to imply **independent finality HOLD**.

```text
SAPPHON-631 SIGNED ONE-USE RESPONSE
                     │
         ORIGINAL SQLITE COMMIT
                     │
       FROZEN CANONICAL SIGNED BYTES
                     │
        PRIVATE STAGE + FILE FSYNC
                     │
         NON-OVERWRITE HARDLINK
               ┌─────┴─────┐
             EXACT      INTERRUPTED
               │             │
             VERIFY       RECONCILE
                            │
                       NO RE-SIGN
                            │
                     EXTERNAL FINALITY
                          HOLD
```

*Three original records preserve identity.*

*Six boundaries reconcile interrupted history.*

*Nine witnesses refuse reconstructed ancestry.*

**Hegemonic. Diodic. Temporal.**
