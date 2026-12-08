# SAPPHON-617 — Original Signed-Receipt Escrow & Interrupted Export Reconciliation

**Qualification: 24/24 hosted adversarial tests PASS. Independent custody and external finality HOLD.**

## Boundary repaired

SAPPHON-615 commits a consumed custody challenge in one SQLite database, then writes its signed receipt to a different detached export location. A process interruption after the database commit can leave an already consumed challenge without any detached receipt, making replay or retry inadmissible.

SAPPHON-617 provides a **new compatible admission path**, `Custodian617.admit617`, which commits three items within one local SQLite transaction: the consumed challenge, the original cryptographically signed custody receipt's **exact canonical bytes**, and the SHA-256 hash of those bytes. It then performs create-only export and exact readback. If an interruption prevents the export, `reconcile617` may complete the missing export using **only the exact bytes already retained in the original SQLite escrow**. It does not regenerate a receipt, re-sign, recreate missing original source evidence, or consume the challenge again.

Reconciliation requires the exact original SAPPHON-614 paired historical receipt, its pinned predecessor, both original witness keys, the pinned custodian key and source digest, and the unchanged consumed challenge record. Every escrow byte sequence, exact receipt signature, hash and destination is reauthenticated. If an existing export differs from the frozen original, it returns HOLD rather than overwriting it. A missing or corrupted escrow record means **no recovery**, not reconstruction. A hard exit may leave a partial export file that prevents create-only reconciliation; partial-file cleanup and cross-store power-loss durability have **not** been qualified.

This implementation improves local crash consistency **within the original escrow SQLite database**. Its export directory remains a second storage domain without an atomic cross-domain commit. A source owner capable of replacing the SQLite escrow *and* any untrusted highwater still defeats independent finality. Thus real independently administered custody and external highwater are **not established**.

## Qualification evidence

- [Original signed-receipt escrow implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/617/escrow617.py)
- [24 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/617/test_escrow617.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon617.yml)
- [GitHub Actions run 48150042342](https://github.com/DavidWise01/super-sapphon/actions/runs/48150042342) — **SUCCESS, 24/24 PASS**, no unclosed SQLite database warnings

Tests include local original-byte admission, interrupted commit/export, exact readback after restart, second reconciliation, challenge replay and reused ordinal rejection, wrong recovery challenge, altered escrow bytes or hash, absent escrow, altered consumption record, counterfeit original paired receipt, signer substitution, conflicting preexisting export, symlink denial, interrupted export system call, interrupted post-export response, changed ordinal, source predecessor forgery, database loss, later ordinal recovery, nonconsumption on denied source evidence, and exact Ed25519 signature survival.

## Original-source and custody qualification HOLD

Original historical `live566.py` and `recovery569.py` remain unavailable. The SAPPHON-610/612 original-journal chain remains HOLD. SAPPHON-617 tests run under one local GitHub Actions administration, not a demonstrably independent custodian.

**Next natural bound — SAPPHON-618:** explicit crash-safe export finalization using staging, atomic rename and external retained pins, with tests for orphaned staging files and partial export prevention; no external finality claim without a genuinely separate operator.

```text
ORIGINAL SIGNED RECEIPT
     + CONSUMED CHALLENGE
     + ESCROW DIGEST
             │
      ONE SQLITE COMMIT
             │
      CREATE-ONLY EXPORT
             │
       ┌─────┴─────┐
       │           │
    SURVIVES     INTERRUPTED
       │           │
     ACCEPT     RECONCILE ONLY
               FROZEN BYTES
                   │
              VERIFY OR HOLD
```

*Three records preserve the original.*

*Six boundaries reconcile interrupted succession.*

*Nine witnesses refuse reconstructed receipts.*

**Hegemonic. Diodic. Temporal.**
