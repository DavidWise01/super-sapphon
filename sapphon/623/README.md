# SAPPHON-623 — Frozen Signed Recovery Acknowledgment & Original-Byte Reconciliation

**Hosted qualification: 24/24 PASS. Independently retained custody: HOLD.**

## Exact boundary

SAPPHON-623 extends the SAPPHON-622 signed recovery acknowledgment transaction with a create-only, frozen export. The original SAPPHON-622 admission first commits the one-use consumed challenge and canonical signed Ed25519 acknowledgment **together in a single SQLite transaction**. A separate export step creates a private stage containing **exactly those previously committed signed bytes**, fsyncs the stage, publishes a final path using a non-overwriting hardlink on the same filesystem, synchronizes the directory, reads the final bytes back exactly, and cleans up the stage.

The `reconcile623` path requires the **caller-retained current signed acknowledgment**, plus an optional exact previous signed acknowledgment and trusted SAPPHON-621 seal hash. It verifies their Ed25519 signatures and expected ancestry, then matches the **exact signed acknowledgment bytes and digest** against the original SAPPHON-622 `consumed` journal record. An interrupted export is completed by copying only those original authenticated bytes; **no new signature, invented receipt, or duplicate challenge consumption** occurs. A missing original acknowledgment or changed source-owned journal returns HOLD rather than reconstructing history.

An existing exact export is accepted without overwriting. A conflicting final export, symlinked path, divergent orphan stage, missing protected original record, altered digest or changed challenge fails closed. A stage with only a prefix of the exact original may be restaged from the surviving signed acknowledgment journal.

## Qualification evidence

- [Engine: frozen_ack623.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/623/frozen_ack623.py)
- [24 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/623/test_frozen_ack623.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon623.yml)
- [Hosted CI run 48201590955](https://github.com/DavidWise01/super-sapphon/actions/runs/48201590955): **SUCCESS**, 24/24, no unclosed SQLite database warning

Tests cover exact signed byte publication, hash identity, interrupted post-commit export, cross-session no-resign reconciliation, idempotent readback, absent/forged trusted acknowledgment, conflicting final export, missing original journal acknowledgment, modified signed bytes and hash, modified challenge, wrong predecessor, partial/divergent/symlinked stage, symlink final, failed hardlink, post-export interruption, replay of consumed challenge, two-epoch exact ancestry, restoring an older valid SQLite snapshot against newer acknowledgment, deletion of previous local epoch, and restarted second-epoch exact readback.

## Strict HOLD boundaries

- The only protected original source for reconciling a missing export is the existing SAPPHON-622 SQLite journal; if that journal and its original signed acknowledgment disappear, reconstruction is **not** permitted.
- A signed acknowledgment held as an out-of-band input is **not necessarily independently retained**. The CI administrator controls all keys, journal, export folder, and pinned receipt fixtures. Independent operator custody, durable external finality and simultaneous journal + pin replacement resistance remain HOLD.
- The SQLite admission and filesystem publication are **separate operations**, not a distributed atomic transaction. Sudden physical power loss, complete historical external durability and native Rust parity are unverified.
- Original SAPPHON-566/569 source files remain unavailable. Full SAPPHON-610/612 original journal integration remains HOLD.

## Next natural bound — SAPPHON-624

Authenticate a **separately retained current frozen-export highwater** and perform signed cross-session external readback with exact predecessor ancestry. Test replacement of local source, export, and recovery databases against a trusted out-of-band immutable receipt, without pretending one-owner CI storage is independent custody.

```text
SAPPHON-622 ORIGINAL SIGNED ACK
               │
       ONE SQLITE COMMIT
               │
         EXACT BYTES
               │
      PRIVATE FSYNC STAGE
               │
      NON-OVERWRITE LINK
          ┌────┴────┐
       SURVIVES   INTERRUPTED
          │          │
        VERIFY   ORIGINAL-BYTE
                 RECONCILIATION
                     │
               VERIFY OR HOLD
                     │
             EXTERNAL FINALITY
                   HOLD
```

*Three records conserve original identity.*

*Six boundaries retain authentic consumed challenges.*

*Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
