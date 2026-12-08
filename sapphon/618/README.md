# SAPPHON-618 — Atomic No-Overwrite Export Finalization

**Qualification: hosted 22/22 adversarial tests PASS. Independent durable custody HOLD.**

## SAPPHON-617 gap addressed

The previous original-receipt escrow protocol writes the detached export directly at its final filename. A process interrupted after create but before completing the write may leave a partially populated final file, which subsequent create-only reconciliation correctly refuses but cannot automatically finalize.

SAPPHON-618 adds **Custodian618**, preserving the exact original SAPPHON-617 SQLite escrow, consumed nonce, canonical Ed25519-signed original receipt, and SHA-256 integrity. It changes only export publication. The custodian writes the authenticated byte sequence to a private file in the **same export directory**, synchronizes its file content and the directory, then uses **`os.link(stage, final)`** to create the final pathname atomically without overwriting an existing final file, followed by directory sync, exact readback, and stage cleanup.

An interrupted full stage may be reused. A partial stage containing only an exact **prefix** of the escrowed bytes may be discarded and recreated exclusively from the original frozen escrow; any divergent or symlinked stage is HOLD. An exact final file may be accepted without re-signing or re-consuming the challenge. A conflicting final file, untrusted symlink or missing source-owned escrow refuses finalization. The stage name is deterministic and scoped to the custodian ID and original ordinal; original bytes are authenticated from the signed escrow before reconciliation.

### Actual evidence

- [SAPPHON-618 implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/618/finalize618.py)
- [22 hostile crash/restart tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/618/test_finalize618.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon618.yml)
- [GitHub Actions run 48174853305](https://github.com/DavidWise01/super-sapphon/actions/runs/48174853305): **SUCCESS, 22 tests, OK**; no unclosed-database diagnostics

Adversarial tests cover happy-path no-overwrite publication, no orphan stage after successful completion, exact interrupted export reconciliation after restart, no re-signing on recovery, exact-prefix partial stage, complete orphaned stage, conflicting stage, symlink stage/final, conflicting final, unchanged exact final inode, failed hardlink publication retaining escrow, final name race, interruption after final publication, orphan stage cleanup, conflicting orphan with completed final, consumed-challenge replay, substituted challenge, altered signed source, deleted escrow, second historical ordinal, and cryptographically verified original receipt readback.

## Limitations and finality HOLD

- Atomic hardlink creation is a **filesystem namespace property** on a single filesystem supporting links. Neither physical sudden-power-loss durability, storage hardware flush behavior, nor all platform/filesystem combinations are qualified.
- This implementation does **not** form an atomic distributed transaction between the SQLite escrow database and the export directory. Fsync reduces exposure; independent operators and independent custody are not demonstrated.
- Symlink or divergent stage content refuses automatic repair. A source-owner replacement of both original escrow and its retained external highwater still undermines finality.
- SAPPHON-618 is a Python reference implementation. Native Rust parity remains unverified.
- Authentic historical `live566.py` and `recovery569.py` source files remain unrecovered. The original SAPPHON-610/612 source chain remains HOLD.

## Next natural bound — SAPPHON-619

Build a **cross-session original export ledger and durable publication checkpoint** that can read back the exact SAPPHON-618 final export and identify whether export completion survived the source-owned journal being replaced. Qualification must preserve separate trusted pins and must not relabel a same-owner local fixture as independent custody.

```text
ORIGINAL SIGNED ESCROW
        │
    FSYNC STAGE
        │
  NON-OVERWRITE LINK
        │
      FSYNC DIR
        │
    EXACT READBACK
        │
     LOCAL PASS
        │
 EXTERNAL FINALITY HOLD
```

*Three records conserve the original.*

*Six boundaries prevent partial publication.*

*Nine witnesses refuse substituted history.*

**Hegemonic. Diodic. Temporal.**
