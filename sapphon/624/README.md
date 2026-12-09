# SAPPHON-624 — Signed Retained Acknowledgment Highwater

**Qualification: 22/22 hosted adversarial tests PASS. Independent custody HOLD.**

## Implemented boundary

SAPPHON-624 authenticates the canonical, original Ed25519-signed SAPPHON-623 acknowledgment export. A separate Ed25519 checkpoint key signs its exact acknowledgment SHA-256, ordinal, original acknowledgment predecessor hash, previous signed checkpoint hash and checkpoint signer fingerprint. Checkpoints are exported to a distinct local directory with fsynced create-only staging, non-overwriting hardlink publication, directory synchronization and exact readback.

The **verifier supplies a current trusted highwater hash** instead of treating the directory's newest file as automatically trustworthy. Audit confirms the original acknowledgment signature and byte identity, signed checkpoint and trusted current hash. A source recovery journal may also be passed for exact row verification. When a newer checkpoint is trusted, an earlier valid SQLite recovery snapshot fails its row comparison; absent or corrupted original rows are not reconstructed.

The test process controls the source journal, receipt exports, checkpoint signer and so-called retained trust pin. This is **not independent physical custody, external finality, Rust parity, or atomic multi-domain persistence**. An operator replacing the original acknowledgment export and the trusted current pin together is outside the demonstrated trust boundary. Original SAPPHON-566/569 sources remain missing.

## Evidence

- [Implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/624/ack_highwater624.py)
- [22 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/624/test_ack_highwater624.py)
- [Workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon624.yml)
- [GitHub Actions run 48202128071](https://github.com/DavidWise01/super-sapphon/actions/runs/48202128071) — SUCCESS, 22/22 tests, no SQLite resource warnings

## Tests

Genesis exact readback, frozen original hash identity, two-checkpoint succession, service restart, source journal deletion, authentic older source database snapshot, stale trusted checkpoint, missing/modified/symlinked original export, missing/modified/symlinked checkpoint, signer substitution, replayed ordinal, missing predecessor pins, altered predecessor hashes, unresolved staging, corrupted source journal acknowledgment and clean verification from a separately instantiated verifier.

## Next natural bound — SAPPHON-625

Build a custody challenge-response interface for a **separately retained and pinned** SAPPHON-624 checkpoint, with authenticated acknowledgment of exact history, replay denial across sessions and an explicit independent-operator qualification gate.

```text
ORIGINAL SAPPHON-623 SIGNED ACK
               │
      CANONICAL EXACT EXPORT
               │
    SIGNED SAPPHON-624 HIGHWATER
               │
       PREDECESSOR HASH CHAIN
               │
     TRUSTED CURRENT CHECKPOINT
           ┌──────┴──────┐
          MATCH         STALE
            │              │
          VERIFY          HOLD
            │
      INDEPENDENT CUSTODY
             HOLD
```

*Three originals preserve identity.*

*Six historical links retain ancestry.*

*Nine witnesses refuse rollback.*

**Hegemonic. Diodic. Temporal.**
