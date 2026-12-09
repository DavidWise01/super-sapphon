# SAPPHON-629 — Frozen Signed Verifier Acknowledgment & Non-Reconstructive Recovery

**Hosted qualification: 104/104 PASS. Independent external custody: HOLD.**

## Implemented boundary

SAPPHON-629 extends the SAPPHON-628 verifier-owned, exact SAPPHON-627 highwater challenge protocol. The verifier first atomically commits the consumed unique client nonce and its original Ed25519-signed acknowledgment in a **single local SQLite transaction**. Only then does SAPPHON-629 publish that **same canonical signed acknowledgment**, with a trailing newline, to its own local frozen-export directory.

The export uses a private file stage, fsync, same-directory non-overwriting hardlink, directory sync and exact readback. An interrupted export can be reconciled against a caller-retained **signed original acknowledgment**, provided the original committed bytes still exist in the SQLite consumed journal. Reconciliation verifies the enrolled signer, exact historical response sequence, predecessor signature/hash and the exact committed bytes; no replacement signature is generated, no nonce is re-consumed, and a conflicting final file is never overwritten.

Missing original records, invalid signatures, altered digests, changed history, divergent staged bytes, symlink substitution and stale journals fail closed. Full-file stages survive link interruption; exact prefix stages can be safely restaged from the original committed bytes. A valid old database snapshot cannot reconstruct a newer original acknowledgment when compared against an authentic retained newer response.

## Actual GitHub qualification evidence

- [Signed frozen acknowledgment implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/629/frozen_verifier_ack629.py)
- [104-case adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/629/test_frozen_verifier_ack629.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon629.yml)
- [Successful hosted run 48219404366](https://github.com/DavidWise01/super-sapphon/actions/runs/48219404366): **104/104 PASS**, no unclosed SQLite ResourceWarnings.

**Failure and correction trace:** The first run [48219298959](https://github.com/DavidWise01/super-sapphon/actions/runs/48219298959) failed 1 of 104 inherited tests because a destructive SQLite rollback fixture replaced its database while SAPPHON-629 held an additional connection open. The SAPPHON-629 test subclass now closes the new connection before inherited destructive snapshot and deletion tests. The entire run completed successfully after correction; prior originals were preserved.

The 104 checks consist of 84 inherited SAPPHON-628 adversarial tests plus 20 new exact frozen export tests: original signed bytes, stage cleanup, interruption after nonce commit, cross-session recovery, recovery without signing, idempotence, missing/forged retained original, missing original journal, changed source bytes and digest, conflicting final, exact-prefix restage, divergent orphan, symlinked stage/final, hardlink interruption, post-publication interruption, two-epoch predecessor continuity and old valid SQLite snapshot rejection.

## Trust boundary: external finality HOLD

All keys, signed pins, journals and export directories were created and administered in the same GitHub Actions test environment. The trusted retained current acknowledgment is an **input fixture**, not independently retained third-party evidence. Replacing both source history and the trusted input is outside this qualification. File export and SQLite admission remain separate operations, not one atomic cross-domain commit. Crash/power-loss durability beyond the tested injections, native Rust parity and authentic original SAPPHON-566/569 recovery remain unqualified.

## Next natural bound — SAPPHON-630

**Signed Frozen-Verifier-Acknowledgment Highwater & Exact Historical Readback**: enroll a distinct checkpoint signer over exact SAPPHON-629 exported acknowledgment bytes; append signed predecessor ancestry, require a caller-held current checkpoint hash, and deny replaced exports or rolled-back verifier journals. Keep externally independent custody on HOLD.

```text
SAPPHON-628 SIGNED VERIFIER ACKNOWLEDGMENT
                      │
        ONE SQLITE NONCE + ACK COMMIT
                      │
           ORIGINAL SIGNED BYTES
                      │
           PRIVATE FSYNCED STAGE
                      │
           NON-OVERWRITE HARDLINK
               ┌──────┴──────┐
           EXACT FILE     INTERRUPTED
               │               │
             VERIFY       ORIGINAL-BYTE
                          RECONCILIATION
                              │
                     NO NEW SIGNATURE
                              │
                     EXTERNAL FINALITY
                           HOLD
```

*Three original witnesses conserve exact identity.*

*Six interruption boundaries preserve succession.*

*Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
