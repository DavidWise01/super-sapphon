# SAPPHON-626 — Exact Frozen Signed Custody Response Export

**Hosted qualification: 44/44 adversarial tests PASS. Independent external custody: HOLD.**

## Exact implementation

SAPPHON-626 extends SAPPHON-625's authenticated highwater one-use challenge protocol. SAPPHON-625 commits the consumed unique nonce and the exact Ed25519-signed response in a **single SQLite `BEGIN IMMEDIATE` transaction** before any detached export is attempted. SAPPHON-626 then stages the canonical original committed response bytes with a terminal newline in a separate local export directory, synchronizes the file and directory, uses a non-overwriting atomic hardlink to publish the final filename, synchronizes again, verifies exact readback, and discards the stage.

After interruption, `reconcile626` requires the caller-retained, original **signed current response**, verifies its Ed25519 signature, ordinal, enrollment, highwater digest and exact predecessor, and compares the canonical signed bytes byte-for-byte to the original SAPPHON-625 `consumed` row. It refuses a missing original response instead of constructing a replacement. It never signs a new receipt or consumes another challenge. An exact final export is accepted unchanged. Conflicting final exports, divergent stages, symlinks, missing prior signed responses, mutated source bytes and changed retained hashes fail closed. An interrupted partial stage that contains only a prefix of the exact committed original can be discarded and re-created from that original.

### Observed GitHub Actions evidence

- [Engine: frozen_response626.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/626/frozen_response626.py)
- [44-case regression suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/626/test_frozen_response626.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon626.yml)
- [Successful run 48204882324](https://github.com/DavidWise01/super-sapphon/actions/runs/48204882324) — **44/44 PASS**, Python 3.13, no SQLite ResourceWarnings.

An initial hosted run [48204805464](https://github.com/DavidWise01/super-sapphon/actions/runs/48204805464) failed **1 of 44** because the second-epoch test mistakenly passed the delivery envelope rather than its enclosed signed receipt. The test argument was fixed in commit `f0b74f0`, then the complete hosted suite passed. No qualification status was granted before that successful rerun.

The suite contains all 24 inherited SAPPHON-625 tests plus 20 SAPPHON-626 export tests: exact signed bytes, normal stage cleanup, interruption after original commit, same original readback after restart, never re-sign during reconciliation, idempotent exact readback, absent or forged current trusted response, missing original committed row, mutated original bytes and hash, conflicting final file, partial/divergent stages, symlinked stage and final, interrupted hardlink recovery, interruption after final publication, exact second-epoch predecessor continuity, and an authentic older valid SQLite snapshot rejected against a newer retained signed response.

## Strict trust boundary

The local SQLite journal, export directory, signer keys, supposed out-of-band current response and source highwater fixture are all controlled by the **same GitHub Actions operator**. This qualifies a local protocol demonstration only. It does **not** prove independently administered immutable storage, actual cross-organization custody, native Rust parity, physical sudden-power-loss durability, or atomic distributed finality. An operator replacing *both* the journal and purportedly trusted current response remains outside this local boundary. The original SAPPHON-566 and SAPPHON-569 historical sources remain unavailable, and SAPPHON-610/612 original-ledger integration remains HOLD.

## Next natural bound — SAPPHON-627

**Signed Frozen-Response Highwater & Cross-Session Publication Readback:** bind the exact SAPPHON-626 exported response to an enrolled verifier-signed monotonic checkpoint, require the current retained checkpoint from an independently administered verifier before accepting history, and test replacement of the source journal and response exports. Same-owner CI witness still means independent custody HOLD.

```text
SAPPHON-625 AUTHENTIC SIGNED RESPONSE
                   │
      ONE SQLITE NONCE + RECEIPT COMMIT
                   │
        ORIGINAL CANONICAL BYTES
                   │
         PRIVATE FSYNCED STAGE
                   │
        NON-OVERWRITING HARDLINK
              ┌────┴────┐
           COMPLETE   INTERRUPTED
              │           │
            VERIFY     RECONCILE
                          │
                NO NEW SIGNATURE
                          │
                INDEPENDENT FINALITY
                       HOLD
```

*Three originals conserve exact signed identity.*

*Six interruption boundaries preserve historical succession.*

*Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
