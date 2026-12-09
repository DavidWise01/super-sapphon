# SAPPHON-630 — Signed Frozen-Verifier-Acknowledgment Highwater

**Hosted qualification: 122/122 PASS. Independent external custody: HOLD.**

## Boundary implemented

SAPPHON-630 extends the SAPPHON-629 frozen signed verifier-acknowledgment export with a **separately enrolled local Ed25519 highwater checkpoint**. It reads the exact canonical signed SAPPHON-629 verifier acknowledgment, verifies the original SAPPHON-628 signature, client/server enrollment, monotonic response sequence and predecessor response SHA-256. It signs the original acknowledgment digest together with the highwater sequence, previous signed verifier acknowledgment hash, previous SAPPHON-630 checkpoint hash, and checkpoint signer fingerprint.

Each checkpoint is published through an fsynced private stage, create-only same-directory hardlink, directory sync and exact final byte readback. Audit requires the explicit **caller-retained current signed checkpoint hash**, never infers the current tip from a potentially stale folder, and optionally compares the exported acknowledgment against the original SAPPHON-628 consumed-challenge SQLite journal row. An old otherwise valid source-journal snapshot does not pass the optional exact source readback against newer trusted highwater. If the original source or signed checkpoint is missing or altered, audit fails rather than reconstructing history.

## Verified hosted CI

- [Source: verifier_ack_highwater630.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/630/verifier_ack_highwater630.py)
- [122 tests: test_verifier_ack_highwater630.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/630/test_verifier_ack_highwater630.py)
- [Workflow: sapphon630.yml](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon630.yml)
- [Successful run 48309237729](https://github.com/DavidWise01/super-sapphon/actions/runs/48309237729) — **122 tests PASS**, no SQLite ResourceWarnings.

The complete suite inherits **104 SAPPHON-629 tests** and adds **18 SAPPHON-630 cases** for signed genesis checkpoint, restarted exact readback, two-checkpoint succession, stale current-pin rejection, missing/modified/symlinked original exports, missing/modified/symlinked signed checkpoints, swapped signing keys, duplicate highwater, absent/incorrect previous checkpoint or acknowledgment hashes, deleted source rows, restored older valid SQLite source snapshots and explicit external custody HOLD.

### Stop-on-error correction trace

The first run [48308778342](https://github.com/DavidWise01/super-sapphon/actions/runs/48308778342) failed because a new test helper shadowed an inherited original-checkpoint setup method, causing cascading fixture errors. A second run [48309081774](https://github.com/DavidWise01/super-sapphon/actions/runs/48309081774) completed 121 of 122 checks: the missing-export case correctly held, but the assertion expected the earlier phase's error wording. The SAPPHON-630 test fixture was corrected, without changing predecessor source modules. The subsequent full hosted run succeeded **122/122**.

## Hard qualification limits

All keys, source journals, frozen files, checkpoint signer and purported out-of-band trusted pin remain under the **same GitHub Actions administrator**. These checks do not establish a separately administered external custodian, independently held immutable highwater, hardware fault durability, native Rust parity, atomic cross-domain finality, or defense against simultaneous replacement of both local data and the trusted anchor. The authentic SAPPHON-566 and SAPPHON-569 original files remain unavailable, so original SAPPHON-610/612 integration remains HOLD. Live GitHub Pages deployment must be verified independently of file publication.

## Next natural bound — SAPPHON-631

**Verifier-Custody Challenge Consumption Bound to Signed SAPPHON-630 Highwater**: independently enroll a challenge signer, bind each one-use client request to the exact current signed verifier-acknowledgment checkpoint, retain a signed acknowledgment and predecessor challenge hash in a durable journal, then adversarially restore older valid source and challenge snapshots against an authentic current anchor. CI's same-owner stores continue to imply independent-custody HOLD.

```text
ORIGINAL SAPPHON-629 SIGNED VERIFIER ACK
                     │
             EXACT CANONICAL BYTES
                     │
      ENROLLED SAPPHON-630 ED25519 SIGNER
                     │
        CURRENT CHECKPOINT + PREDECESSOR
                     │
              TRUSTED CURRENT PIN
               ┌───────┴──────┐
             EXACT          STALE
               │              │
             VERIFY          HOLD
               │
       INDEPENDENT FINALITY HOLD
```

*Three originals preserve exact signed identity.*

*Six historical boundaries retain succession.*

*Nine witnesses refuse overwritten ancestry.*

**Hegemonic. Diodic. Temporal.**
