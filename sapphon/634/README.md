# SAPPHON-634 — Authenticated One-Use Custody Challenge over SAPPHON-633 Signed Highwater

**Hosted qualification: 196/196 PASS. Independent external custody: HOLD.**

## Implemented protocol

SAPPHON-634 introduces a distinct Ed25519-signed client challenge domain over the exact current SAPPHON-633 signed highwater checkpoint, itself binding original SAPPHON-632 frozen signed custody-response exports. A client request signs a unique challenge nonce, precise original checkpoint sequence, trusted current checkpoint SHA-256, and previous authenticated SAPPHON-634 response hash. The verifier enrolls and checks distinct client, server and highwater signing keys.

Before any nonce is consumed, the protocol audits the current SAPPHON-633 checkpoint against the authentic original SAPPHON-632 frozen response and **requires** the original SAPPHON-631 consumed-challenge journal. It refuses missing original records and altered source receipts. Successful admission commits the unique nonce and canonical signed SAPPHON-634 response together in one local SQLite `BEGIN IMMEDIATE` transaction with `synchronous=FULL`. The response signs the exact historical highwater, challenge, enrolled identities, predecessor signed response and monotonic verifier response sequence.

On restart, a caller-retained signed SAPPHON-634 response must agree with the last source journal digest. An old, otherwise authentic SQLite snapshot cannot accept a new challenge when the caller presents a newer signed response. Identical replayed nonces and substituted signer identities are denied.

## Observed GitHub-hosted evidence

- [Implementation — custody_challenge634.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/634/custody_challenge634.py)
- [196-test adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/634/test_custody_challenge634.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon634.yml)
- [Successful run 48377768001](https://github.com/DavidWise01/super-sapphon/actions/runs/48377768001): **196/196 PASS**, no unclosed SQLite ResourceWarnings.

The suite preserves **178 inherited SAPPHON-633** original-source and highwater checks, adding **18** SAPPHON-634 adversarial cases: signed genesis response, two linked challenges, restart continuity, replay after restart, missing/forged signed predecessor, substituted challenge signer, signed nonce mismatch, stale trusted checkpoint without consumption, missing original SAPPHON-632 export, missing signed SAPPHON-633 checkpoint, mandatory original source-journal requirement, changed original source row, altered consumed receipt, rollback to an older valid SAPPHON-634 journal snapshot, enrollment substitution, authenticated second SAPPHON-633 checkpoint and continued independent-custody HOLD.

**Stop-on-error correction:** First hosted run [48377518175](https://github.com/DavidWise01/super-sapphon/actions/runs/48377518175) reported 195/196: the new missing-original test removed the earlier SAPPHON-629 export, rather than the SAPPHON-632 export actually authenticated by SAPPHON-633. Correcting this test fixture produced the full hosted PASS in commit `06a5229`. Predecessor implementations were not weakened.

## Trust boundary and unresolved status

All original journals, signing keys, checkpoint directories, frozen response exports and caller-retained trusted pins in CI share a **single administrator**. This qualification **does not** establish independent third-party custody, separately operated immutable highwater, protection against simultaneous replacement of both local history and the trusted input, cross-domain atomic finality, physical sudden-power-loss durability or Rust-native parity. SAPPHON-566 and SAPPHON-569 original historical source files remain unavailable, so original SAPPHON-610/612 integration remains HOLD.

## Next natural bound — SAPPHON-635

**Frozen Signed SAPPHON-634 Challenge Response & Exact Non-Reconstructive Recovery.** Export the originally committed SAPPHON-634 signed response through fsynced create-only publication, reconcile interruption from the exact SQLite committed bytes without re-signing or re-consuming challenges, and adversarially reject conflicting exports, symlink substitutions and historical rollback. External custody remains HOLD.

```text
SAPPHON-633 CURRENT SIGNED HIGHWATER
                    │
    ORIGINAL SAPPHON-632 RESPONSE READBACK
                    │
         CLIENT-SIGNED ONE-USE NONCE
                    │
          LAST TRUSTED SIGNED RESPONSE
                    │
          ONE LOCAL SQLITE TRANSACTION
               ┌───────┴───────┐
              PASS            REPLAY
                │               │
          SIGNED RESPONSE      HOLD
                │
        INDEPENDENT EXTERNAL FINALITY
                   HOLD
```

*Three originals preserve identity.*

*Six boundaries conserve signed succession.*

*Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
