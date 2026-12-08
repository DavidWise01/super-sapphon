# SAPPHON-604 — Original-Source Multi-Epoch Dual-Witness Succession

**AUTHORITY HOLD.** Source and 13-case adversarial test suite published. Test execution and hosted GitHub Pages are unverified at publication time. Two keys and two local databases do not establish independently administered custody.

## What changes after SAPPHON-603

SAPPHON-603 admits a genesis signed original SAPPHON-598 acceptance with two original witness readbacks and SAPPHON-602 recovery envelopes, then explicitly refuses a second epoch. SAPPHON-604 adds `EpochJournal604` with an **append-only multi-epoch SQLite ledger** and a separately signed receipt for each committed epoch.

Each epoch must carry:
- the original SAPPHON-598 keeper-signed source certificate at its exact canonical byte identity;
- its **source ordinal** equal to the next epoch number and its signed `previous_acceptance_tip` equal to the previously retained source digest;
- two separately enrolled SAPPHON-600 witness certificates, each naming its exact prior witness-certificate tip and the same source predecessor;
- each witness’s verifier-signed SAPPHON-601 query, original witness-signed response, verifier-signed SAPPHON-602 recovery probe and original witness-signed recovery envelope;
- source + witness A + witness B signed ancestry, captured in an original-evidence SHA-256 and an admission-signer-certified succession record;
- an **external expected admission tip** on restart, which must be retained outside the mutable journal to resist rollback.

`verify_epoch` verifies the signatures and exact field commitments of the original source, witness, query, response, and recovery certificates. `EpochJournal604._audit` replays every epoch from genesis, checks predecessor links and signed receipts, then compares its final tip to the caller’s externally retained tip. Failed predecessor, substituted original certificate, missing witness, replayed epoch, and rolled-back journal cause HOLD.

For each epoch, the reference fixture creates a new epoch-local SAPPHON-601 challenge journal whose readback ordinal starts at one. **Persistent global challenge-ordinal succession across epochs is not qualified by this protocol.** This limitation is explicit; no inference of distributed one-use semantics.

## Test specification

`test_epoch604.py` defines 13 targeted scenarios:
1. Two valid signed source/witness epochs.
2. Restart with externally retained epoch highwater.
3. Stale historical highwater rejected.
4. Signed source predecessor fork rejected.
5. Wrong witness-A predecessor rejected.
6. Wrong witness-B predecessor rejected.
7. Forged original source signature rejected.
8. Missing second witness rejected.
9. Duplicate second epoch rejected.
10. Deleted second epoch rejected.
11. Tampered first epoch rejected.
12. Precommit injected failure rolls back the next epoch.
13. POSIX child `os._exit` before commit preserves the previous epoch.

Run with `cryptography` and the 603 + 604 paths:

```bash
PYTHONPATH=sapphon/603:sapphon/604 python sapphon/604/test_epoch604.py
```

The GitHub Actions workflow `.github/workflows/sapphon604.yml` executes the SAPPHON-603 predecessor test suite and these SAPPHON-604 cases on Python 3.13 after push. **Workflow success is not claimed until a real run and conclusion are observed.** At publication check, no run was returned for the workflow-creation commit.

## Qualification boundary

The fixture evidence is **cryptographically signed but synthetic**. There is no confirmed live SAPPHON-598 keeper database integration, independently retained third-party witness highwater, separate operator, distributed crash-safe commit, Rust parity, physical power-loss qualification or independently administered remote readback. The adopter's local SQLite `synchronous=FULL` setting alone cannot prove these properties.

## Next natural bound — SAPPHON-605

**Cross-Epoch Durable Challenge-Ordinal Succession & Original Keeper Acquisition.** Bind original SAPPHON-601 one-use challenge ordinal and nonce histories across source epochs without resetting or reconstructing their histories. Replace fixture-produced original receipts with live, authenticated original keeper-ledger readback. Require independent witness highwater consumption before finality release.

`FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.`
