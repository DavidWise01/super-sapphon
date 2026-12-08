# SAPPHON-607 — Authenticated Original Keeper Acquisition & 605/606 Checkpoint Parity

**AUTHORITY HOLD.** Source, 13-test integration suite, CI workflow and HTML have been committed. Test execution and hosted deployment are not claimed until GitHub Actions returns an observed run conclusion.

## Acquisition boundary

The source of truth is the existing SAPPHON-598 `accepted598` keeper ledger. SAPPHON-607 does not create a substitute 598 certificate. It opens that database using SQLite URI `mode=ro`, runs the existing `ExternalAcceptance598._audit` over the full signed history against a caller-retained 598 acceptance tip, and extracts the exact last `receipt` bytes.

It separately opens the existing SAPPHON-606 bounded-index database read-only and runs `BoundedNonceIndex606._audit` across the full indexed history using bounded fetch batches and the separately enrolled SAPPHON-605 admission key. It extracts the newest original SAPPHON-605 receipt, SAPPHON-606 signed index receipt, and epoch evidence bundle.

The critical cross-store test is byte identity: the latest source certificate embedded inside the signed 606 epoch bundle must equal the exact last receipt read from the live 598 keeper database. It is not enough for two different objects to have similar fields or a matching hand-copied hash. The 605 tip is separately compared to the 605 receipt digest carried through the 606 ledger; the 606 tip is checked against the caller-provided external highwater.

## Signed acquisition receipt

A verifier-signed one-use acquisition request binds the expected 598 source tip, 605 admission tip, 606 nonce-index tip, prior acquisition tip, enrollment digest and unique nonce. After both source stores pass their own audits, the acquirer writes a signed receipt and the exact original 598 / 605 / 606 certificate bytes to a separate acquisition journal in one SQLite transaction.

The acquisition receipt commits to all three original digests, exact byte SHA-256 values, source enrollment, query digest and previous acquisition tip. The acquisition journal is separately restart-audited against a caller-provided highwater. Replaying the consumed query, substituting one of the source tips, or editing stored bytes fails closed.

**The 598 source and 606 index are opened read-only.** Only the new acquisition journal is written. This is a local reference adapter; separate SQLite files do not prove separate operators or remote custody. The acquisition operation reads the 598 and 606 stores in separate SQLite snapshots. Exact signed byte parity detects different heads, but this is not a distributed atomic snapshot.

## Tests and hosted qualification

`test_acquisition607.py` defines 13 tests:
1. Exact original 598 certificate byte parity with the 606 epoch.
2. Independent verifier of the signed acquisition receipt.
3. Source keeper database remains read-only.
4. Nonce-index database remains read-only.
5. Wrong 598 highwater rejected.
6. Wrong 605 highwater rejected.
7. Wrong 606 highwater rejected.
8. Altered original keeper receipt rejected by the 598 auditor.
9. Reused one-use acquisition nonce rejected.
10. Acquisition journal restart with retained tip.
11. Stale acquisition tip rejected.
12. Exception before acquisition commit leaves no receipt.
13. Forged acquisition signature rejected.

The fixture uses an actual SAPPHON-598 table shape and the real SAPPHON-598 audit function with cryptographically signed fixture records; it is **not** a connection to a live production keeper. It also builds a signed 605 epoch and a signed 606 bounded index for that same exact source receipt.

Run in the configured repository environment:

```bash
PYTHONPATH=sapphon/492:sapphon/589:sapphon/590:sapphon/591:sapphon/592:sapphon/593:sapphon/594:sapphon/595:sapphon/596:sapphon/597:sapphon/598:sapphon/603:sapphon/604:sapphon/605:sapphon/606:sapphon/607 python sapphon/607/test_acquisition607.py
```

The workflow `.github/workflows/sapphon607.yml` installs cryptography on Python 3.13 and runs SAPPHON-603, 605, 606 and 607 test suites. **No PASS is claimed until a real GitHub Actions conclusion is observed.**

## SAPPHON-606 correction

While preparing this phase, a source review found an undefined variable and malformed escaped newline in the published SAPPHON-606 predecessor check. That implementation was repaired in commit `f491afd` and the 606 README now documents the correction. The previously written 606 13-case suite has not yet been executed after the repair; the 607 workflow runs it as a prerequisite.

## Explicit HOLD boundaries

- The 598 and 606 databases are supplied by a test fixture in the authored suite. No user production database, live keeper endpoint, remote witness service or external account has been accessed.
- The new acquisition journal is a separate local SQLite file and its signing key is locally supplied. Independent administration, immutable offsite storage, mutually authenticated transport, hardware key protection and external highwater retention are unproven.
- Read-only 598 and 606 snapshots are acquired sequentially. No distributed transaction coordinates them. The exact source certificate comparison rejects inconsistent heads but does not prove simultaneous capture.
- A crash after the acquisition journal commits but before its new tip is retained externally leaves a pending successor. This phase does not yet provide loss-of-acquisition-acknowledgment reconciliation.
- POSIX exception/transaction tests are not physical power-loss qualification. GitHub file readback is not a successful Actions run or Pages deployment.

## Next natural bound — SAPPHON-608

**Acquisition-Receipt Acknowledgment-Loss Readback & Externally Retained Cross-Store Snapshot Checkpoint.** Recover the exact original 607 receipt after a committed acquisition response is lost, without consuming another source nonce. Bind an independently retained 607 tip to the original 598, 605 and 606 commitments, then verify exact source parity after restart.

\[\boxed{\mathrm{FINALITY}\Rightarrow\mathrm{ORIGINAL\ RECOVERY}\land\mathrm{SIGNED\ SUCCESSION}\land\mathrm{INDEPENDENT\ CUSTODY}}\]
