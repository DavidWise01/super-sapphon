# SAPPHON-609 — Signed Acquisition Highwater Retention & Cross-Session Rollback

**AUTHORITY HOLD.** Native Python implementation, 14 adversarial tests and hosted CI have been authored and published. Actual GitHub Actions execution and independently operated remote custody remain unverified.

## Boundary

SAPPHON-608 can recover the **exact original SAPPHON-607 acquisition receipt** after the original request was durably consumed but its acknowledgment was lost. SAPPHON-609 introduces a separate signed local retention journal for this authenticated original receipt and its signed SAPPHON-608 recovery envelope.

The SAPPHON-609 custodian is enrolled with a public key **different** from both the acquisition and verifier public keys. This models a separately signed trust role, but **does not** prove different administrators, physical devices or independent highwater retention.

### Signed history

`RetainedHighwater609` stores append-only `retained609` rows with:

- an ordinal and previous **SAPPHON-609 custody** SHA-256 tip;
- original SAPPHON-607 acquisition predecessor and committed successor tips;
- the original consumed acquisition nonce and separate recovery-probe nonce (each unique within the 609 ledger);
- exact original verifier-signed SAPPHON-607 query, SAPPHON-608 recovery probe and original signed recovery result evidence;
- signed 609 custody receipt binding the exact original 607 receipt digest, 608 recovery-envelope digest, full recovery evidence hash and original 598 / 605 / 606 source tips;
- original-acquisition predecessor linkage across committed SAPPHON-609 epochs.

Each transaction begins `BEGIN IMMEDIATE`, audits its existing signed history against an **externally supplied expected custody tip**, verifies the recovered original 607 receipt and 608 envelope using enrolled keys, and inserts the evidence and signed custody receipt in one SQLite transaction. The existing SAPPHON-607 acquisition journal is **not written or reconstructed**. Restart requires the 609 tip held by the caller; a truncated or replaced database fails against that pinned tip.

The audit streams history with bounded `fetchmany(batch_size)` of 1–4096 rows rather than building an unbounded Python nonce collection. SQLite UNIQUE constraints enforce uniqueness of source acquisition receipt tips, original nonces, recovery nonces and custody receipt tips.

`verify_custody609` independently checks signed documentary evidence but does not claim externally controlled storage or finality.

## Adversarial tests

`test_retention609.py` defines 14 dedicated cases:

1. Original signed 607 acquisition certificate is authenticated and retained.
2. Restart with retained 609 signed highwater.
3. Stale 609 highwater fails.
4. Deletion of original retained history fails.
5. Modified retained original response fails.
6. Forged SAPPHON-608 recovery envelope fails.
7. Forged SAPPHON-609 custody signature fails.
8. Replay of original 607 acquisition fails.
9. Stale custody predecessor fails.
10. Custodian key equal to acquisition key is refused.
11. Simulated exception before 609 commit leaves no receipt.
12. POSIX child hard exit before commit leaves no receipt.
13. Two consecutive original 607 acquisitions retained across a fresh SAPPHON-609 session, with exact original 607 tip ancestry.
14. Substitution of the enrolled custody signer on restart fails.

Fixtures create actual local SQLite 607 and 609 journals and Ed25519-signed records, but original 598/605/606 records are **synthetic signed fixtures**. They are not evidence of production cross-domain custody.

### Run

The workflow `.github/workflows/sapphon609.yml` compiles 607–609 source and executes the dedicated SAPPHON-608 and 609 test suites. Python 3.13 and cryptography are configured.

```bash
PYTHONPATH=sapphon/589:sapphon/590:sapphon/591:sapphon/592:sapphon/593:sapphon/594:sapphon/595:sapphon/596:sapphon/597:sapphon/598:sapphon/603:sapphon/604:sapphon/605:sapphon/606:sapphon/607:sapphon/608:sapphon/609 python sapphon/609/test_retention609.py
```

**Results not claimed until an actual native test or Actions conclusion is observed.**

## Remaining HOLD conditions

- Separately enrolled signing identities do not prove independently administered custody. A single operator with the 607 and 609 keys and both SQLite databases could still replace the whole source/checkpoint history.
- External highwater authentication and retention must occur outside the mutable 609 journal. Caller-supplied tips are only meaningful when trust roots are separately retained and cannot be rewritten by the source holder.
- SAPPHON-607/608 original-source integration and SAPPHON-606 repaired audit require native qualification. The 609 suite focuses on original 607/608 signature retention and cross-session rollback.
- The SAPPHON-608 recovery **probe** is not durably consumed by 608. In 609 the signed recovery nonce is unique only within this one signed local custody journal.
- SQLite atomicity and injected `os._exit` do not certify power-loss durability, distributed atomicity, remote witness availability or hardware key custody.
- Hosted Pages and CI results remain unverified until independently observed.

## Next natural bound — SAPPHON-610

**Independently Controlled Witness Enrollment & Attested External Checkpoint Readback.** Specify and implement a mutually authenticated, separately operated checkpoint endpoint and signed readback challenge; require true independent retention of original SAPPHON-607/609 highwaters before qualification. Prohibit a self-signed local witness from releasing finality.

```
FINALITY => ORIGINAL RECOVERY
        AND SIGNED SUCCESSION
        AND INDEPENDENT CUSTODY
```
