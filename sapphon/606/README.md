# SAPPHON-606 — Bounded Persistent Cross-Epoch Nonce Index

**AUTHORITY HOLD.** Implementation and 13 targeted test cases committed. Native test execution and the hosted workflow conclusion are not yet verified. This phase does not qualify independently administered custodial finality.

## Defect addressed

SAPPHON-605 reconstructed a Python set containing every historical readback nonce during every full audit. That made memory consumption grow with the entire archive, despite the persistent journal. SAPPHON-606 replaces that unbounded in-memory set with a persistent SQLite index.

## Index design

`nonce_index606.py` maintains two linked tables:

- `nonce606`: the original readback nonce is the PRIMARY KEY, globally unique across witness A and B. A second uniqueness constraint prevents a witness ordinal from being inserted twice. Each row binds the witness identity, witness ordinal, source epoch, original query digest, exact response tip, predecessor transcript tip and source tip.
- `epochs606`: an append-only signed epoch receipt binds the previous index receipt, exact SAPPHON-605 admission receipt, original source tip, both witness tips, both response tips and a deterministic digest/count of the epoch's indexed nonce rows.

The original SAPPHON-605 source receipt is verified against an explicitly enrolled admission public key. Its predecessor admission tip and predecessor source tip must continue the exact previously retained SAPPHON-605 chain. Its signed evidence digest must match the exact bundle bytes supplied to the new index. No replacement source or witness certificates are generated.

## Bounded audit

Every historical epoch and every nonce-index digest is scanned with SQLite `fetchmany(batch_size)`; the accepted batch size is 1 through 4096. The audit does not construct a Python collection proportional to historical nonce count. The database primary key rejects cross-witness duplicate nonce values. For each epoch, the signed index checkpoint binds the deterministic nonce-row digest and requires exactly two witness rows. Global row count and orphan checks detect missing or detached records. Restart requires the separately supplied index highwater to match the final signed index receipt.

The source-605 predecessor highwater is separately recorded and checked on every epoch. This prevents a locally valid but disconnected 605 admission receipt from being inserted into the 606 index.

## Test specification

`test_nonce_index606.py` defines 13 cases: two-epoch bounded admission; restart with externally retained 606 tip; stale tip rejection; cross-witness global PRIMARY KEY collision; deleted nonce record; substituted nonce-index row; tampered signed 606 checkpoint; missing 605 source receipt; forged 605 predecessor; invalid batch size; exception rollback of both nonce and epoch rows; POSIX hard exit before commit; and replay attempt from an earlier epoch.

The test fixtures use actual Ed25519 signatures but synthetic source/witness epoch evidence constructed by the predecessor test fixtures. They are not a live independent keeper database.

## Run

The GitHub Actions workflow `.github/workflows/sapphon606.yml` installs cryptography and runs predecessor suites 603, 604 and 605 before the SAPPHON-606 tests:

```bash
PYTHONPATH=sapphon/603:sapphon/604:sapphon/605:sapphon/606 python sapphon/606/test_nonce_index606.py
```

**No local or hosted 606 PASS is claimed here.** The workflow file has been committed; its run and conclusion must be read from GitHub Actions before qualification. POSIX `os._exit` is not a physical power-loss test.

## Remaining HOLD conditions

- The nonce index is a local SQLite database; independent administrative custody is not established.
- Expected 606 and 605 highwaters must be retained outside the databases and authenticated by a separate authority. A coordinated rewrite of both store and caller pins remains outside this local proof.
- Recovery probes (SAPPHON-602) are read-only and not persistently consumed by this index. Only original readback challenge nonces are indexed as one-use witness operations.
- The index remains a full-history audit, but its working memory is bounded by `batch_size`; time and disk usage still grow with archive size.
- No live source keeper acquisition, remote witness endpoint, Rust parity, cross-domain atomicity, or hardware power-loss qualification is established.
- The index imports SAPPHON-605's verifier. Any changes in 605 evidence shape require explicit versioned migration; no silent conversion is permitted.

## Next natural bound — SAPPHON-607

**Authenticated Original-Keeper Acquisition & Signed External Nonce-Index Checkpoint Retention.** Replace fixture-supplied SAPPHON-605 evidence with live read-only source acquisition, externally enroll and retain the 605 source and 606 index tips, and reconcile index-checkpoint acknowledgment loss without recreating consumed nonces.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.


## Post-publication audit correction — December 7, 2026

A later source review found that the initially committed 606 audit contained an undefined local reference in its predecessor check (and a malformed escaped newline in that expression). That version was not syntactically/semantically qualified. The implementation was corrected in commit `f491afd`: the audit now initializes and advances an explicit `prior_605` value while streaming each source-admission receipt, compares the stored predecessor column to that retained local chain tip, and checks the signed 605 receipt against the previous source epoch and witness/response evidence. The code was fetched back after correction.

The earlier 13-case test file remains the proposed regression suite; it has **not** been executed after this correction. SAPPHON-607's workflow includes the 606 suite before the new keeper-acquisition tests. Until an actual Actions conclusion is observed, SAPPHON-606 remains execution-unverified.
