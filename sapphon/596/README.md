# SAPPHON-596 — Signed Independent-Highwater Adoption Boundary

**AUTHORITY HOLD.** Publication verified after write; native test execution, externally administered custody, and hosted GitHub Pages deployment are not yet proven.

## Implemented

`RecoveryAdoption596` retains SAPPHON-595's recovered original SAPPHON-594 certificate in an **adopter-owned SQLite journal** with separately signed, hash-linked successor receipts. The service verifies both original verifier authorizations (SAPPHON-594 recovery and SAPPHON-595 read-only probe), authenticates the SAPPHON-595 witness response, and preserves the original recovered certificate bytes. Its new adoption receipt binds:
- predecessor adopter receipt digest,
- predecessor and committed successor recovery tips,
- SHA-256 identity of exact original SAPPHON-594 receipt bytes,
- original authorization and SAPPHON-595 probe hashes,
- trust domain enrollment digest,
- enrolled witness and verifier signing public keys.

A new adopter receipt is written in one local `BEGIN IMMEDIATE` SQLite transaction with `synchronous=FULL`. A separate caller must retain the resulting adoption-tip digest and present it on restart. If the caller presents a stale tip, removes adopted evidence, replays a recovery authorization, substitutes the receipt or changes ancestry, the reference service fails closed.

The verifier `verify_adoption` checks the signed adopter receipt against the actual SAPPHON-595 signed probe and original recovery evidence. It returns an adoption digest only after signature and provenance checks. It does **not** remotely validate the independence of the adopter's operator.

## Test specification

`test_adoption596.py` defines **10 dedicated adversarial cases** covering successful adoption, restart with external highwater, stale external adoption tip, duplicate adoption, foreign adopter signature, substituted original recovery certificate, changed adopter receipt, deleted journal after retention, precommit exception rollback, and POSIX hard-process exit before commit.

Run from a Python environment with `cryptography` and inherited SAPPHON module paths 492/574/584/585/588/589/590/591/592/593/594/595/596:

`python sapphon/596/test_adoption596.py`

**No 10/10 PASS is claimed here.** Git publication is not test execution; a POSIX `os._exit` precommit test does not establish physical power-cut resilience.

## Explicit trust boundary

The adopter database is logically distinct from the source/witness database. Its key and retained highwater are still provisioned by the same local test operator. A local separate DB is **not independent custody**. Safe authority requires separately administered signer enrollment, externally preserved adopter highwater that neither source nor witness can rewrite, and verifiable authenticated remote readback.

A crash after adopter SQLite commit but before delivering the new adoption-tip receipt leaves a pending unacknowledged adoption. Replaying `adopt` is forbidden. There is no automatic recovery or trustless cross-database atomicity. This is the next boundary.

## Next natural bound — SAPPHON-597

**One-Use Adoption-Acknowledgment Loss Reconciliation & External Original-Adoption Readback.** Read the exact committed SAPPHON-596 adoption certificate under a fresh signed probe, without creating another adoption row; verify it against a separately retained predecessor adoption tip and its original SAPPHON-595 recovery source.

\[\boxed{\mathrm{FINALITY}\Rightarrow\mathrm{ORIGINAL}\land\mathrm{SIGNED\ SUCCESSION}\land\mathrm{INDEPENDENT\ CUSTODY}}\]
