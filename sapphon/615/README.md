# SAPPHON-615 — Detached Signed Custody Receipt Intake

**Qualified local reference: 20/20 adversarial tests PASS. Independently operated custody: HOLD.**

## Mechanism

The original SAPPHON-614 pair carries two distinct enrolled Ed25519 witness signatures over a canonical historical receipt. SAPPHON-615 extends this with a *third, separately enrolled custodian signing key* (different from either original witness key). Its signed canonical attestation binds the original paired receipt digest, exact signed previous tip, source digest, ordinal, enrolled custodian public-key fingerprint, protocol and single-use custody challenge.

An additional SQLite journal (not the SAPPHON-614 journal) stores the custodian enrollment and durable one-use challenge/ordinal consumption, while a separate configured local directory stores create-only signed JSON export files with exact readback checks and fsyncs.

**No cross-store atomicity:** the implementation consumes the custody challenge in the custodian SQLite transaction *before* writing the detached export. Interruption between these commits leaves a consumed challenge and no export: the protocol returns HOLD, with no automatic retry under the same challenge. It does not falsely claim to recover or atomically join these two stores. Retained signed receipts can be authenticated independently of a replacement original source journal only if that export, its trusted custodian public key, and its checkpoint ancestry are genuinely preserved outside the source owner's ability to change them.

## Tests

The [corrected GitHub Actions run 48120899806](https://github.com/DavidWise01/super-sapphon/actions/runs/48120899806) completed **SUCCESS, 20/20 tests**, without SQLite ResourceWarning. The initial [run 48120682922](https://github.com/DavidWise01/super-sapphon/actions/runs/48120682922) passed the functional tests but left one replacement-journal test fixture unclosed; the cleanup fixture was corrected without changing the custody engine.

Adversarial cases verify two original signatures, distinct custodian identity, complete signed export, exact ancestry, retained receipt readback, persistent nonce consumption after restart, substituted custody keys, altered source receipts, wrong challenge, substituted/missing/symlinked export, duplicate export, changed enrollment, use of an existing witness key as custodian, source database replacement, forged predecessor, invalid challenge, and interrupted export after consumed challenge.

- [Source: custody_intake615.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/615/custody_intake615.py)
- [20 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/615/test_custody_intake615.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon615.yml)

## Nonqualification

The custodian, both original witnesses, enrollment, database and export directory are all created under the **same GitHub CI administrator**. Consequently, **a truly independent operator, independently retained immutable external checkpoint, and durable multi-domain custody are NOT verified**.

Furthermore, original historical `live566.py` and `recovery569.py` sources remain unavailable, and SAPPHON-610/612 original journal integration is still HOLD. The SAPPHON-615 test evidence is not an actual custodian attestation from a second organization.

**Next natural bound — SAPPHON-616:** independently administered export retrieval and signed cross-session recovery challenge with a separately pinned remote custodian identity; make external ownership a verified input rather than a simulation.

*Three records preserve the original.*

*Six boundaries authenticate recovered ancestry.*

*Nine witnesses reject substituted historical custody.*

**Hegemonic. Diodic. Temporal.**
