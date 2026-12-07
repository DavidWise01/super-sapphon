# SAPPHON-600 — Dual-Witness Signed Historical Parity

**Local targeted qualification: 15/15 PASS (Python 3, cryptography 46.0.4, SQLite, Linux). AUTHORITY HOLD.**

The executable code and 15-case unittest were run locally on December 7, 2026. First run: 14 passed, 1 failed because an absent witness certificate raised an unhandled key error. The implementation was changed to reject an absent witness with `Hold`, and the validator now requires both witness public keys to be explicitly enrolled by the verifier rather than accepting a self-nominated public key. **Second run: 15/15 PASS.** One POSIX `fork` deprecation warning was emitted in the local threaded Python environment; the child hard-exit test nevertheless passed.

## Protocol and evidence

`dual_witness600.py` accepts a source-signed SAPPHON-598 acceptance-shaped certificate and stores the **original canonical certificate bytes** independently in two signed, hash-linked SQLite witness journals (`Witness600`). Each witness owns a different Ed25519 key and identity, signs its own source digest, source ordinal and predecessor, witness predecessor, and enrolled keeper/enrollment metadata. Journal readback audits the historical chain against a **caller-provided expected highwater**, refusing source history erasure, substitution, unsigned changes, duplicate admission, nonconsecutive source ordinal, and a different source predecessor.

`verify_dual` checks a source-signed certificate and BOTH independently pinned witness public keys and expected witness tips, comparing the same signed original source tip against a separately retained expected source tip. An absent, substituted, stale, or mismatched witness causes `Hold`.

```text
          ORIGINAL SAPPHON-598 SIGNED ACCEPTANCE
                             |
                    original byte digest
                    /                  \
        WITNESS A                       WITNESS B
        Ed25519 A                       Ed25519 B
        SQLite A                        SQLite B
          tip A                           tip B
                    \                  /
                    EXTERNAL HIGHWATERS
                  source tip + A tip + B tip
                             |
                      PARITY / HOLD
```

## Test execution

`cd sapphon/600 && python test_dual_witness600.py`

15 targeted cases:
- dual signed parity and fresh restart against each retained tip;
- stale witness tip and wrong external source tip denial;
- changed source acceptance, foreign witness signature, duplicate key, duplicate identity;
- deleted witness history and substituted original stored bytes;
- duplicate source admission, wrong enrollment;
- controlled pre-commit exception rollback;
- missing witness denial;
- POSIX `os.fork` / `os._exit(77)` before SQLite commit.

The test suite creates **synthetic, cryptographically signed SAPPHON-598-shaped certificates**. It does **not** fetch or audit a live original SAPPHON-598 SQLite database, nor execute the full SAPPHON-492→599 dependency chain. The validator uses a standalone canonical JSON + Ed25519 implementation, not a cross-tested import from `succession492`; actual interop and exact-byte parity against original production records remain unverified. There is no hosted GitHub Actions qualification claim.

## Authority HOLD

**Two distinct keys and two local files do not demonstrate independent custody.** Both keys and journals are under the same local test operator. No independently administered remote witnesses, registered external enrollment records, immutable/offsite historical highwaters, or independently authenticated remote readback were proven. A coordinated attacker controlling source, both journals, and all external highwater pins could fabricate another consistent history. A POSIX process exit is not hardware power loss or distributed atomicity.

The implementation is a bounded documentary parity validator. Do not use the `documentary_parity` result as a finality grant: it explicitly returns `independent_custody_qualified: false`.

## Next natural bound — SAPPHON-601

**Original Custody Integration, Signed External Enrollment and Remote Witness Readback.** Cross-check actual original SAPPHON-598 receipt bytes and the historical highwater supplied by two administratively separated witness services. Qualify independent challenge consumption and retention; keep finality HOLD until external evidence exists.

Finality => ORIGINAL ∧ SIGNED SUCCESSION ∧ INDEPENDENT CUSTODY.
