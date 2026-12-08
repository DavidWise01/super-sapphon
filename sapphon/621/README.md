# SAPPHON-621 — Immutable Signed Verifier Highwater & Snapshot Rollback

**Hosted qualification: 22/22 PASS; independently operated custody: HOLD.**

## Exact implemented boundary

SAPPHON-621 extends SAPPHON-620's monotonic verifier journal with a locally retained, **Ed25519-signed create-only highwater seal**. Each seal binds the exact authenticated SAPPHON-620 verifier checkpoint hash, historical ordinal, enrolled seal-signing public key fingerprint, and SHA-256 of the previous seal. The canonical signed JSON is staged and fsynced before publication via a non-overwriting filesystem hardlink. A verifier must receive the **current trusted seal digest as an out-of-band input**; it is never inferred from a possibly rolled-back local seal directory.

The `FrozenHighwater621.audit` operation rejects a replaced or older verifier SQLite snapshot when its ordinal or checkpoint digest differs from the current trusted highwater. A legitimate older snapshot can still have authentic signed checkpoint records, but it does not satisfy the new ordinal/digest. On restart, the verifier recovers its original trust enrollment and verifies the signed seal only if the expected current historical tip still matches. An original journal replacement does not create a new signed seal.

**Strict limits:** the implementation is a local signed-seal and verifier-tip comparison. It does **not** independently reacquire original SAPPHON-618 export bytes during seal audit; the original SAPPHON-619/620 checkpoint and export validation remain distinct required checks. The signer and seal directory are CI-controlled, and the so-called out-of-band trusted current seal is a test fixture held by the same administrator. This is **not** independent custody, a distinct operator, remote recovery, native Rust parity, or hardware power-loss durability. A party able to replace *both* the verifier journal and the externally supplied current seal can still roll back the entire local fixture.

## Actual qualification evidence

- [Frozen signed highwater engine](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/621/frozen_highwater621.py)
- [22 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/621/test_frozen_highwater621.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon621.yml)
- [Run 48184406793](https://github.com/DavidWise01/super-sapphon/actions/runs/48184406793) — **SUCCESS, 22/22 tests**, no SQLite ResourceWarning observed

Test scope includes signed genesis seals, restarted readback, two-checkpoint succession, exact historical seals across sessions, restoring an older **valid SQLite snapshot** after the successor seal is trusted, forged or missing current pins, substituted predecessor, missing/altered/symlinked seal, missing prior seal, duplicate ordinal, new signing keys and enrollment substitutions, corrupted verifier checkpoint digests and receipts, total verifier journal removal, disappearance of the publication-side checkpoint, orphan staged seals, and exact signed byte readback.

## Original-source and finality HOLD

Authentic original historical files `sapphon/566/live566.py` and `sapphon/569/recovery569.py` remain unavailable. SAPPHON-610/612 original journal integration remains HOLD, as do separately administered signing and immutable external highwater.

**Next natural bound — SAPPHON-622:** verifier challenge consumption bound to the *current externally pinned signed seal*, durable acknowledgement on a separate authority, and adversarial replay across complete database and receipt-source replacement. Do not promote same-owner fixtures to independent custody.

```text
  SAPPHON-620 SIGNED VERIFIER TIP
                  │
       ED25519 SEAL + ORDINAL
                  │
       PREVIOUS SIGNED SEAL HASH
                  │
       IMMUTABLE LOCAL EXPORT
                  │
    TRUSTED CURRENT SEAL DIGEST
             ┌────┴────┐
          EXACT       STALE
            │           │
         VERIFY        HOLD
            │
    EXTERNAL FINALITY HOLD
```

*Three records preserve exact identity.*

*Six boundaries reject valid-but-stale snapshots.*

*Nine witnesses remember the current highwater.*

**Hegemonic. Diodic. Temporal.**
