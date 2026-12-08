# SAPPHON-620 — Verifier-Owned Highwater Pin & Cross-Session Rollback

**Hosted qualification: 22/22 adversarial tests PASS. Independently operated verifier: HOLD.**

## Verified reference boundary

SAPPHON-620 introduces a verifier-owned SQLite checkpoint journal, separate in path and role from the SAPPHON-619 signed publication checkpoint directory. Every verifier record binds the authentic, signed SAPPHON-619 checkpoint JSON, the SHA-256 digest of its canonical signed bytes, historical ordinal and previous checkpoint hash. The verifier pins the enrolled SAPPHON-619 Ed25519 public key fingerprint and refuses any enrollment substitution after reopening its journal.

Admission verifies the exact original export identity and source tip through the SAPPHON-619 `read_checkpoint` path. A first checkpoint must be genesis. Later checkpoints require the caller's **trusted current highwater**, matching the retained verifier journal's latest signed checkpoint tip, plus the expected next ordinal and signed predecessor. Every highwater update is a single SQLite `BEGIN IMMEDIATE` transaction with `synchronous=FULL`. A fresh verifier journal, or one rolled back to an older snapshot, fails to authenticate against a separately retained nonempty current highwater.

An audit requires the exact expected ordinal, the current caller-retained trusted highwater, and a matching authenticated SAPPHON-619 signed source checkpoint. Wrong or missing original checkpoint data, altered verifier receipt bytes, changed predecessor, wrong signer enrollment, missing current pin, and substituted source exports are denied.

**Trust boundary:** all signing keys, publication directories, SQLite journals and caller-retained highwater in this CI suite are locally created and controlled by the **same GitHub Actions administrator**. Therefore, a corrupt administrator able to replace both the verifier journal and the caller's supposedly independent highwater is not defeated. Neither external independent custody, true remote verifier administration, hardware-backed key custody, cross-domain atomicity, power-loss durability nor native Rust parity has been established.

## Qualification evidence

- [Verifier journal implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/620/verifier_highwater620.py)
- [22 adversarial regression tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/620/test_verifier_highwater620.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon620.yml)
- [GitHub Actions run 48178648291](https://github.com/DavidWise01/super-sapphon/actions/runs/48178648291) — **SUCCESS, 22 tests, OK**, no unclosed SQLite database diagnostics.

The suite includes genesis pin, exact cross-session readback, signed second checkpoint ancestry, restart audit, replay, missing and wrong highwater, complete verifier journal removal against retained pin, missing/forged/symlinked source checkpoint, changed export bytes and source pair, substituted enrollment or signer key, mutated verifier tip or receipt, stale checkpoint ordinal, wrong previous pin, skipped ordinal, replaced original journal, and changed predecessor history.

## Source and finality HOLD

Authentic historical `live566.py` and `recovery569.py` files are still missing. The original SAPPHON-610/612 witness integration remains HOLD.

**Next natural bound — SAPPHON-621:** adversarial verifier snapshot rollback with an independently retained immutable highwater interface and exact historical proof of nondecreasing succession. Keep a strict distinction between an injected test fixture and an actual external custodian.

```text
      SIGNED SAPPHON-619 PUBLICATION
                   │
       VERIFIER-ENROLLED ED25519
                   │
       CANONICAL SIGNED RECEIPT
                   │
      VERIFIER JOURNAL HIGHWATER
                   │
       CALLER-RETAINED PIN
              ┌────┴────┐
            MATCH      STALE
              │          │
           VERIFY       HOLD
              │
     INDEPENDENT CUSTODY
             HOLD
```

*Three records preserve the original.*

*Six boundaries retain exact ancestry.*

*Nine witnesses refuse historical rollback.*

**Hegemonic. Diodic. Temporal.**
