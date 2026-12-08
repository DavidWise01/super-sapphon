# SAPPHON-619 — Signed Original-Export Publication Highwater

**Hosted qualification: 22/22 adversarial tests PASS. Independently retained custody: HOLD.**

## Proven local protocol boundary

SAPPHON-619 consumes the complete signed, exactly published SAPPHON-618 detached custody export and authenticates it using the already pinned SAPPHON-614 dual-witness and SAPPHON-615 custodian keys. It creates a **separate Ed25519-signed publication checkpoint** containing the exact SAPPHON-618 export SHA-256, original signed paired-receipt tip, historical ordinal, previous signed publication-checkpoint hash, and fingerprint of the checkpoint signer.

Each checkpoint is staged in a retained local directory, file-synced, published with a create-only hardlink, and directory-synced. It is not permitted to overwrite an existing checkpoint, and orphaned stages block new issuance pending assessment. Later checkpoints require a caller-supplied trusted predecessor hash, matching the exact previous checkpoint file and a valid signature under the pinned checkpoint key. Readback always authenticates the original signed export and the signed checkpoint. The verifier must supply a **separately retained trusted current checkpoint hash**: audit rejects a substituted, lost, old or forged local checkpoint.

A source journal can be replaced without automatically rewriting the retained export and checkpoint **in this local test configuration**. This does **not** establish an independently operated custody service: the entire setup still belongs to one GitHub Actions administrator. An attacker with control over both the source journal and the verifier's supposedly trusted checkpoint can still perform rollback. Real cross-domain durability, hardware sudden-power-loss survival, independently administered signer custody, and Rust-native parity are unqualified.

## Evidence

- [Source: checkpoint619.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/619/checkpoint619.py)
- [22 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/619/test_checkpoint619.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon619.yml)
- [GitHub Actions run 48176623693](https://github.com/DavidWise01/super-sapphon/actions/runs/48176623693) — **completed SUCCESS**, 22 tests, OK; no unclosed SQLite resource warnings

The adversarial suite covers original genesis publication, exact export SHA-256, restarted pinned verification, second-checkpoint succession, absent and wrong predecessor pins, duplicate ordinal, forged/missing/symlinked checkpoint, substituted signer, stale current highwater, replaced or missing original source export, forged original pair, lost original source journal, wrong historical challenge, returning an older checkpoint against a newer trusted tip, reused custodian signing key, orphan checkpoint stage, forged predecessor, and original export readback after recovery restart.

## Limits

- The historical SAPPHON-566 `live566.py` and SAPPHON-569 `recovery569.py` authentic original source files remain unavailable. Original SAPPHON-610/612 journal integration remains HOLD.
- The test checkpoint directory and Ed25519 signer are *locally separate*, **not operator-independent**. No independent custody or external finality has been demonstrated.
- The checkpoint export and original journal are not one distributed atomic transaction.
- SAPPHON-619 tests a Python implementation in GitHub Actions, not native Rust parity.

## Next natural bound — SAPPHON-620

Qualify a verifier-side, immutable **separately controlled highwater pin** and challenge freshness across sessions, including rollback of the source-owned checkpoint directory. A local simulation cannot elevate independence; actual external custody requires a separately operated authority and retained evidence.

```text
   ORIGINAL SIGNED SAPPHON-618 EXPORT
                  │
           EXACT SHA-256
                  │
       ED25519-SIGNED CHECKPOINT
                  │
        PREDECESSOR HASH CHAIN
                  │
       TRUSTED CURRENT HIGHWATER
             ┌────┴────┐
          MATCH       STALE
            │           │
          VERIFY        HOLD
            │
     INDEPENDENT CUSTODY
            HOLD
```

*Three records conserve the original.*

*Six boundaries preserve signed publication.*

*Nine witnesses reject substituted ancestry.*

**Hegemonic. Diodic. Temporal.**
