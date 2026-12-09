# SAPPHON-627 — Signed Frozen-Response Highwater & Cross-Session Publication Readback

**Hosted qualification: 62/62 PASS. Independently operated custody: HOLD.**

## Exact boundary

SAPPHON-627 reads the **exact frozen SAPPHON-626 response export**, including its canonical JSON and trailing newline. It verifies the original SAPPHON-625 Ed25519 server signature, enrolled client key, original response sequence and exact predecessor-response digest before issuing an independent *local* Ed25519-signed publication checkpoint. Each checkpoint signs the exact original response SHA-256, historical sequence, previous response digest, previous signed checkpoint digest and checkpoint-signing key fingerprint.

Checkpoints are created with a private same-directory stage, fsynced file and directory, **non-overwriting hardlink publication**, directory sync and exact readback. The verifier requires an **explicit caller-supplied current checkpoint hash**; it never declares a locally discovered file to be automatically current. With an optional source journal, audit also requires the original signed response bytes and consumed challenge metadata to match the exact SAPPHON-625 SQLite record.

The tests deny missing or forged response exports, symlink substitution, altered checkpoints, wrong signing identity, stale highwater digests, missing predecessor pins, conflicting historical hashes, deleted source rows and rollback of an original SQLite journal to a prior valid snapshot.

## Hosted evidence

- [Implementation: response_highwater627.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/627/response_highwater627.py)
- [62-test adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/627/test_response_highwater627.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon627.yml)
- [GitHub Actions run 48214720494](https://github.com/DavidWise01/super-sapphon/actions/runs/48214720494): **SUCCESS, 62 tests, no SQLite ResourceWarnings**

The 62-case suite consists of 44 inherited SAPPHON-626 tests plus 18 new cases: first highwater signed exact readback, restarted verifier, two historical checkpoints, stale current highwater refusal, missing/replaced/symlinked original response, missing/replaced/symlinked signed checkpoint, substituted signer, duplicate checkpoint, absent or incorrect predecessor pins, changed prior response hash, deleted source journal records, restored older valid SQLite source snapshot, and explicit independent custody HOLD.

## Status and limits

- **Qualified:** GitHub-hosted Python tests of exact signed frozen-response highwater, monotonic signed checkpoint ancestry, and original source-journal rollback detection **when the caller retains the trusted current checkpoint**.
- **Not qualified:** independently operated external custodian, separately administered durable retained highwater, simultaneous replacement of local history *and* trusted pins, cross-domain atomic storage, physical power-loss durability, or Rust-native parity.
- The original SAPPHON-566 `live566.py` and SAPPHON-569 `recovery569.py` sources remain unavailable, so full authentic SAPPHON-610/612 original-ledger integration is still HOLD.
- Hosted GitHub Pages deployment must be verified separately from committing static Pages-oriented HTML.

## Next natural bound — SAPPHON-628

**Verifier-Owned Checkpoint Consumption & Cross-Session Source/Highwater Rollback Challenge.**

Bind a signed one-use verifier challenge to the current SAPPHON-627 highwater, store the consumed challenge and signed verifier acknowledgment atomically in one local durable transaction, and test prior valid source/journal snapshots against a separately retained current acknowledgment. Do not promote one-owner CI fixtures to independently controlled custody.

```text
SAPPHON-626 ORIGINAL SIGNED RESPONSE
                  │
          EXACT EXPORT BYTES
                  │
       SIGNED SAPPHON-627 HIGHWATER
                  │
          PREDECESSOR HASH CHAIN
                  │
         TRUSTED CURRENT PIN
             ┌─────┴─────┐
          MATCH         STALE
             │             │
           VERIFY         HOLD
             │
         INDEPENDENT CUSTODY
                HOLD
```

*Three origins conserve exact historical identity.*

*Six boundaries preserve signed publication succession.*

*Nine witnesses reject reconstructed history.*

**Hegemonic. Diodic. Temporal.**
