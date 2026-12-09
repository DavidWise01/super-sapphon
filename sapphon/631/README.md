# SAPPHON-631 — Signed Verifier-Highwater Challenge Consumption

**Hosted qualification: 140/140 adversarial tests PASS. Independent custody: HOLD.**

## Protocol

SAPPHON-631 introduces a domain-separated Ed25519 client-signed one-use challenge over the exact current SAPPHON-630 signed highwater for frozen SAPPHON-629 verifier acknowledgments. Each request signs a fresh nonce, exact historical highwater sequence and digest, and the SHA-256 of the preceding SAPPHON-631 signed acknowledgment. The challenger and verifier signing public-key fingerprints and the highwater signer are enrolled and checked.

Before consuming a nonce, the authority requires an original SAPPHON-628 verifier-consumption journal and calls the SAPPHON-630 audit over the exact SAPPHON-629 signed export, signed highwater and source journal. A missing original source-journal parameter fails closed; it cannot be omitted for admission. The accepted unique nonce and the canonical Ed25519-signed SAPPHON-631 response are committed in one local SQLite `BEGIN IMMEDIATE` transaction with `synchronous=FULL`. Signed responses chain their predecessor hashes and sequence numbers. A current last signed response held by the caller prevents advancing from a restored older, otherwise valid SQLite snapshot.

**This is a local protocol qualification only.** The CI operator owns the enrolled keys, original journals, signed checkpoint files and trusted pinned-response fixtures. There is no separately administered independent custodian, no verified cross-domain atomicity and no genuine externally immutable signed-response highwater.

## Hosted evidence

- [Engine — custody_challenge631.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/631/custody_challenge631.py)
- [140-case suite — test_custody_challenge631.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/631/test_custody_challenge631.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon631.yml)
- [Successful hosted run 48333948051](https://github.com/DavidWise01/super-sapphon/actions/runs/48333948051) — **140/140 PASS**, no SQLite ResourceWarning detected.

The suite inherits all 122 SAPPHON-630 historical challenge/export/highwater checks and adds 18 new cases: signed genesis response, two one-use challenges, cross-session continuity, replay denial, absent or forged signed predecessor, wrong enrolled signing key, signed nonce mismatch, stale current checkpoint with no nonce consumption, missing original SAPPHON-629 export, missing SAPPHON-630 signed checkpoint, refusal to omit the original source journal, changed original source bytes, changed consumed response bytes, restored older valid SQLite journal, signer enrollment substitution, advancement to a second SAPPHON-630 highwater checkpoint, and independent-custody HOLD.

## Trust and crash boundaries

The SAPPHON-631 response journal is local SQLite; unlike SAPPHON-629, the signed responses have not yet been frozen into a create-only signed-response export. The local journal does not provide loss-resistant, independently operated custody. A simultaneous rollback of both the local journal and purportedly retained trusted signed response is out of scope. Sudden physical power loss, cross-store atomicity, native Rust parity and authentic historical SAPPHON-566/569 original ledger restoration remain unverified.

## Next natural bound — SAPPHON-632

**Frozen Signed SAPPHON-631 Challenge Response & Non-Reconstructive Recovery.**

Preserve exact original committed SAPPHON-631 response bytes in create-only fsynced exports, reconcile interruption without re-signing or re-consuming the challenge, and reject conflicting history, symlink substitution and old valid journal snapshots. Maintain independent custody HOLD until the checkpoint is retained by an actually separate authority.

```text
SAPPHON-630 SIGNED HIGHWATER
                 │
ORIGINAL SAPPHON-629 VERIFIER ACK
                 │
CLIENT-SIGNED ONE-USE CHALLENGE
                 │
LAST SIGNED SAPPHON-631 RESPONSE
                 │
ONE SQLITE NONCE + RESPONSE COMMIT
          ┌──────┴──────┐
         EXACT        REPLAY
           │             │
         VERIFY         HOLD
           │
INDEPENDENT EXTERNAL FINALITY
          HOLD
```

*Three original records preserve signed identity.*

*Six boundaries conserve challenge succession.*

*Nine witnesses refuse reconstructed history.*

**Hegemonic. Diodic. Temporal.**
