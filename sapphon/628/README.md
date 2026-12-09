# SAPPHON-628 — Verifier-Owned Signed Highwater Challenge Consumption

**Hosted qualification: 84/84 adversarial tests PASS. Independent external custody: HOLD.**

## Implemented protocol boundary

SAPPHON-628 inherits the exact SAPPHON-627 historical export qualification and introduces a **domain-separated one-use challenge-response** protocol. An enrolled verifier authenticates each exact SAPPHON-627 frozen-response highwater checkpoint and the SAPPHON-626 exported signed response, plus the original SAPPHON-625 source-owned challenge journal **before consuming** a new verifier challenge.

A client-signed Ed25519 challenge binds: nonce, precise source response/highwater sequence, exact current SAPPHON-627 checkpoint digest, and the previous verifier-signed acknowledgment digest. The verifier pins the distinct server/client/highwater signing-key fingerprints. It uses `BEGIN IMMEDIATE` and SQLite `synchronous=FULL` to persist a unique consumed nonce and canonical signed verifier acknowledgment **in one local transaction**. Each signed acknowledgment binds the challenge, current exact highwater, enrollment, previous signed acknowledgment and monotonic verifier response sequence.

On restart, a client supplies the **actual last trusted signed verifier response**. If the verifier journal has been deleted or rolled back to an older otherwise valid snapshot, a newer signed response prevents admission. Forged or missing original signed source files, highwater checkpoint substitution, altered original journal rows, replayed nonces, wrong keys and historical discontinuities return HOLD. The new protocol requires an original source journal for each challenge admission; optional journal-free audits in predecessor phases are not promoted to verifier admission.

## Hosted verification

- [Reference Python implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/628/verifier_challenge628.py)
- [84-case adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/628/test_verifier_challenge628.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon628.yml)
- [Successful hosted run 48217103799](https://github.com/DavidWise01/super-sapphon/actions/runs/48217103799) — **84/84 PASS**, no SQLite ResourceWarning observed.

The suite inherits all 62 SAPPHON-627 controls, plus 22 cases for signed genesis, two challenge epochs, restart persistence, repeated nonce, missing/forged predecessor, wrong client signer or nonce, substituted current highwater, deleted original export or signed checkpoint, modified original source journal, missing journal parameter, no consumption after failed source validation, corrupted local acknowledgment and digest, enrollment substitutions, restored older valid SQLite snapshot, deleted verifier journal, successor source highwater and explicit independent operator HOLD.

## Qualification boundary and limits

The local CI administrator owns the original response source, the purported retained highwater, both verifier/client keys and the signed acknowledgment fixture. **No independent external service, separately operated witness, immutable third-party storage or cross-domain atomicity has been demonstrated.** The verification remains conditional on the caller retaining a trustworthy current highwater and latest signed verifier response; replacing both journal and trusted anchor remains unqualified. Sudden-power-loss resilience, native Rust parity and authentic original SAPPHON-566/569 source recovery remain HOLD.

## Next natural bound — SAPPHON-629

**Frozen Signed Verifier-Acknowledgment Export & Non-Reconstructive Recovery.** Freeze the exact SAPPHON-628 signed verifier acknowledgment outside its SQLite consumption journal with an fsynced private stage and non-overwriting atomic publication. Reconcile interruption strictly from original committed bytes, never re-signing or repeating the challenge. Retain external finality HOLD until an independently operated authority is actually verified.

```text
SAPPHON-627 CURRENT SIGNED HIGHWATER
                    │
        ORIGINAL SIGNED SOURCE READBACK
                    │
             CLIENT-SIGNED NONCE
                    │
        LAST TRUSTED VERIFIER ACK
                    │
            ONE SQLITE TRANSACTION
              ┌──────┴──────┐
            MATCH          REPLAY
              │               │
        SIGNED VERIFIER ACK  HOLD
              │
        INDEPENDENT CUSTODY
              HOLD
```

*Three originals preserve identity.*

*Six boundaries retain authenticated highwater.*

*Nine witnesses refuse replayed history.*

**Hegemonic. Diodic. Temporal.**
