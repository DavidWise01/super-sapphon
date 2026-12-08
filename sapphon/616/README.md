# SAPPHON-616 — Signed Recovery Readback & Cross-Session One-Use Challenges

**Qualified local reference: 20/20 adversarial tests PASS in GitHub Actions run 48147825748. Independently operated remote custody: HOLD.**

## Implemented boundary

SAPPHON-616 verifies an original SAPPHON-615 canonical signed custody export against the pinned Ed25519 custodian key, both original SAPPHON-614 witness keys, its exact historical predecessor, and the caller's trusted export SHA-256. Only after this evidence is read and authenticated does it consume a **fresh, Ed25519-signed client recovery challenge** and commit a **custodian-signed, nonce-bound recovery response** inside the same local SQLite transaction. SQLite uses `BEGIN IMMEDIATE`, `synchronous=FULL` and a unique challenge key. Every response binds the enrolled custodian key, original paired-receipt tip, exact retained export hash, receipt ordinal and requested challenge.

The recovery verifier checks all response bindings and the expected challenge with an out-of-band pinned custodian public key. A restarted service refuses consumed challenges; changed source receipts, symlinked or missing exports, altered source signatures, changed recovery enrollment, counterfeit client keys, substituted custody highwater and forged response signatures fail closed.

## Execution evidence

- [recovery616.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/616/recovery616.py)
- [20 adversarial native tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/616/test_recovery616.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon616.yml)
- [Observed GitHub Actions run 48147825748](https://github.com/DavidWise01/super-sapphon/actions/runs/48147825748): **SUCCESS**, 20 tests, OK; no unclosed SQLite resource diagnostics in the job log.

## Explicit HOLD

The signed challenge and response are exercised via a Python method, **not a deployed authenticated remote network transport**. The three signing identities, original journal, export path, and recovery database are created under one local GitHub Actions administrator. This is a protocol qualification only, **not independent custody, hardware-backed highwater or a demonstration of separate operator control**.

The SAPPHON-615 custodian challenge commit and detached export are separate persistent operations; a crash between them can leave a consumed challenge without the original export. SAPPHON-616 checks a surviving export; it does **not repair that cross-store interruption window**. Original `live566.py` and `recovery569.py` remain unavailable, blocking full historical SAPPHON-610/612 integration.

## Next natural bound — SAPPHON-617

Build a restart-safe local reconciliation protocol for the SAPPHON-615 consumed-challenge / missing-export window without inventing a receipt or allowing a second consumption. Preserve independent-custody HOLD pending a genuinely separately administered signer and history store.

```text
ORIGINAL SIGNED EXPORT
   AND SOURCE HIGHWATER
   AND PINNED CUSTODIAN KEY
   AND FRESH SIGNED CLIENT CHALLENGE
   AND ONE SQLITE RESPONSE COMMIT
   => QUALIFIED LOCAL RECOVERY

EXTERNAL RETAINED AUTHORITY => HOLD
```

*Three records preserve the original.*

*Six boundaries authenticate signed recovery.*

*Nine witnesses reject reconstructed receipts.*

**Hegemonic. Diodic. Temporal.**
