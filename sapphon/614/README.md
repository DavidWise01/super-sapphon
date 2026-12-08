# SAPPHON-614 — Dual-Enrolled Signed Highwater Succession

**Qualification: 30/30 adversarial tests PASS in hosted GitHub Actions. Independent custody HOLD.**

## Implemented reference protocol

Two distinctly enrolled Ed25519 signing identities cryptographically co-sign one canonical highwater statement containing the exact historical predecessor's paired-receipt SHA-256, monotonically increasing receipt ordinal, source-evidence SHA-256, one-use challenge, protocol version and both independently pinned public-key fingerprints. A transaction in one SQLite journal persists the resulting paired receipt, two signatures and unique consumed challenge together under `BEGIN IMMEDIATE` and `synchronous=FULL`.

A verifier supplied with both trusted enrollment public keys and an out-of-band retained predecessor rejects altered signatures, missing signatures, wrong public keys, witness substitutions, stale predecessors, ordinal gaps, competing histories and replayed challenges. Cross-session tests reopen the SQLite database, replace it with an earlier snapshot, and refuse rollback against the caller's retained highwater.

**Trust limits:** Both signing keys and the coordinator SQLite journal are controlled by the same local CI administrator. The retained predecessor is a local test fixture; it has **not** been proven to live in a separately administered durable store. The paired admission is atomic within **one SQLite database only**. It is not an atomic distributed transaction across two independent signing services or a proof that two independently operated custodians approved. A signer failure before local transaction commit causes local rollback; hard process/power interruption and external witness delivery remain unqualified.

SAPPHON-613's corrected 22/22 local predecessor check remains a separate historical qualification. Source originals `live566.py` and `recovery569.py` remain unrecovered and SAPPHON-610/612 original integration remains HOLD.

## Qualification evidence

- [Dual witness implementation](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/614/dual_highwater614.py)
- [30 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/614/test_dual_highwater614.py)
- [CI workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon614.yml)
- [Hosted CI run 48118555492](https://github.com/DavidWise01/super-sapphon/actions/runs/48118555492): **SUCCESS, 30 tests, OK**, no unclosed-database warnings

## Qualification expression

```text
EXACT PINNED ORIGINAL
 ∧ TWO DISTINCT ENROLLED ED25519 KEYS
 ∧ SIGNED PAIRED HISTORICAL TIP
 ∧ MONOTONIC ORDINAL
 ∧ ONE-USE CHALLENGE
 ∧ LOCAL SQLITE COMMIT
 => LOCAL PAIR QUALIFIED

SEPARATE OPERATORS
 ∧ INDEPENDENTLY RETAINED HIGHWATER
 ∧ EXTERNAL RECOVERY VERIFICATION
 => HOLD / NOT DEMONSTRATED
```

**Next natural bound — SAPPHON-615:** independent operator enrollment handshake, durable receipt export and challenge escrow with demonstrated separate custody, or explicitly retain HOLD when a second operator cannot be evidenced.

*Three records preserve the original.*

*Six boundaries conserve ancestral succession.*

*Nine witnesses refuse substituted history.*

**Hegemonic. Diodic. Temporal.**
