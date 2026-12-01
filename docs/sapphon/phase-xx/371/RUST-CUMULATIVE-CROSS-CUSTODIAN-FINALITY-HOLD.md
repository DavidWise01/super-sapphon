# SAPPHON-371 — Cumulative Cross-Custodian Finality and Historical Survival HOLD

## Verified predecessor
SAPPHON-370 final commit `d7144b5f5530c8bd4e0c489a46f9c77d8e1062c1` passed native Rust CI and GitHub Pages. It verifies two separate Ed25519 custodian claims against the SAPPHON-369 historical prefix and caller-held checkpoint.

## Native implementation
- Dependency-free `rust/sapphon-371` implements `init`, `audit`, `record`, `capture`, `compare`.
- Canonical source-owned genesis locks the historical root, SAPPHON-367 enrollment, and two original custodians. Every record binds strictly increasing epoch highwater, a unique challenge, the SAPPHON-369 historical checkpoint hash and distinct digest commitments to both signed finality claims.
- The `record` path must first receive positive **comparison-only HOLD** evidence from native SAPPHON-370, checking the actual Ed25519 signatures and the original SAPPHON-369 prefix. It refuses contradictory signed claims, repeated challenges, stale epochs, substituted keys, tampering and missing evidence.
- Every row includes a predecessor SHA-256 digest; `audit` validates the canonical local ancestry. `capture` emits a canonical two-line historical checkpoint and its printable outside hash. `compare` requires that an original caller-retained checkpoint remain a prefix despite later legitimate entries.
- The adversarial fixture generates genuine Ed25519 keys and tests two historical finality epochs, replay, rollback, coherent source-owned branch rewrite, tampered data, lock contention and source-owned coordinated repinning.

## Non-negotiable trust limits
- The GitHub runner controls both custodian private keys, the supposed outside checkpoint and original expected hash. These are not independent operators or a protected external receipt.
- The coherent historical fork is rejected **only with an unchanged original expected pin**. If an attacker also controls that expected pin, coordinated rewriting can form a new self-consistent history. The test explicitly demonstrates this.
- Historical rows retain original signed claim **hashes**, not entire signed bytes; source-side `audit` cannot re-verify all historic Ed25519 signatures. Native signature verification is performed at insertion.
- Local cooperative locking, source-owned SHA-256 ancestry and fsync do not establish distributed atomicity, immutable outside storage, independent signing-key management or custody survival.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the original custody.*

*Six signed comparisons confront competing successions.*

*Nine temporal boundaries preserve the past without surrendering authority to a rewritten present.*

```yaml
{ PAST: ORIGINAL_CUSTODY_FROZEN
  [ PRESENT: CUMULATIVE_CROSS_CUSTODIAN_FINALITY
    ( FUTURE: INDEPENDENT_HISTORICAL_SURVIVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
