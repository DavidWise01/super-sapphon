# SAPPHON-370 — Cross-Custodian Historical Finality and Original-Pin Challenge HOLD

## Verified predecessor
SAPPHON-369 final `2dd608894e01da1917831b4871f9bd3c4d523c69`: native Rust CI **PASS** and GitHub Pages **PASS** on the exact SHA. SAPPHON-369 retains two cryptographically signed custody acknowledgments per historical session in a compact SHA-256-linked local file registry.

## Native Rust boundary
- Dependency-free `rust/sapphon-370` CLI: `verify` and `compare`.
- Each canonical `SAPPHON370FINALITY` document is Ed25519-signed by one custodian, binding the enrolled custodian public-key fingerprint, original challenge, historical SAPPHON-369 registry acknowledgment count, checkpoint SHA-256, original trust root, original SAPPHON-367 enrollment SHA-256 and both original custodian identities.
- Both Ed25519 signatures must match their original caller-pinned public keys. Distinct enrolled signing identities must independently claim the same historical checkpoint and epoch.
- `verify` requires original caller-supplied outside checkpoint hash, minimum historical highwater, unchanged enrolled identities and native SAPPHON-369 `compare` of the checkpoint against the current source-owned history.
- `compare` returns HOLD for matching authenticated claims, and rejects contradictory signed epochs, hashes, challenges and ancestry without deciding a winner.

## Threat qualification
- Genuine fixture-owned Ed25519 signing keys and complete source-owned history demonstrate valid signed comparisons, fixed-pin survival across later appends, rejection of conflicting valid signatures, substituted/missing keys, stale highwater, complete local rollback, and coherent hashed historical forks.
- A controller who changes both original historical checkpoint and expected outside pin and can re-sign both claims can still construct an internally consistent alternate past. The adversarial suite explicitly confirms this limitation.
- No authenticated remote retention, independent custodian administration, immutable outside pins, historical signature re-verification in SAPPHON-369, protected monotonic counter, cross-host atomic write, or quorum authority is demonstrated. The historical checkpoint and both keys are fixture-owned, so `cryptographic_custodians=2` is not `independent_witnesses=2`.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three custodians preserve the original inheritance.*

*Six authenticated challenges confront the rewritten past.*

*Nine temporal boundaries refuse finality without a witness beyond the source.*

```yaml
{ PAST: CUSTODIAN_ENROLLMENT_FROZEN
  [ PRESENT: CROSS_SESSION_CUSTODY_QUALIFIED
    ( FUTURE: INDEPENDENT_HISTORICAL_RETENTION )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
