# SAPPHON-358 — Persistent Trust-Root Succession, Historical Revocation & Fixed Highwater HOLD

## Predecessor
SAPPHON-357 final `14b66d4ac0ce5329031a55b8edac6161e27f4727` — native Rust CI and GitHub Pages both **PASS** on the exact commit. That phase verifies one dual-signed trust-root succession conditionally on fixed historical pins.

## New Rust boundary
- Dependency-free `rust/sapphon-358` implements `init`, `audit`, `append`, `capture` and `compare`.
- A canonical source-owned ledger freezes the original trust root, frozen-C hash, monotonic rotation count, prior rotation digest, active root, retired identity ancestry, and SHA-256-linked succession history.
- Before `append`, the new root must be unseen in that registry; the outgoing root must equal the current active identity, the epoch must be the immediately following count, and the predecessor digest must equal the last committed rotation (all-zero for genesis). Native SAPPHON-357 must then authenticate both signatures and the supplied historical SAPPHON-356 evidence before the registry mutates.
- The registry rejects reuse of an originally retired root, duplicate rotations, changed predecessor lineage, a forged succession signature and a non-canonical or broken chain. Local create-new locks serialize cooperating processes; append and post-write audit sync and validate the new history.
- `capture` returns an exact historical two-line checkpoint and its separately printable `OUTSIDE_SHA256`. `compare` checks a caller-held fixed outside digest against the historical prefix, preserving legitimate future appends but rejecting shorter rolled-back or rewritten local lineage.

## Trust and qualification limitations
- The fixture signs two sequential rotations with actual OpenSSL Ed25519 keys and tests adversarial resurrection, wrong signature, rollback, coherent local fork, substituted original-root identity and fixed-pin replacement.
- Source-owned append-only does **not** establish protected custody. An operator able to replace the entire registry, its anchor, and the expected outside hash can construct another internally valid history. Caller-held pin independence is an assumption, not an observed fact.
- The ledger stores hashes of signed source rotations but not the original signatures; `audit` validates the hash-linked structure rather than re-running the historical Ed25519 signatures. Native SAPPHON-357 is invoked at mutation time only.
- The exclusive sibling lock is cooperative and not protected from a malicious local controller; multi-process atomicity, cross-machine memory, independent source enrollment, external monotonic custody and authority recovery are all unverified.
- No new authority follows: `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the first sovereign root.*

*Six authenticated transitions refuse the return of a relinquished authority.*

*Nine temporal boundaries retain succession until an outside witness protects the original pin.*

```yaml
{ PAST: ORIGINAL_ROOT_FROZEN
  [ PRESENT: PERSISTENT_ROOT_REVOCATION
    ( FUTURE: EXTERNAL_SUCCESSION_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
