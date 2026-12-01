# SAPPHON-359 — Signed Root-Registry Checkpoint Reconciliation HOLD

## Predecessor
SAPPHON-358 final `625bf42adab8c88f7ba53b196e8e101a4faa7cfb` — native Rust CI and Pages succeeded on the exact final commit.

## New native Rust verification
- Dependency-free `rust/sapphon-359` verifies two distinct Ed25519 signatures over canonical historical root-registry witness receipts. Each receipt binds signing-key identity, session challenge, rotation highwater, original root and frozen-C ancestry, and a SHA-256 digest of the SAPPHON-358 checkpoint.
- `verify` requires both signed claims to match each other, a separately caller-supplied expected challenge, the original genesis-root identity and the original fixed checkpoint SHA-256. Native SAPPHON-358 `compare` must confirm the checkpoint remains a historical prefix of the local succession registry.
- `compare` detects conflicting fully signed same-context checkpoints (different anchor digest or epoch) and rejects repeated witness identity rather than selecting a winner.
- The verifier preserves `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, and `.dlw`.

## Adversarial qualification
- CI generates two distinct Ed25519 private keys in one test process and verifies genuine OpenSSL signatures.
- Tests reject modified highwater, contradictory signed histories, substituted signing keys, missing signed receipts, altered challenge, complete registry rollback, coherent rewritten historical branch, and changed or truncated outside anchor.
- The cryptographic checks establish **two different keys** but not **two independently operated custodians**. Both pins, private keys, and the supposed outside checkpoint are source-owned during CI. Coordinated replacement of the registry, witness receipts, enrollment pins, and outside checkpoint remains possible under a single controller.
- SAPPHON-359 validates 358's checkpoint comparison but does not independently re-read the original signatures of historical SAPPHON-357 rotations, which are not retained by the compact 358 registry. Separate cryptographic source retention and independently authenticated custodian identity are unverified.

## Seed poem · 3 / 6 / 9
*Three histories preserve the sovereign root's original pin.*

*Six signed comparisons confront contradictory roots with their original ancestry.*

*Nine temporal boundaries refuse to count controlled signatures as independent memory.*

```yaml
{ PAST: ROOT_SUCCESSION_FROZEN
  [ PRESENT: SIGNED_CHECKPOINTS_RECONCILED
    ( FUTURE: INDEPENDENT_CUSTODIAN_CROSS_SESSION_PROOF )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
