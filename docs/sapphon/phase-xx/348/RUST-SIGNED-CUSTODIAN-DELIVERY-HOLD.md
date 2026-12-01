# SAPPHON-348 — Signed Anchor Delivery, Stale Highwater & Conflicting History HOLD

## Predecessor
SAPPHON-347 final commit `787ae81892c6766733c99d38b42a652a8f32868f`, with successful native Rust CI and Pages deployment. Conditional fixed-pin comparisons reject rolled-back and rewritten ancestry, but do not establish independently protected outside custody.

## Implementation
- Dependency-free Rust executable `rust/sapphon-348` provides `verify` and `compare` for a canonical, Ed25519-signed delivery record.
- Each delivery binds a pinned custodian public-key SHA-256, session challenge, SAPPHON-347 anchor digest, frozen-C digest, sequence highwater and immutable HOLD fields.
- `verify <journal346> <anchor347> <delivery348> <signature> <public_key> <expected_public_key_sha256> <expected_challenge64> <minimum_highwater> <rust347>` verifies the actual signature, the expected public-key pin, the caller's challenge and minimum highwater, and the exact delivered anchor bytes. It then invokes native SAPPHON-347 historical-prefix verification, which itself validates the journal's SHA-256 ancestry and HOLD constitution.
- `compare <deliveryA> <signatureA> <deliveryB> <signatureB> <public_key> <expected_public_key_sha256>` rejects two contradictory signed anchor digests under the same custodian, challenge, freeze and sequence. Different sequence claims require a separate prefix proof and are not silently conflated.
- Unavailable files, changed key identities, stale anchor delivery, signature changes, wrong challenges and forked same-sequence anchor claims fail closed.

## Custody boundary
- All delivery files, cryptographic signing keys, and expected pins in CI are created by one process. The code simulates separately delivered evidence through local files; it does **not** fetch a receipt from an independently administered service or prove the remote endpoint, transport, clock, monotonic storage, or operator is independent.
- A caller who controls the private key, trust pin and all local evidence can reconstruct an internally valid alternate delivery. Role-signature verification alone cannot prevent that.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain their original minority.*

*Six comparisons refuse an unsigned substitution of the external shadow.*

*Nine temporal boundaries preserve HOLD until a true outside custodian delivers ancestry.*

```yaml
{ PAST: FROZEN_C_ANCHORED
  [ PRESENT: SIGNED_DELIVERY_VERIFIED
    ( FUTURE: INDEPENDENT_CUSTODIAN_PROVENANCE )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
