# SAPPHON-349 — Dual-Signed Custodian Rotation & Historical Continuity HOLD

## Predecessor
SAPPHON-348 final `96f350253f4f24ea4c78de185ac81db3033760b8` passed native Rust CI and Pages deployment. It verified individual signed delivery claims against SAPPHON-347's locally anchored ancestry, without establishing external custody.

## Rust boundary
- New dependency-free `rust/sapphon-349` verifies a canonical custodian-transition record signed by **both** the outgoing and incoming Ed25519 keys, each checked against a caller-pinned public-key digest.
- A transition binds the outgoing and incoming identities, distinct session challenges, strict increasing sequence, both SAPPHON-347 anchor hashes, frozen-C digest and immutable HOLD constitution. The outgoing identity is explicitly `REVOKED_FOR_SUCCESSOR` in the transition claim.
- The verifier invokes native SAPPHON-348 **twice**, verifying original and successor delivery signatures and their corresponding SAPPHON-347 journal prefixes against the same current journal.
- Failure of either signature, absence of the old or new historical anchor, non-increasing sequence, replacement of either public-key pin, substitution of the rotation digest, or replacement of the successor historical journal rejects.
- The transition record is a comparison-only **rotation claim**, not a persistent revocation registry. It does not globally prevent acceptance of an outgoing key through other CLIs, does not protect the key registry against rollback, and does not supply an independently anchored trust root.

## Qualification boundary
- The native CI fixture uses real OpenSSL Ed25519 signatures and two independently generated public keys, but both signing private keys are under the **same local CI process**.
- This tests algorithmic chain-of-claims consistency and predecessor invocation, not organizational separation, actual identity revocation, public trust enrollment, independent clock, third-party custody, or global non-equivocation. No independent witness is added.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain the minority C's original ancestry.*

*Six signatures and comparisons preserve continuity through changing hands.*

*Nine temporal boundaries refuse to make an untrusted handoff into sovereign custody.*

```yaml
{ PAST: FROZEN_C_DELIVERED
  [ PRESENT: DUAL_SIGNED_ROTATION
    ( FUTURE: PROTECTED_REVOCATION_REGISTRY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
