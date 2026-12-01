# SAPPHON-352 — Signed Revocation Witnesses & Historical Checkpoint Reconciliation HOLD

## Predecessor
SAPPHON-351 final `4473759efcbbb9bc396e264bd656563ceaae9059` — native Rust CI and GitHub Pages verified SUCCESS. The preceding phase requires a caller-provided pinned digest of the historical revocation highwater; it does not establish where that outside digest originated.

## Rust implementation
- New dependency-free `rust/sapphon-352` verifier takes **two separately signed, canonical Ed25519 witness receipts**, two pinned public keys, their signatures, and expected session challenge.
- Each signed receipt binds identity, challenge, historical rotation index, SHA-256 of the SAPPHON-351 anchor, original frozen-C digest, genesis custodian SHA-256, and mandatory HOLD constitution.
- `verify` rejects reused public-key identity, substituted public-key pin, invalid signature, mismatched challenges, conflicting checkpoint histories, incomplete ancestry, and substituted or damaged historical anchor. The native SAPPHON-351 verifier must validate the checkpoint and historical revoked identity against the registry.
- `compare` checks two authentic signed receipts in the same context for historical highwater mismatch or conflicting anchor digest. Same-context matches are comparison-only; different highwater without a prefix proof is rejected.
- No local registry mutation or recovery is performed.

## Explicit trust boundary
- The two Ed25519 signers are **separate cryptographic identities**, but in CI both private keys are generated and controlled by the same fixture. Neither signer is registered with an independently authenticated custodian.
- The public-key SHA-256 pins and session challenge are provided by the caller. Thus the fixture proves signature verification and signed checkpoint reconciliation, not externally administered independence, a trustworthy quorum, or independently retained historical receipts.
- Without protected outside key enrollment and receipt availability, two coordinated replacements can sign an alternate historical world and present alternate caller-supplied pins.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain the minority's first relinquished identity.*

*Six signed comparisons expose disagreement between competing historical checkpoints.*

*Nine temporal boundaries keep the HOLD until witness custody exists beyond the signer.*

```yaml
{ PAST: REVOCATION_HIGHWATER_PINNED
  [ PRESENT: SIGNED_CHECKPOINTS_RECONCILED
    ( FUTURE: AUTHENTICATED_INDEPENDENT_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
