# SAPPHON-350 — Cumulative Custodian Revocation History & Cross-Rotation Replay HOLD

## Predecessor
SAPPHON-349 final `751f1446fc37dfed4a5419b0b5d03756b1871e28`: native Rust and Pages workflows succeeded. Its dual-signed rotation claim does not yet create a persistent, cross-rotation revocation registry.

## Implementation
- New dependency-free Rust binary `rust/sapphon-350` provides `init`, `audit`, and `append` for a source-owned hash-linked rotation registry bound to frozen-C digest and original genesis custodian identity.
- Each record preserves the old and successor signing-key SHA-256 identifiers, old and successor historical highwater, SHA-256 of the actual dual-signed rotation document, previous digest, monotonic sequence, and immutable HOLD fields.
- Appending requires the current active custodian to match the outgoing role. Previously recorded public-key identities cannot be re-enrolled, including a resurrected genesis key. Duplicate rotation digests, stale sequence highwater and non-monotonic successor history reject.
- The verifier invokes native SAPPHON-349, which validates both outgoing and incoming Ed25519 signatures and invokes SAPPHON-348 and SAPPHON-347 ancestry checks before append. Entries are synchronized and the entire local chain is revalidated after a successful write.
- Exclusive sibling-file locks serialise cooperating local callers; stranded locks, process termination and unsafe network storage remain explicit operational limitations.

## Qualification and unverified boundary
- Native Rust unit tests cover old-key resurrection, duplicate transition digest, truncated registry and hash vector. Real Ed25519 subprocess qualification exercises a successful dual-signed transition, duplicate rejection, wrong genesis, unavailable predecessor, wrong pinned SHA-256, corrupted registry and lock collision.
- Source-owned revocation is not global: older direct CLI entrypoints remain callable; this registry cannot prevent independent acceptance of an already-revoked key in unrelated programs.
- A complete local registry rollback is still internally hash-consistent and may allow reuse of old authority. Independent external highwater storage, trusted custodian identity, protected clock, atomic distributed append and true revocation enforcement remain unverified. No authority is granted.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the custodian who departed.*

*Six authenticated transitions reject a resurrected signature.*

*Nine temporal boundaries preserve the HOLD until an outside witness retains revocation history.*

```yaml
{ PAST: FROZEN_C_ANCHORED
  [ PRESENT: REVOCATION_HISTORY_APPENDED
    ( FUTURE: EXTERNALLY_PINNED_REVOCATION_HIGHWATER )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
