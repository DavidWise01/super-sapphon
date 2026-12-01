# SAPPHON-353 — Witness Enrollment & Cross-Session Non-Equivocation HOLD

## Predecessor
SAPPHON-352 final `f0e565a14724e35eaf42ed42387c6aca49f8dfa2` passed native Rust qualification and GitHub Pages on the exact commit. Its paired Ed25519 receipts are tied to a single challenge; it does not persist a witness identity across sessions.

## Rust implementation
- New dependency-free `rust/sapphon-353` binary adds a source-owned, SHA-256-linked continuity ledger with `init`, `audit`, `record` commands.
- Genesis binds frozen-C SHA-256, original custodian identity, **distinct** authority and witness Ed25519 public-key SHA-256 digests, and exact SHA-256 of a signed witness enrollment document.
- Each appended observation requires the pinned authority to sign the canonical enrollment; the pinned witness must sign a canonical SAPPHON-352 receipt with the same immutable scope. Each receipt contains the session challenge, increasing historical rotation count, SAPPHON-351 anchor digest, original genesis and freeze.
- Native SAPPHON-351 must verify the historical anchor against the current SAPPHON-350 registry, including the named previously revoked identity, before recording. The ledger then stores challenge, rotation highwater, original enrollment digest, anchor digest and previous hash.
- Strict increasing rotation indices and unique session challenges reject repeated receipt presentation and stale checkpoint replay. Changed key identities, invalid signatures, replacement of the pinned enrollment digest, corrupted ancestry, missing historical evidence, and cooperating concurrent writers fail closed.

## Verification boundary
- This phase proves **signed enrollment consistency** and source-owned cross-session monotonicity. It does not prove independent witness control, true outside signing authority, actual external enrollment, distributed atomicity, protected monotonic storage or external receipt discovery.
- SAPPHON-351 validates the cryptographic *registry structure* and historical anchor, but cannot independently replay every original dual-signed rotation from the compact SAPPHON-350 rows alone.
- A controller who replaces the entire local continuity ledger with an older internally valid version can reset the observed highwater. Without an independently protected ledger digest and enforced trust root, no independent cross-session non-equivocation is established.
- The fixture creates both signing keys in one CI process and therefore reports `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the same enrolled witness.*

*Six signed comparisons refuse to repeat the challenge they inherited.*

*Nine temporal boundaries preserve HOLD until independently retained highwater outlives the creator.*

```yaml
{ PAST: SIGNED_REVOCATION_HISTORY
  [ PRESENT: ENROLLED_WITNESS_CONTINUITY
    ( FUTURE: INDEPENDENTLY_PINNED_SESSION_LEDGER )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
