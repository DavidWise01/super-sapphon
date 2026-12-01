# SAPPHON-347 — External Highwater Anchor & Coordinated Rollback Qualification HOLD

## Predecessor
SAPPHON-346 final `f0909ebe5243fd7976d4f3d33ea4943a696f5ad7`; native Rust CI and GitHub Pages deployment passed on that exact commit. Persistent challenge receipts remain source-owned, with no independently protected highwater.

## Native Rust implementation
- New dependency-free `rust/sapphon-347`: `capture <journal346>` and `verify <journal346> <anchor347> <outside_anchor_sha256>`.
- Full canonical SAPPHON-346 journal-chain validation checks epoch progression, challenge uniqueness, exact SHA-256 ancestry, frozen-C digest and immutable HOLD fields before capturing a canonical highwater anchor.
- The anchor contains the frozen-C reference, a sequence highwater, and digest of the journal state at that index. Its complete SHA-256 is emitted for independent retention. Verification requires that **separately supplied expected digest** to check the exact anchor bytes before comparing historic journal ancestry.
- An append-only extension beyond the anchored sequence passes comparison only under HOLD. A locally consistent rollback below the pinned highwater, a divergent historical prefix, a changed anchor with an unchanged outside pin, malformed records and invalid digest fail closed.

## Custody limitation
- A fixed external hash is a **conditional comparison input**, not evidence of an actual independent custodian. The synthetic CI fixture supplies the expected hash from the same process.
- An adversary controlling the journal, local anchor **and the expected outside hash** can fabricate a new internally valid history and have it accepted by this comparison-only verifier. Therefore independent custody, protected external highwater, authenticated outside delivery, external quorum, recovery and admission remain unverified or denied.
- Snapshot checks compare files before and after verification but are not atomic across files, sources or controllers.

## Qualification
Native Rust tests and Python subprocess adversarial scenarios cover exact pinned history, genuine append-only extension, full rollback, self-consistent fork/rewrite, local anchor replacement, attacker-controlled repinning, invalid expected digest, truncated journal and truncated receipt. Synthetic SHA-256-valid fixtures do not claim independently signed evidence.

## Seed poem · 3 / 6 / 9
*Three histories retain the original minority's beginning.*

*Six comparisons expose a rewritten past against its fixed outside shadow.*

*Nine temporal boundaries preserve HOLD until the shadow is held beyond the controller.*

```yaml
{ PAST: FROZEN_C_ATTESTED
  [ PRESENT: HISTORICAL_HIGHWATER_ANCHORED
    ( FUTURE: INDEPENDENT_ANCHOR_DELIVERY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
