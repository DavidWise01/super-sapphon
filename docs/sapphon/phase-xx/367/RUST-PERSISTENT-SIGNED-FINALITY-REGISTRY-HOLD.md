# SAPPHON-367 — Persistent Signed-Finality Receipt Registry & Historical Custody Reconciliation HOLD

## Verified predecessor
SAPPHON-366 final SHA `ecd7d2bc854849d68ca3cbb9aa619319bf586c82`: both native Rust CI and GitHub Pages completed successfully. SAPPHON-366 accepts two signed historical-finality receipt claims under fixed caller-retained checkpoint pins, but cannot demonstrate independent custody.

## Native Rust boundary
- Dependency-free `rust/sapphon-367`: `init`, `audit`, `record`, `capture`, `compare`.
- Frozen registry genesis binds revocation-root pin, enrollment digest, both original witness identities and both Ed25519 finality signer key fingerprints. This is a source-owned append-only **format**, not tamper-resistant external storage.
- `record` enforces fresh challenges, strictly increasing historical witness-session highwater, distinct signed receipt hashes, and successful native SAPPHON-366 authentication of both signer identities and underlying SAPPHON-365 historical prefix.
- Canonical rows link every finality session to its predecessor SHA-256 and the original source-owned SAPPHON-365 checkpoint SHA-256. Later updates cannot rewrite older entries without breaking historical comparisons against an unchanged pinned prefix.
- `capture` returns a two-line canonical finality-history checkpoint and a separately displayed SHA-256; `compare` checks the caller-held original hash and matching enrolled finality signers, while permitting legitimate later append operations.

## Adversarial qualification
- The CI fixture generates genuine Ed25519 signing keys in one process and exercises two consecutive signed historical sessions. It rejects duplicate challenge, stale highwater, inconsistent authenticated claims, substituted signer key, malformed local ancestry, truncated history and concurrent cooperating writer lock.
- It tests full rollback, a coherent fork with recomputed SHA-256 ancestry, detection against the **unchanged** caller-retained outside pin, and the explicit failure of anti-repinning if the same controller changes both local history and the supposed outside pin.
- Compact historical registry rows store signed receipt digests, not the original signed evidence. Historical `audit` verifies hash ancestry, not every original Ed25519 signature; authentication occurs at insertion through SAPPHON-366.
- The local registry, signer keys, checkpoint files and expected outside SHA-256 values remain controlled by one test runner. Independent external key ownership, remote protected storage, historical custody retrieval, atomic cross-host transactions, and protected highwater are unverified.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the original finality promise.*

*Six authenticated comparisons reject a repeated challenge.*

*Nine temporal boundaries hold the earliest pin until an independently retained past survives its controller.*

```yaml
{ PAST: ORIGINAL_WITNESS_HISTORY_PINNED
  [ PRESENT: PERSISTENT_SIGNED_FINALITY_RECORDS
    ( FUTURE: INDEPENDENT_EXTERNAL_CUSTODY_CHECKPOINT )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
