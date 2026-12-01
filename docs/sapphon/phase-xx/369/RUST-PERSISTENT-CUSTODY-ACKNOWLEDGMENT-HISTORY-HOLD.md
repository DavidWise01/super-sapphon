# SAPPHON-369 — Persistent Custody Acknowledgments & Historical Prefix Reconciliation HOLD

## Verified predecessor
SAPPHON-368 final SHA `5767aa908d197a7a635519809a8b91d4bae974a3`: native Rust CI and GitHub Pages passed. It verifies root-signed enrollment and two Ed25519 custody acknowledgment receipts, but all keys and pins remain fixture-controlled.

## New native Rust
- Dependency-free `rust/sapphon-369` supports `init`, `audit`, `record`, `capture`, `compare`.
- Immutable-format genesis binds original trust root, SAPPHON-367 enrollment, two finality signers, two custodians and root-signed-enrollment authority identity. Later sessions cannot silently rotate these roles.
- Each new custody session requires a fresh comparison challenge, a **strictly increasing** SAPPHON-367 record highwater, two distinct signed acknowledgment document hashes, an enrollment-document SHA-256, and a fixed checkpoint digest.
- `record` calls native SAPPHON-368 to authenticate the current root-signed enrollment, both Ed25519 custody signatures and their historical SAPPHON-367 prefix before a source-owned append.
- Every row links predecessor SHA-256 and preserves the unchanged HOLD constitution. `capture` emits a historical two-line checkpoint plus outside digest; `compare` requires an original fixed outside pin and unchanged prefix while allowing subsequent legitimate additions.

## Adversarial qualification and trust boundary
- CI uses one process to generate the enrollment authority and both custodian keys. It exercises two distinct authenticated historical sessions, repeated challenges, stale highwater, key substitution, malformed ancestry, complete rollback and a coherently rehashed fork.
- With an original fixed outside digest, rollback and coherent fork are detectable. With **coordinated local replacement of the registry, checkpoint and expected outside digest**, a source-owner can still construct an internally valid alternate history.
- Historical registry entries retain receipt digests, not signed source bytes. On audit, only the SHA-256 chain is checked; original Ed25519 signatures are verified at append through SAPPHON-368.
- The source-owned local file registry, local cooperative lock, fsync and caller-owned pins do not demonstrate actual separate custodians, remote retrieval, protected storage, atomic cross-system transactions, complete historical revocation checks, or independent finality authority.
- This is **local-file custody qualification**, not actual external custody. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the originally enrolled custodians.*

*Six authenticated comparisons reject a repeated challenge.*

*Nine temporal boundaries refuse recovery until the historical checkpoint survives outside its creator.*

```yaml
{ PAST: FINALITY_REGISTRY_PINNED
  [ PRESENT: CUMULATIVE_CUSTODY_ACKNOWLEDGMENTS
    ( FUTURE: INDEPENDENT_PROTECTED_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
