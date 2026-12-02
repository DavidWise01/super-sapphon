# SAPPHON-384 — Persistent Cross-Epoch Custodian Challenge Registry & Historical Commitment Replay Protection HOLD

## Verified predecessor
SAPPHON-383 final `c6f30f57a2524f6ede659b865669748dd92262c9`: native Rust CI and GitHub Pages passed on identical source. It authenticates two Ed25519-signed claims covering an original and successor historical archive, but the challenge responses were not retained in a replay-rejecting persistent registry.

## Native Rust boundary
- `rust/sapphon-384` adds `init`, `record`, `audit`, `capture`, `compare` commands, with an append-only SHA-256 predecessor chain and source-owned cooperative OS-file locking.
- Each new `record` first checks that the challenge nonce and two original signed claim digests have never been recorded. After invoking SAPPHON-383 to authenticate both signatures and SAPPHON-382 to reconcile complete original and successor archive ancestry, the ledger appends canonical SHA-256 commitments to the nonce, both original and successor SAPPHON-379 ledger checkpoint pins, both SAPPHON-381 frozen archive pins, and original signed claim hashes.
- The frozen registry genesis retains the original trust root, SAPPHON-367 enrollment and two original Ed25519 public-key fingerprints.
- `capture` produces the complete historical fixed checkpoint and its outside SHA-256; `compare` authenticates an old checkpoint against an immutable-format prefix in a later growing history. It rejects rollback and coherently rewritten local competing branches as long as the original expected outside hash is not replaced.
- The GitHub Actions qualification exercises two distinct signed cross-epoch challenges across separate native invocations, persistent replay, conflicting authentic claims, substituted public keys, absent claims/signatures, wrong original archive pin, rollback, coherent competing lineage, truncated registry and local locking.

## Critical limitation
The test fixture creates, controls and can re-pin **both** custodian key pairs, both archived historical states, the registry and the supposed "outside" pin. Local cryptographic commitments are not proof of independent historical custody. The adversarial test explicitly demonstrates that changing the expected source-held pin allows a new coherent local history to pass its own checkpoint comparison. A truly externally held immutable original pin and independently enrolled custodian would be needed to change that status.

No independent witness, external custody, quorum admission, historical winner or recovery authority is established. All affirmative outputs preserve `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three original commitments remember the beginning.*

*Six authenticated challenges preserve their place in history.*

*Nine temporal boundaries reject replay without mistaking source-owned persistence for independent custody.*

```yaml
{ PAST: SIGNED_CROSS_EPOCH_COMMITMENTS
  [ PRESENT: PERSISTENT_CHALLENGE_REGISTRY
    ( FUTURE: INDEPENDENT_CUSTODY_ANCHOR )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
