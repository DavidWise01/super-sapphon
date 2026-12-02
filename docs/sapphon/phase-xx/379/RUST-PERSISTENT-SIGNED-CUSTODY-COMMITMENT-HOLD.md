# SAPPHON-379 — Persistent Signed Custodian Commitment Registry HOLD

## Predecessor
SAPPHON-378 `1cedc5b644a13c3e5b6e414b940f7cd759991d80`: native Rust CI and GitHub Pages passed on the exact SHA. Two Ed25519-signed custody claims agree on an original SAPPHON-375 historical anchor and frozen SAPPHON-377 archive digest, while explicitly refusing independence or recovery authority.

## Rust implementation
- `rust/sapphon-379` provides native `init`, `audit`, `record`, `capture`, `compare`.
- Genesis fixes original trust root, SAPPHON-367 enrollment and two original custodian key fingerprints.
- Every new `record` invokes native SAPPHON-378, which verifies the original two Ed25519-signed claims and frozen complete historical archive through SAPPHON-377/376/375. Signed claim SHA-256s, caller-supplied challenge, original SAPPHON-375 checkpoint hash and SAPPHON-377 archive digest are recorded in a canonical SHA-256 predecessor chain.
- Duplicate challenge/claim digests fail across separate process invocations; append uses local cooperative lock, sync and post-write audit. Capturing a prefix yields a fixed caller-held historical checkpoint. Comparing an earlier pinned prefix against later legitimate additions succeeds, but rollback or a coherently rehashed fork fails when the original pin is fixed.
- CI generates genuine locally controlled Ed25519 keys, two independently challenged signed commitment sessions and tests replay, conflicting signed claims, changed custodian key, missing signatures and documents, wrong archive pin, rolled-back history, coherent source-owned fork, corrupted ledger and cooperative lock.

## Independence boundary
Two signing identities are not two independently administered witnesses. The CI fixture holds **both** signing keys, both pins, challenge source, archive and registry. Coordinated replacement of the local registry **and the supposed outside original pin** can still create an internally consistent alternative history. A fixed original commitment that is *really* outside the attacker's control has not been demonstrated. SAPPHON-379 makes no admission or recovery claim.

```yaml
{ PAST: ORIGINAL_ARCHIVE_COMMITMENT
  [ PRESENT: PERSISTENT_SIGNED_CUSTODY_REGISTRY
    ( FUTURE: INDEPENDENT_COMMITMENT_SURVIVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```

## Seed poem · 3 / 6 / 9
*Three witnesses preserve the first commitment.*

*Six authenticated challenges test its inheritance.*

*Nine temporal boundaries refuse independence without evidence beyond the source.*
