# SAPPHON-374 — Custodian Challenge Responses and Frozen Historical Archive HOLD

## Verified predecessor
SAPPHON-373 final `cb873f6d9d33ee802ab5f6b5f84e508389ebcb9e`: native Rust CI and GitHub Pages both passed. SAPPHON-373 binds complete local historical receipt, signature and public-key bytes to a fixed manifest hash and invokes native SAPPHON-372 to reverify historical signatures.

## New native Rust boundary
- Dependency-free `rust/sapphon-374` read-only `verify` and `compare` commands.
- Two separately signed canonical `SAPPHON374CUSTODY` receipts bind the same **fresh caller-supplied challenge**, original custodian public-key fingerprints, original frozen SAPPHON-371 history checkpoint, frozen SAPPHON-373 archive-manifest digest, historical record count and original root and enrollment.
- The verifier authenticates both Ed25519 signatures and compares distinct enrolled custodian identities, matching historical claims and immutable HOLD constitution. `verify` invokes native SAPPHON-373 and through it SAPPHON-372/371 for full original historical signature revalidation and frozen-prefix comparison.
- A new nonce rejects replay of a previously signed challenge against a changed expected nonce. This is *not* a persistent nonce-replay registry; it assumes the challenger actually generated a fresh nonce and retained it.
- Rejected adversarial cases include missing evidence, signed conflicting claim, substituted public key, changed challenge, wrong archived pin, absent original local history, damaged archived historical receipts and complete source-owned rollback.

## Threat and evidentiary limits
- The CI fixture generates and controls **both** custodian private keys, the original historical archive, the signed challenge responses, the original pinned checkpoint and the archive-manifest pin. Local file directories are not separate operators, remote endpoints or independently administered storage.
- The test demonstrates that a coordinated rewrite of history, archive, both pinned hashes and both signing responses can create a newly self-consistent local world. Cryptographic signatures and locally matched pins cannot prevent this without an original commitment outside attacker control.
- The original historical archive is reread and verified on each invocation. No network retrieval, independent custodian enrollment, signed timestamp from another trust domain, WORM storage, protected key hardware, independent highwater, quorum or recovery authority is established.
- `cryptographic_custodians=2` does **not** imply `independent_witnesses=2`. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three archives preserve the original inheritance.*

*Six challenges confront custodians of the present.*

*Nine temporal boundaries refuse to call a surviving signature independent.*

```yaml
{ PAST: COMPLETE_ARCHIVE_FROZEN
  [ PRESENT: TWO_SIGNED_FRESH_CUSTODY_CHALLENGES
    ( FUTURE: EXTERNALLY_RETAINED_ORIGINAL_COMMITMENT )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
