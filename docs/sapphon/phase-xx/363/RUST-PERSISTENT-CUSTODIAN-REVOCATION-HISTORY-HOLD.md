# SAPPHON-363 — Persistent Root-Signed Custodian Revocation and Historical Checkpoint HOLD

## Verified predecessor
SAPPHON-362 final `d15223eb530d78aca4068810205f82cf1807437e` passed native Rust CI and GitHub Pages on the exact commit. That phase authenticated a single root-signed historical enrollment and accepted an optionally supplied root-signed revocation as rejection evidence. Absence of revocation remained unproven clearance.

## Native Rust implementation
- New dependency-free `rust/sapphon-363` CLI has `init`, `audit`, `status`, `append`, `capture`, and `compare` commands.
- Registry genesis binds original pinned Ed25519 root key fingerprint, original enrollment SHA-256, and the two enrolled custodian key fingerprints. All are immutable within the local canonical chain.
- `append` verifies an actual Ed25519 root signature on the SAPPHON-362 canonical `KEY_RETIRED` receipt, requiring its target to be an enrolled custodian, the next epoch and a new challenge. A custodian can be revoked only once; reuse of an already revoked identity, stale epochs, duplicate challenges, altered context, wrong key or signature, and damaged ancestry fail.
- `status` distinguishes `REVOKED` from `NOT_OBSERVED_NOT_PROVEN_ACTIVE`. The latter is deliberately not a positive clearance: source-owned state may be incomplete or rolled back.
- `capture` emits a two-line historical checkpoint plus its separately printed `OUTSIDE_SHA256`. `compare` validates a caller-retained outside digest and unchanged historical prefix while allowing later legitimate append-only records.
- Source-owned append and local cooperating writer lock provide bounded file handling and post-write chain validation, not externally protected monotonic storage.

## Adversarial qualification
- CI creates real OpenSSL Ed25519 root and adversarial keys. Two correctly signed custodian revocations are accepted and all later source-owned status reports identify those keys as retired.
- Negative fixtures cover duplicate retirement, stale epoch, unknown custodian, root-key substitution, counterfeit Ed25519 signature, locally valid full rollback below a fixed pin, coherent fork of historical ancestry, changed enrollment pin, malformed records and simultaneous cooperative lock contention.
- The fixture also explicitly shows the **unprevented coordinated replacement**: if the expected outside checkpoint and its hash can be replaced together with local history, a newly constructed alternate history still compares successfully.
- The compact ledger stores root-signed document SHA-256 values, not full historical signature bytes. `audit` verifies its SHA-256 ancestry rather than revalidating old Ed25519 signatures.
- The root and enrollment are caller-controlled in CI. **Independent custodian operation, real outside retention, revocation completeness, cross-host atomicity, and historical custodial authority remain unverified.**
- The only permitted constitution remains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the original enrolled custodians.*

*Six root-signed challenges refuse to restore a relinquished signing identity.*

*Nine temporal boundaries retain the ancestral pin until independent custody survives the source.*

```yaml
{ PAST: CUSTODIAN_ENROLLMENT_PINNED
  [ PRESENT: ROOT_SIGNED_REVOCATION_HISTORY
    ( FUTURE: INDEPENDENT_REVOCATION_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
