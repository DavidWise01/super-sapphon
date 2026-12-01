# SAPPHON-362 — Pinned Custodian Enrollment & Historical Receipt Retrieval HOLD

## Verified predecessor
SAPPHON-361 final `9d5577dc66939044e1f18d46b6cfc9272f9cf2c8` — native Rust CI and GitHub Pages both passed on the exact commit.

## New native Rust boundary
- A dependency-free `rust/sapphon-362` read-only verifier requires one **root-signed canonical historical enrollment** with the root public key's SHA-256 supplied as an original fixed trust pin, plus a second fixed digest over the exact original enrollment bytes.
- Enrollment binds both distinct custodian public-key pins, both original witness key fingerprints, original SAPPHON-360 historical checkpoint digest, session challenge and required minimum highwater.
- The verifier then invokes SAPPHON-361 to authenticate both original Ed25519 custody receipts against the fixed SAPPHON-360 checkpoint and witness identities. All successful output is comparison-only **HOLD**.
- An optional historical root-signed `SAPPHON362REVOKE` record targeting either currently enrolled custodian is signature-verified and triggers immediate rejection; this is not a complete or globally authoritative revocation registry.
- Reject absent files, substituted root/public keys, changed enrollment digests, fraudulent root signature, altered session challenge, missing custodian evidence, stale session highwater, revoked signing key, rollback of the source-owned SAPPHON-360 ledger, and contradictory original checkpoint ancestry.
- The implementation performs **local-file retrieval only**, not a real authenticated outside network fetch or remote custody handshake. The words `retrieval` and `external` describe the future trust boundary, not currently demonstrated capabilities.

## What remains unverified
- Both custodians, the original trust root and every expected historical pin are controlled by one CI fixture. Different Ed25519 keys are not separate real-world operators.
- Absence of a supplied revocation receipt is not proof of non-revocation. The verifier prints `revocation_status=NOT_OBSERVED_NOT_PROVEN_CLEAR`.
- An adversary able to replace the original root trust pin and its historical enrollment hash may sign an alternative self-consistent reality. Source-side verification cannot prove immutable outside custody.
- Source-owned local files are not atomic cross-system snapshots; cross-host witness independence, protected monotonic counters, independent enrollment, authenticated retrieval, remote receipt availability, and recovery/admission authority are unverified.
- The SAPPHON-361 chain delegates SAPPHON-360 comparison; historical compact ledger entries do not revalidate all original Ed25519 signatures during audit.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the trust root that enrolled each witness.*

*Six authenticated comparisons refuse a substituted custody inheritance.*

*Nine temporal boundaries preserve HOLD until an external custodian survives beyond its creator.*

```yaml
{ PAST: ROOT_CUSTODIAN_ENROLLMENT_PINNED
  [ PRESENT: HISTORICAL_ED25519_RECEIPTS_QUALIFIED
    ( FUTURE: OUTSIDE_CUSTODIAN_RETRIEVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
