# SAPPHON-356 — Pinned Trust Root, Custodian Delegation & Signed Retrieval HOLD

## Predecessor
SAPPHON-355 final `ca39abba96c6fc7c6746c502549d35294e3ff25e`, Rust CI and Pages **PASS** on the exact commit. SAPPHON-355 verifies a signed custodian delivery against SAPPHON-354's frozen witness-continuity checkpoint, but enrollment and custody are source owned.

## New native Rust boundary
- New dependency-free `rust/sapphon-356` native verifier binds a canonical **Ed25519-signed trust-root delegation** to an original custodian public-key digest, nonce, original witness enrollment hash, and minimum historical session count.
- A separate **custodian-signed retrieval manifest** binds the exact delivery document digest, historical anchor digest, delegated trust-root enrollment digest, nonce and session highwater. Its exact SHA-256 is also supplied independently by the caller.
- The verifier requires the root public key to match the caller's fixed pin, and refuses identical root and custodian keys. It verifies root delegation and retrieval signatures with actual OpenSSL Ed25519 operations, then invokes native SAPPHON-355 (and thus SAPPHON-354) on exactly matching checkpoint data.
- No missing file, substituted signing key, incorrect nonce, stale highwater, altered witness enrollment digest, changed retrieval manifest, wrong externally supplied retrieval hash, altered ancestor or absent native predecessor can produce a success result.
- The CLI makes no admission or recovery mutation.

## Limitations
- The CI keys, fake retrieval transport, and caller-supplied root/retrieval pins are all controlled by the **same test process**. This is a source-owned simulation, **not** authenticated retrieval from an independently operated outside custodian.
- Cryptographic possession of two distinct keys does not establish organizational independence; a controller allowed to repin the trust root and rewrite all local histories can still fabricate an alternative world.
- The verifier reads local paths rather than performing a network handshake. Cross-file snapshots and OpenSSL subprocess checks are not a distributed atomic transaction; neither external monotonic storage nor revocation/rotation of the original trust root is verified.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the earliest witness enrollment.*

*Six authenticated comparisons trace delegation through a signed retrieval.*

*Nine temporal boundaries refuse independence until the custodian exists beyond its creator.*

```yaml
{ PAST: CONTINUITY_FROZEN
  [ PRESENT: DELEGATED_RETRIEVAL_QUALIFIED
    ( FUTURE: OUTSIDE_TRUST_ROOT_PROVENANCE )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
