# SAPPHON-357 — Dual-Signed Trust-Root Rotation, Historical Pins and Repinning HOLD

## Predecessor
SAPPHON-356 final `710440e7388fbec47212a3ed8e281226e88c494a`: Rust CI and GitHub Pages succeeded on the exact final commit. Its root delegation and signed retrieval are simulated local-file claims, not independently controlled custody.

## Implementation
- Dependency-free `rust/sapphon-357` verifies one **dual-signed trust-root succession statement** using two distinct Ed25519 public keys.
- Both public keys must match fixed caller-supplied SHA-256 fingerprints; the original and successor must sign **identical immutable rotation bytes**. Strict canonical rotation binds old root, new root, challenge, epoch, predecessor rotation digest, and SHA-256 digests of the source SAPPHON-356 delegation and retrieval manifests.
- CLI `verify <rotation357> <old_sig> <new_sig> <old_pub> <old_pin> <new_pub> <new_pin> <rotation_pin> <challenge> <epoch> <predecessor_rotation_pin> <delegation356> <retrieval356>` fails closed on invalid signatures, identical old and new identities, wrong trust pins, wrong nonce/epoch, changed original SAPPHON-356 evidence, missing files, or amended HOLD fields.
- A limited context check confirms the original SAPPHON-356 delegation names the original trust root, and both supplied 356 documents preserve the original nonce and HOLD ending. The verifier does **not** independently re-run SAPPHON-356 end-to-end; a separate validated predecessor receipt would be required for that claim.
- The predecessor rotation digest is **caller-pinned**, not a persistent protected rotation registry. No claim is made that a later rotation cannot be rolled back in a different program.

## Qualification and trust boundary
- Native tests exercise strict schema, SHA-256 and epoch rules. Python subprocess fixtures use real OpenSSL Ed25519 signatures to prove both-old-and-new-key acceptance, rejected fake signatures, role/key substitutions, altered challenge/epoch, changed source delegation/retrieval and mismatched expected historical digest.
- Test keys and all pinned digests are generated inside one CI process. A controller possessing both keys and the expected trust pins can create an internally self-consistent alternative history, so **independent root custody, independent witness, non-equivocation across a true remote service and historical external pin persistence remain unverified**.
- This phase is comparison only. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the original trust root.*

*Six authenticated comparisons distinguish succession from a rewritten origin.*

*Nine temporal boundaries hold the ancestral pin until custody survives outside its creator.*

```yaml
{ PAST: ORIGINAL_TRUST_ROOT_PINNED
  [ PRESENT: DUAL_SIGNED_ROOT_SUCCESSION
    ( FUTURE: OUTSIDE_ROTATION_REGISTRY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
