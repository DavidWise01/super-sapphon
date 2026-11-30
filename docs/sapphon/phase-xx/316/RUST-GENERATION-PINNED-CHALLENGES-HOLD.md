# SAPPHON-316 — Rotation-Lineage Signed Challenge, Retired-Signer Quarantine and Highwater HOLD

## Verified predecessor
SAPPHON-315 final `1e2d6dd5982cd792d2d10225f9b5b7e6b693928d`. [Rust CI run 46495676590](https://github.com/DavidWise01/super-sapphon/actions/runs/46495676590) SUCCESS; [Pages 46495673472](https://github.com/DavidWise01/super-sapphon/actions/runs/46495673472) SUCCESS.

## Native Rust implementation
- New `rust/sapphon-316` creates exact signed challenge messages binding: the SAPPHON-315 current generation index (ledger sequence), current rotation head, public-key SHA-256, caller-retained exact rotation-anchor digest, and 64-hex challenge.
- `prepare <rust315> <rotation_registry> <current_pub> <rotation_anchor> <nonce64> stdout` runs native SAPPHON-315 `authorize` and `audit`, requires the two outputs to agree on the current rotation head, and emits a canonical self-hashed two-line challenge. The source-owned private key signs the challenge externally using Ed25519.
- `consume <receipt_registry> <rust315> <rotation_registry> <current_pub> <rotation_anchor> <challenge_file> <signature_file> <nonce64>` checks historical nonce uniqueness across restarts and generations, native current-key / rotation-anchor qualification, byte-exact canonical challenge, and actual Ed25519 signature. On success, stores a SHA-256-linked row binding challenge, current generation, rotation tip, key, signed-message digest and signature digest; 1,024 row cap.
- `audit <receipt_registry> [expected_head]`, `capture <receipt_registry> stdout`, and `readback <receipt_registry> <anchor>` provide complete source-owned replay ancestry checks and detached highwater comparison.
- Every successful observation retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, and `decision=HOLD`.

## Adversarial test plan
- Native SAPPHON-315 A→B→C dual-signed rotation, each with distinct generation-bound signed challenges and verified Ed25519 signatures.
- Signature from a retired key over a current generation challenge is rejected; stale rotation anchors and reused nonces are rejected across multiple processes and rotation generations.
- Retained SAPPHON-315 and SAPPHON-316 highwater references expose local rollback and rewritten ancestry.
- One compromised source controller can construct a wholly different rotation registry, signing identity, consumption ledger and substitute matching local anchors. Local consistency passes but never proves external custody.

## Custody boundary
- All controllers, signing keys and held references are synthetic in CI. No authenticated outside witness, challenge issuer, protected monotonic hardware key, remote ledger, cross-host atomicity or independent quorum is created. Advisory `flock` only serializes cooperating local processes.
- Signer freshness is tied to locally pinned rotation ancestry, not to authenticated independence or a protected globally issued challenge. An attacker able to change every trusted pin can replace the entire local world.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains retired signing ancestry. Present signs only within the current generation. Future requires custody that cannot be rewritten by the same controller.
