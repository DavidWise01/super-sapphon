# SAPPHON-297 — Signed Checkpoint Challenges, Fork Retention & Cross-Session Readback

## Frozen predecessor
SAPPHON-296 final `239ee6e96fcbb4be6bf9f24a02d4ce5cd66a1ec1`: [native CI 46336518939](https://github.com/DavidWise01/super-sapphon/actions/runs/46336518939) SUCCESS and [Pages 46336519169](https://github.com/DavidWise01/super-sapphon/actions/runs/46336519169) SUCCESS. Earlier 296 Rust lifetime compilation failures remain historically visible.

## New native Rust
- `rust/sapphon-297` is a separate Rust verifier. It reads historical evidence and creates source-owned challenge text on stdout; it does not alter a transaction, archive, checkpoint, proof, signature, or enrollment record.
- `challenge <proof> <enrollment> <custodian> <publickey> <custody_nonce64> stdout` emits a canonical challenge binding the complete inclusion-proof SHA-256 and a canonical SAPPHON-292 enrolled-key self-digest to a custodian label and custody nonce.
- The signer signs this exact challenge externally with Ed25519 using `openssl pkeyutl -sign -rawin`; private signing keys are never passed to SAPPHON-297.
- `verify <receipt> <signature> <proof> <checkpoint> <rust296> <rust294> <archive> <anchor> <inclusion_nonce> <enrollment> <custodian> <publickey> <custody_nonce>` recomputes the canonical challenge, validates the pinned source-owned enrollment hash, verifies Ed25519 detached signature, and invokes native SAPPHON-296 inclusion revalidation over the current SAPPHON-294 audited archive and separately retained anchor.
- `compare <receiptA> <sigA> <pubA> <receiptB> <sigB> <pubB>` verifies both detached signatures over strict canonical challenge text and compares exact proof digest and challenge nonce. Same nonce bound to different proof digests is `REPLAYED_CHALLENGE_SIGNED_FORK_HOLD`. Both branches are retained; there is no winner.
- Integration creates real postwrite SAPPHON-284 transaction state, SAPPHON-287 bundle, SAPPHON-289 witness record, SAPPHON-290 anchor, SAPPHON-291 signed custody receipt, SAPPHON-292 enrollment, SAPPHON-294 archive, and SAPPHON-296 suffix inclusion proof, on two diverging archived branches. It verifies both signed branch challenges on fresh processes; tests nonce mismatch, proof substitution, invalid signature, substituted public key and stale detached anchor after rollback.

## Strict boundary
- Self-hashed enrollment is **source-owned**, not independently authenticated; the CI signing key, witness names and archives are synthetic. Distinct file paths and valid signatures do not establish independent witnesses or authenticated external highwater.
- The two presented signed challenges are compared without an authenticated global nonce ledger, remote readback, authenticated trusted clock or permanent independent witness custody.
- A privileged actor able to replace archived history and all local retained anchors could synthesize a consistent false history. This phase does not provide a hardware monotonic counter or remote consensus.
- A valid detached signature establishes possession of the matching Ed25519 private key, not independent identity or authorization to recover.
- Comparison on its own authenticates the supplied signature/proof-digest claims; it does **not** revalidate the full underlying archive. The full `verify` operation does, and it must be run for each branch before making claims of included history.

**Independently authenticated witnesses = 0 · admission DENY · winner NONE · recovery_authorized false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past checks exact inclusion. Present challenges the signer. Future preserves both forks unselected.
