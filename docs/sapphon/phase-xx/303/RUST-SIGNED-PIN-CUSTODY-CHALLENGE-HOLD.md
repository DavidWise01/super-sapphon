# SAPPHON-303 — Signed Pin Custody, Challenge Binding & Independence Boundary HOLD

## Frozen predecessor
SAPPHON-302 final `086cac3c8e7a0d336d6198ec724d5b5400bc78ad`; [native CI 46433097884](https://github.com/DavidWise01/super-sapphon/actions/runs/46433097884) SUCCESS; [Pages 46433097605](https://github.com/DavidWise01/super-sapphon/actions/runs/46433097605) SUCCESS.

## Implementation
- New standalone Rust binary `sapphon-303` supports `enroll <controller> <pubkey> stdout`, `challenge <pin> <enrollment> <pubkey> <custody_nonce64> stdout`, and `verify <challenge> <signature> <pin> <enrollment> <pubkey> <rust302> <rust300> <rust299> <rust298> <A> <anchorA> <B> <anchorB> <C> <anchorC> <pin_nonce64> <custody_nonce64>`.
- Canonical source-owned enrollment carries a claimed controller and SHA-256 of public-key PEM bytes. Its self-digest establishes only internal byte integrity.
- Challenge text binds exact reference-pin bytes, enrolled public-key identity record and a separate challenge nonce; the signer generates an Ed25519 signature outside SAPPHON-303.
- Verification requires byte-exact challenge reconstruction, correct enrolled key fingerprint, a valid detached Ed25519 signature, and successful native SAPPHON-302 pin-to-archive revalidation (which calls native SAPPHON-300, 299 and 298).
- Synthetic CI tests real Ed25519 verification, process restart, nonce mismatch, signature forgery, substituted keys and a coordinated rewrite of all three source-owned archives plus per-archive anchors.
- The adversarial case then replaces the caller-retained pin and signs a new challenge with the *same controller-held signing key*. The forged local history is self-consistent and cryptographically valid. The system continues to show zero independently authenticated custodians and HOLD.

## Proof boundary
- Signature validation proves **possession of a signing key**, not identity independence, custody separation, freshness from a trusted remote authority or nonrepudiation against a controller that holds the private key.
- The enrollment manifest, archive records and retained pin are locally created synthetic fixtures. None has independently verified physical custody or third-party sign-off.
- A shared-controller full rewrite, including pin replacement and re-signing, cannot be detected by those self-owned bytes alone.
- A caller-supplied nonce is not a trusted external challenge register; signatures over a repeated nonce are not guaranteed fresh unless an independent challenge highwater exists.
- No elected branch, quorum, admission, transaction acknowledgment, quarantine release or recovery authority is implemented.

**independent_witnesses 0 · quorum_authority NONE · admission DENY · winner NONE · recovery_authorized false · decision HOLD.**

`{{i}} .dlw`

Past pins evidence. Present signs a challenge. Future refuses to call the signature independent.
