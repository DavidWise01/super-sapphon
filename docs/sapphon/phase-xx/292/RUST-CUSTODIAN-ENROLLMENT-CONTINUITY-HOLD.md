# SAPPHON-292 — Custodian Enrollment, Cross-Session Challenges & Key Identity Continuity

## Verified predecessor
SAPPHON-291 final commit `91196b48ba647485084d9a21b534044af57b90b8`; hosted [Rust CI 46318431954](https://github.com/DavidWise01/super-sapphon/actions/runs/46318431954) SUCCESS and [Pages 46318431751](https://github.com/DavidWise01/super-sapphon/actions/runs/46318431751) SUCCESS.

## Native Rust
- `rust/sapphon-292` is a **read-only, standalone** source-owned enrollment and receipt-continuity auditor. It never rewrites any historical file.
- `enroll <custodian> <pubkey> stdout` produces a deterministic canonical self-hashed enrollment record binding a custodian label to the SHA-256 bytes of a public-key file; enrollment is **not independently trusted**.
- `verify <enrollment> <custodian> <pubkey> <receipt> <signature> <anchor> <challenge_hex64> <rust291>` requires exact enrolled identity and pinned public-key bytes, and invokes native SAPPHON-291 to revalidate the detached Ed25519 receipt signature and anchor.
- `continuity <enrollment> <custodian> <pubkey> <receiptA> <sigA> <anchorA> <nonceA> <receiptB> <sigB> <anchorB> <nonceB> <rust291>` rejects identical challenge nonces and revalidates both signed receipts against the pinned public key. Distinct nonce proofs that refer to different anchor heads are retained as `DIVERGENT_ANCHORS_RETAIN_BOTH_HOLD`.
- `compare-enroll <enrollmentA> <enrollmentB>` retains both signed-key enrollment records and detects `SAME_IDENTITY_DIFFERENT_KEYS_HOLD`. A matching local custodian label is not an external identity proof.
- End-to-end integration invokes actual SAPPHON-282/283/284 postwrite transaction, 287 bundle, 289 witness enrollment, 290 detached anchor, 291 signed receipts and 292 continuity. It attacks repeated challenges, modified enrollment bytes, identity mismatch, substituted keys, and mismatching challenge signatures.

## Evidence boundary
- The enrollment record is a self-hashed *source-owned statement*, **not an externally authenticated enrollment certificate**. Tests use synthetic keys and local files. A privileged owner can replace both enrollment record and its self-hash.
- Key pinning has a potential read-to-use race under hostile concurrent filesystem path replacement; no hardware bound key or external trust root is proved.
- Challenged session uniqueness is verified only for the two presented proofs. No authenticated global replay register or trusted time exists in this phase.
- No independent custodian authentication, witness admission, fork winner, rollback-proof storage, or recovery authority is established.

**Independently authenticated witnesses = 0 · independent admission = DENY · winner = NONE · recovery_authorized = false · decision = HOLD.**

`{{i}} .dlw`

Past records the identity claim. Present verifies a pinned key across distinct challenges. Future remains reserved pending independent enrollment.
