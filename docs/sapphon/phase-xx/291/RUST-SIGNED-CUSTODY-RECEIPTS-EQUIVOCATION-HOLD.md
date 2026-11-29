# SAPPHON-291 — Signed Custody Receipts, Cross-Registry Equivocation & Recovery HOLD

## Verified predecessor
SAPPHON-290 final `d2b23dbdbedee4750f23f73bdc2ec4463675e694`. GitHub [Actions run 46317775109](https://github.com/DavidWise01/super-sapphon/actions/runs/46317775109) SUCCESS and [Pages 46317775106](https://github.com/DavidWise01/super-sapphon/actions/runs/46317775106) SUCCESS.

## Native Rust implementation
- New standalone read-only `rust/sapphon-291` accepts authentic canonical SAPPHON-290 detached anchors, validates their self-hashes and constructs canonical source-owned receipts for an externally supplied challenge nonce.
- `receipt <anchor> <custodian> <challenge_hex64> stdout` emits an exact one-line receipt binding custodian label, challenge, witness label, 290 anchor digest, registry head, row count and nonce highwater. The binary never generates custody keys.
- The holder signs receipt bytes externally with `openssl pkeyutl -sign -rawin -inkey private.pem`. `verify <receipt> <signature> <public_key> <anchor> <custodian> <challenge_hex64>` recomputes the full canonical receipt and verifies a detached Ed25519 signature through OpenSSL. The caller-supplied key is **not independently enrolled**.
- `compare <receiptA> <sigA> <pubA> <anchorA> <custodianA> <receiptB> <sigB> <pubB> <anchorB> <custodianB> <challenge_hex64>` verifies both signatures against original anchors, retains both and reports source-owned agreement, equal-height contradictory heads, same custodian equivocation, or unresolved different witness/height; **no winner selection**.
- Regression creates real native 282/283/284 postwrite transaction state, 287 bundle, 288 signed challenges, 289 pinned registries, 290 anchors, and signed 291 receipts. A deliberately contradictory same-height pair must remain classified contradictory. Invalid signatures and challenge/anchor substitution fail closed.

## Boundary
- CI witnesses, keys, anchors, registries, and challenge are synthetic and source-owned. Detached signatures only establish possession of supplied keys, not verified independent external custody or separately enrolled identities. Two custodian labels using one test key do not constitute two independent witnesses.
- Retaining a receipt outside the mutating registry tests custody **separation in the process layout**, not authenticated remote immutability or a trusted timestamp. No trusted external highwater or Byzantine-resistant remote quorum is established.
- No authorization for retry, recovery, fork winner, acknowledgment, witness admission, or clearing lock exists in this phase.

**Independent authenticated witnesses = 0 · independent admission = DENY · winner = NONE · recovery_authorized = false · lock_cleared = false · decision = HOLD.**

`{{i}} .dlw`

Past retains anchors; present verifies detached signatures and contradictions; future refuses unearned admission.
