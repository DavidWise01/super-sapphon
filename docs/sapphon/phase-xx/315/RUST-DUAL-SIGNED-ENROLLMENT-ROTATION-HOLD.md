# SAPPHON-315 — Protected Enrollment Highwater, Dual-Signed Key Rotation & Retired-Key Quarantine HOLD

## Qualified predecessor
SAPPHON-314 final `41a688e793308e0a9d1d1b0a909631167d1c456d`; [Rust CI 46475183095](https://github.com/DavidWise01/super-sapphon/actions/runs/46475183095) SUCCESS; [Pages 46475182662](https://github.com/DavidWise01/super-sapphon/actions/runs/46475182662) SUCCESS.

## Native Rust implementation
- New `rust/sapphon-315` CLI establishes an initial source-owned enrollment, then an append-only, SHA-256-chained record of canonical `ENROLL` and `ROTATE` rows. Bounded at 1,024; full ledger is revalidated for every operation.
- `enroll <registry> <controller> <pub>` writes a one-time enrollment. `prepare <registry> <old_pub> <new_pub> <nonce64> stdout` emits a canonical transition digest and previous ledger head. The caller must have **both old and successor private keys** sign exactly the same transition bytes.
- `rotate <registry> <old_pub> <new_pub> <transition_file> <old_signature> <new_signature> <nonce64> <expected_head>` confirms the old key is current, the successor has never appeared in any previous enrollment, the nonce is unused, and the supplied head matches current ledger state. It then verifies both Ed25519 signatures via OpenSSL before appending and syncing a canonical rotation row.
- `capture <registry> stdout` and `readback <registry> <detached_anchor>` compare the complete current highwater against a self-hashed caller-retained reference. `audit <registry> [expected_head]` checks all sequence, key ancestry and nonce continuity.
- `authorize <registry> <pub> <retained_anchor>` **does not admit actions**; it labels only exact-current-key observations and rejects all enrolled historical keys as `RETIRED_KEY_QUARANTINED_HOLD`. Every output maintains `admission=DENY`, `winner=NONE`, `recovery_authorized=false`.

## Native adversarial qualification
- Real Ed25519 test fixture rotates A→B→C, requires both key signatures and exact transition bytes, and rejects an attacker key signed in place of either signer.
- Rejects stale highwater, repeat enrollment, reuse of a previously enrolled key, authorization attempt with retired A or B, tampered ledger ancestry and mismatching detached highwater.
- A source-owned controller can still replace the entire local registry and its caller-retained anchor with a new fake history, which passes local consistency without authenticating external custody.
- All key generation and controller labels are synthetic. No hardware key custody, external trusted enrollment, independently issued nonce, protected outside highwater or actual independent custodian is established.
- The Linux advisory flock handles cooperating local processes; no crash-atomic cross-host transaction or protected OS-level immutability is provided.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains retired signing keys. Present requires both sides of a rotation. Future demands custody that the controller cannot rewrite.
