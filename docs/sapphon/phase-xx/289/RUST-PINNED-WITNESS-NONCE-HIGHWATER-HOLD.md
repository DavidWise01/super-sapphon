# SAPPHON-289 — Pinned Witness Enrollment, Persistent Nonce Highwater & Replay HOLD

## Frozen predecessor
SAPPHON-288 final commit `871866850bc54cf4f76fc74b89cd47021189fe2e`. [Hosted CI 46302759565](https://github.com/DavidWise01/super-sapphon/actions/runs/46302759565) and [Pages 46302759090](https://github.com/DavidWise01/super-sapphon/actions/runs/46302759090) both completed SUCCESS.

## Rust native source-owned registry
- `rust/sapphon-289`: new registry directory, distinct from the original transaction state.
- `enroll <registry> <witness> <pubkey>` pins one witness name and SHA-256 fingerprint of the supplied PEM key in a synchronized hash-linked initial row. A second enrollment is rejected.
- `accept <registry> <witness> <nonce_hex64> <bundle> <challenge> <signature> <pubkey> <rust288>` checks the pinned fingerprint, rejects non-increasing fixed-width hexadecimal nonces, invokes actual SAPPHON-288 Ed25519 verification, and appends one synchronized source-owned acceptance row under an exclusive Linux flock. Each row includes witness, key digest, nonce, verified bundle hash, previous row hash and current row hash.
- `audit <registry> <witness> <pubkey> [expected_head]` verifies every ledger row hash and chain, pin consistency, and monotonic highwater. With an expected previously retained head, rollback is rejected; without that independent head, valid-prefix rollback remains undetectable.
- Native regression exercises actual SAPPHON-282/283/284 crash-after-write, 287 bundle, 288 detached Ed25519 signing, successful 289 acceptance, fresh-process nonce replay rejection, later acceptance, pin substitution, signature forgery, and old-prefix rollback with expected-head mismatch. Original transaction state remains byte-for-byte unchanged.

## Limitations
- This is a **source-owned enrollment**, not independent real-world key enrollment. All CI keys are synthetic. A matching signature proves possession of the signed challenge key, not organizational independence.
- The local registry may be restored to an earlier valid prefix by a sufficiently powerful filesystem actor. Detecting rollback requires a separately retained trusted head; this phase does not establish such custody.
- File fingerprint and signature verification are separate operations; a privileged path swap is outside the defended boundary. No trust in a remote witness, trusted time, independent nonce authority, OS power-loss resistance, or recovery is claimed.
- An exclusive flock serializes cooperating callers but does not fence hostile out-of-protocol mutation. Registry updates are source-owned mutations; original transaction markers and ledger remain untouched.

**Independently authenticated witnesses = 0 · independent admission = DENY · recovery_authorized = false · winner = NONE · decision = HOLD.**

`{{i}} .dlw`

Past: pin the observed source key. Present: reject stale attempts across restarts. Future: no independent custody, winner or recovery by local evidence alone.
