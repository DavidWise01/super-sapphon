# SAPPHON-314 — Source-Owned Custody Enrollment, Signed Challenge Replay & Pinned Highwater HOLD

## Verified predecessor
SAPPHON-313 final commit `137beb66d7d3e990d7c7e8dea80e1b78210d4eb1`; [Rust CI 46473743184](https://github.com/DavidWise01/super-sapphon/actions/runs/46473743184) SUCCESS; [Pages 46473740964](https://github.com/DavidWise01/super-sapphon/actions/runs/46473740964) SUCCESS.

## Native Rust
- `rust/sapphon-314` implements a **source-owned** custodian enrollment and persistent challenge consume-once registry. No enrollment claim is independently authenticated.
- `enroll <public_key> <controller> stdout` emits a canonical two-line self-hashed source-owned enrollment with controller label, exact PEM key digest and immutable HOLD fields. The caller separately pins SHA-256 of the *complete enrollment bytes* and the public-key bytes.
- `accept <registry> <enrollment> <public_key> <pinned_enrollment_sha256> <pinned_public_key_sha256> <receipt> <signature> <challenge64> <rust313> <snapshot> <freeze> <rust312> <rust311> <rust308> <rust307> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC>` validates the exact enrolled key and enrollment byte digest, refuses repeat nonce, then executes full native SAPPHON-313 Ed25519 and SAPPHON-312 minority-continuity qualification before an append-only SHA-256-chained record is synced to the 1,024-row local registry.
- `audit <registry> [expected_head]` checks canonical row schema, sequence, unique nonces and complete ancestry. `capture <registry> stdout` outputs the self-hashed detached current highwater. `readback <registry> <anchor>` rejects changed highwater relative to retained reference.
- A Linux advisory `flock` serializes cooperating append and audit operations. It is not a cross-machine transaction, protected hardware counter, or immunity to hostile OS-level rewriting.

## Real signed adversarial regression
- Real OpenSSL Ed25519 keys are generated in CI; the first signed challenge is consumed once, a second distinct signed challenge is accepted, and replays across process restarts are rejected.
- Attempts to replay signature under an unmatched nonce, swap a caller-pinned key or alter enrollment fail closed. A locally valid ledger rollback is detected against the separately retained current anchor.
- With the original signing private key compromised, an attacker can rewrite the source-owned three-history ancestry and sign a new consistent baseline while returning no independent witness authority. If the attacker also controls caller-held public-key fingerprint and enrollment pin, a substituted signing identity passes local validation. Neither scenario is labeled independent custody.
- The current implementation has no authenticated external challenge-issuing service, append-only protected outside-custody reference, authenticated custodian organization, durable remote nonce register, distributed consensus, branch winner, admission or recovery.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past pins source-owned enrollment. Present consumes an Ed25519 challenge once. Future requires independently protected custody rather than claimed independence.
