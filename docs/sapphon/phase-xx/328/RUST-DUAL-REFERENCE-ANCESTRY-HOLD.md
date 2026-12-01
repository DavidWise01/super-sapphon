# SAPPHON-328 — Dual-Reference Issuer Ancestry, Minority Continuity & Coordinated Trust-Anchor Replacement HOLD

## Frozen predecessor
SAPPHON-327 final `b298ee720ec77840320dfed5b743b3021287b62a`; [Rust CI 46542756250](https://github.com/DavidWise01/super-sapphon/actions/runs/46542756250) SUCCESS and [Pages 46542754237](https://github.com/DavidWise01/super-sapphon/actions/runs/46542754237) SUCCESS.

## Native implementation
- New dependency-free Rust `rust/sapphon-328` creates and validates a single caller-retained checkpoint binding *both* source-owned historical prefixes: SAPPHON-327's frozen issuer-key rotation lineage and SAPPHON-324's original minority challenge-observation history.
- `capture <rust327> <frozen_issuer327> <rust315> <issuer_registry> <issuer_current_tip> <rust324> <minority_registry> <minority_current_tip> <nonce64> stdout` invokes native 327 `verify` (which invokes native 315 audit/readback), invokes native 324 audit/readback, and emits a canonical two-line SHA-256 self-hashed dual checkpoint. Fields include exact frozen issuer-checkpoint file digest, minority row count, minority chain head, SHA-256 digest of all original minority ledger rows, original minority freeze digest, a session nonce, and fixed HOLD fields.
- `verify <checkpoint328> <rust327> <frozen_issuer327> <rust315> <issuer_registry> <issuer_current_tip> <rust324> <minority_registry> <minority_current_tip> <nonce64>` revalidates the issuer prefix through native 327 and current minority through native 324, then requires exact original minority row bytes (not merely the latest head) to remain a prefix of the current minority ledger.
- Returns `DUAL_REFERENCE_RECONCILED_HOLD` with exact or append-only classifications of both histories. A rollback below the frozen minority highwater, an issuer ancestor rewrite, a minority prefix rewrite, changed issuer checkpoint, stale current tip or invalid checkpoint is rejected.

## Adversarial regression
- Genuine OpenSSL Ed25519 dual-signed SAPPHON-315 issuer rotations A→B→C, successive synthetic **SHA-256-valid** minority SAPPHON-324 challenge observations, fixed original issuer 327 checkpoint, exact original minority highwater, and legitimate concurrent append-only extensions pass native Rust verification.
- Tests old current-tip substitution, rollback of minority rows, coordinated re-signing of minority source-owned row contents, wholesale issuer-registry rewrite against old issuer 327 checkpoint, and full replacement of both registries together with all original caller-held checkpoints.
- A newly generated source-owned dual reference against entirely rewritten archives can be locally verified. The immutable original checkpoint held outside attacker control would detect a rewrite; this test does **not** demonstrate any real protected outside custodian.

## Remaining trust boundary
- No independently authenticated organization, outside highwater retention, trusted remote challenge issuer, atomic cross-process snapshot, hardware monotonic time, quorum, admission, winner or recovery. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.
- The source-owned minority ledger test rows are structural fixtures rather than newly Ed25519-authenticated historical minority signatures. Real Ed25519 cryptographic signing applies to issuer key rotations. Native 328 rechecks historical structure, not old external custody.
- Prior phases remain unchanged and are not bypass-proof universal admission gates.

`{{i}} .dlw`

Two histories preserve the past. Each successor must inherit both. One constant refuses to equate repeated local reference copies with independent custody.
