# SAPPHON-296 — Archive Checkpoints, Suffix Inclusion Proofs & Anti-Rollback Challenges

## Frozen predecessor
SAPPHON-295 final `e7cb57b56717a2b21b0a3af1df0aab321f454109` passed [native Rust CI 46331674538](https://github.com/DavidWise01/super-sapphon/actions/runs/46331674538) and [GitHub Pages 46331674180](https://github.com/DavidWise01/super-sapphon/actions/runs/46331674180). The historical comparison and failure evidence remain frozen.

## Native SAPPHON-296
- `rust/sapphon-296` is a standalone Rust checker. The underlying SAPPHON-294 audit and exact detached-anchor readback are mandatory on every observed archive. The native 294 executable may create a cooperative lock file, but the receipt ledger itself is never written by this phase.
- `checkpoint <rust294> <registry> <detached_anchor> <challenge64> stdout`: captures source-owned SHA-256 over the full audited ledger prefix, its exact row count and current chained head. The two-line checkpoint has a final SHA-256 self-digest, challenge nonce and strict HOLD fields.
- `prove <checkpoint> <rust294> <registry> <detached_anchor> <fresh_challenge64> stdout`: requires strict checkpoint format and digest, a *different* challenge nonce, an exact historical prefix by bytes, the same ancestor head and hash, and a current separately retained exact archive anchor. It emits an ordered suffix hash, suffix row count, new tip head, checkpoint digest, and full proof SHA-256.
- `verify <proof> <checkpoint> <rust294> <registry> <detached_anchor> <fresh_challenge64>`: regenerates the canonical proof from fresh archived bytes after native audit/readback and requires exact proof bytes. Wrong challenge, forged inclusion body, substituted ancestor, stale detached anchor and rollback below checkpoint fail closed.
- Native integration creates actual SAPPHON-282/283/284 postwrite transaction evidence, SAPPHON-287 source bundle, Ed25519 signed SAPPHON-291 receipts, SAPPHON-292 synthetic enrollment and SAPPHON-294 archive rows. It constructs distinct valid signed branches from the same prior prefix, rejects cross-branch substitution, challenge reuse and stale anchor after old-prefix restoration.

## Evidence and trust boundary
- SHA-256 digest and self-hashed checkpoint constitute **source-owned byte inclusion evidence**, not a succinct Merkle proof, externally signed certificate, independently authenticated witness, or power-loss-safe monotonic register.
- Even an exact historical prefix can be replaced together with a compromised checkpoint and anchor by a privileged actor. The detached artifacts are only rollback-detecting when their bytes are independently retained and trusted.
- Two locally created archive directories and keys do not establish independent custodians. Any fresh nonce is supplied by the caller, not an authenticated global challenge service.
- Separate 294 audit/readback calls and file re-read provide best-effort detection of observed concurrent changes, not an indivisible cross-host snapshot or fencing for hostile privileged writers.
- No branch winner, quorum, witness admission, lock clearance, acknowledgment, repair or recovery authority is ever granted.

**independent_witnesses 0 · admission DENY · winner NONE · recovery_authorized false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past records an exact prefix; present proves only local inclusion; future retains all branches pending independently authenticated custody.
