# SAPPHON-340 — Original Frozen Signed-Minority C Survival Across Three History Sessions HOLD

## Predecessor
SAPPHON-339 final `8fdb8fdca23b762639057c83f1f4e910140c94ec`, [native Rust CI 46650110314](https://github.com/DavidWise01/super-sapphon/actions/runs/46650110314) SUCCESS, [GitHub Pages 46650107472](https://github.com/DavidWise01/super-sapphon/actions/runs/46650107472) SUCCESS.

## Rust implementation
- New dependency-free binary `rust/sapphon-340` retains minority-C's **original** frozen SAPPHON-338 signed-challenge checkpoint and its slot-C SAPPHON-339 reference across successive three-history reconciliations.
- `freeze <original_C_checkpoint338> <original_C_reference339> <nonce64> stdout` produces a self-hashed, fixed-schema caller-retained manifest binding exact bytes of both historical C references, fixed session challenge, and immutable HOLD fields.
- `assess <freeze340> <original_cpC338> <original_refC339> <rust339> <rust338> <rust337> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` rechecks the exact original C reference bytes; invokes native SAPPHON-339 six-direction three-history triangulation; then **independently** verifies the original SAPPHON-338 C checkpoint against the **current** native SAPPHON-337 C ledger and current detached tip. This prevents substituting a newly self-consistent C checkpoint while claiming continuity to the original.
- Original C may remain unchanged or legitimately extend append-only. Two rewritten histories A and B can agree with each other while still forking from original C; their matching pair remains non-authoritative.
- If an attacker replaces C's historical receipt prefix, verification against the original C freeze fails. If attacker also replaces the frozen manifest and all references, source-owned local checks may pass in a newly constructed world, but still preserve HOLD.

## Qualification scope
- Offline native Rust tests and release builds for SAPPHON-337 through 340, plus Python historical ancestry and three-copy adversarial regression.
- Cases: three identical local histories, legitimate B extension and six ancestry directions, preserved original C across coordinated A/B rewriting, C replacement rejection against frozen original, original reference substitution rejection, wrong-slot and altered reference rejection, stale current tip, coordinated all-three replacement (with newly substituted local freeze), and malformed historical receipt rejection.
- **Fixture limitation:** SAPPHON-337 ledger rows in this standalone structural regression are synthetic SHA-256-valid rows, not independently authenticated historical Ed25519 signatures. Earlier SAPPHON-335 through 338 CI exercised real signatures and issuer rotation.
- No actual external custody, organizationally independent witness, protected highwater, quorum, winner, admission or authorized recovery. Source-owned comparison is not an atomic distributed snapshot. Inherited CLI stages remain callable independently.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`; watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the minority's beginning.*

*Six directions expose rewritten majorities without surrendering the original.*

*Nine temporal boundaries refuse recovery until the surviving history has independently authenticated custody.*
