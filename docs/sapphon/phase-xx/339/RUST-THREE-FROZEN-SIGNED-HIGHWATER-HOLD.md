# SAPPHON-339 — Three-Reference Signed-Challenge History & Coordinated Majority Re-Pinning HOLD

## Verified predecessor
SAPPHON-338 final `7ef65a8e8b00aed26ccee7f2b136072b96038d76`; [Rust CI 46643494004](https://github.com/DavidWise01/super-sapphon/actions/runs/46643494004) SUCCESS, [Pages 46643489348](https://github.com/DavidWise01/super-sapphon/actions/runs/46643489348) SUCCESS.

## Native Rust
- New `rust/sapphon-339` compares three independently **stored but not independently authenticated** source-owned SAPPHON-337 issuer-signed dual-highwater receipt chains A, B and C. Each chain has its own SAPPHON-337 detached current-tip anchor, frozen SAPPHON-338 original-prefix checkpoint and slot-specific self-hashed SAPPHON-339 reference.
- `reference <A|B|C> <checkpoint338> stdout` binds the exact frozen checkpoint bytes, row count, original head, session challenge, and mandatory HOLD constitution to a two-line SHA-256 reference.
- `triangulate <rust338> <rust337> <checkpointA> <refA> <registryA> <tipA> <checkpointB> <refB> <registryB> <tipB> <checkpointC> <refC> <registryC> <tipC>` checks the three exact local references, invokes native SAPPHON-338 `verify` and SAPPHON-337 audit/readback for **each** archive, and compares the complete canonical rows of each archive in all six directions AB, BA, AC, CA, BC, CB. A shared original frozen dual SAPPHON-336 checkpoint fingerprint is bound per local archive and checked structurally by native SAPPHON-338.
- Matching histories, ancestors, descendants, and forks are reported as classifications, never as admissible quorum. Two matching rehashed histories A/B can fork from an unchanged original C without overriding it. All positive results preserve `majority_is_quorum=false`, `independently_authenticated_copies=0`, and `decision=HOLD`.

## Native and adversarial regression
- Rust offline tests and release builds of SAPPHON-337, 338 and 339, plus Python adversarial structural fixtures: three exact copies and six equal directions; valid B extension and all ancestor/descendant directions; coordinated A/B rehash with original C preserved; original A checkpoint against hostile A chain; wrong-slot reference and modified reference rejection; stale native SAPPHON-337 detached current tip rejection; replacing C against original freeze; all three local ledgers and reference substitution; malformed native signed-challenge receipt rejection.
- **Important:** the Python receipts in this phase are synthetic, SHA-256-valid SAPPHON-337 rows used to stress history comparison. They do not carry separately retained historical Ed25519 signatures. Real issuer Ed25519 rotations and signed challenged observations were qualified in SAPPHON-335 through 338.
- The attacker can create an entirely new source-owned locally consistent world if all three archives, all frozen checkpoints and retained fingerprints are replaceable. An original C reference held beyond the attacker's control would detect replacement; this regression does **not** establish that protected custody exists.

## Limits
- Repeated local copies do not represent independent witnesses, organizational separation or cryptographically authenticated highwater custody. Independent quorum, winner, admission and recovery are unverified and prohibited.
- No atomic distributed snapshot across the three directories: sequential native subprocess readback leaves an inter-process time-of-check/time-of-use boundary. A local controller may rewrite archives or references outside cooperative locking.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`; `{{i}} .dlw`.

## Seed poem · 3 / 6 / 9
*Three frozen references remember their common origin.*

*Six directional comparisons expose an inherited fork.*

*Nine temporal boundaries deny authority to a coordinated local majority.*
