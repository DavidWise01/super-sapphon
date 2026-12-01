# SAPPHON-326 — Issuer-Key Generations, Dual-Signed Rotation, Retired Issuer Quarantine & Historical Challenge HOLD

## Qualified predecessor
SAPPHON-325 final `20f230ce2d8cc2ad875851aa0781629447eb2a86`. [Final native Rust CI 46540436386](https://github.com/DavidWise01/super-sapphon/actions/runs/46540436386) SUCCESS; [Pages 46540435421](https://github.com/DavidWise01/super-sapphon/actions/runs/46540435421) SUCCESS.

## New Rust stage
- `rust/sapphon-326` binds each real SAPPHON-325 issuer-signed minority challenge to an *issuer-specific* SAPPHON-315 append-only dual-signed issuer-key rotation registry. The independently held outside trust status is **not asserted**: keys and current-tip anchors are still source-owned in this qualification.
- `prepare <native315> <issuer_registry> <issuer_anchor> <current_issuer_pub> <frozen_minor_323> <expected_minor_324_head> <nonce64> stdout` checks the currently enrolled issuer public key against native SAPPHON-315 `authorize` and `audit` using the exact caller-retained issuer highwater anchor, and emits canonical two-line SHA-256 self-hashed generation statement binding issuer generation count, rotation head, key fingerprint, anchor fingerprint, frozen-minority fingerprint, minority current head and nonce. The actual current generation's Ed25519 private key separately signs this entire statement.
- `accept <native315> <issuer_registry> <issuer_anchor> <current_issuer_pub> <expected_rotation_head> <native325> <native324> <minority_registry> <expected_minor_head> <frozen_minor_323> <pinned_minority_sha256> <nonce64> <generation_statement> <generation_signature> <native325_challenge> <native325_signature> <native323> <original_cpC> <original_refC> <native322> <native320> <native319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` checks the enrolled current issuer, expected rotation head, byte-exact signed generation statement and genuine Ed25519 signature, then delegates to native SAPPHON-325, which validates its separately signed minority challenge before invoking SAPPHON-324's replay-protected persistent challenge registry.
- Native SAPPHON-315 rejects retired signing keys and old issuer highwater references, native SAPPHON-326 rejects stale issuer generation expected head, and native 324 rejects challenge replay. No historical previous phase is rewritten.

## Adversarial tests
- Synthetic real Ed25519 issuer A enrolls in native SAPPHON-315; a signed challenge binds and consumes generation 1.
- Issuer A and successor B **both** sign the canonical A→B transition; SAPPHON-315 appends a durable rotation row and preserves A as a retired generation.
- Real B-signed generation-2 challenge consumes a fresh minority challenge. Retired A cannot sign a new generation, the original issuer anchor is stale, a pinned expected issuer head is rejected after rotation, an attacker key cannot authenticate the current issuer signature, and historic consumed nonce is never reused.
- Full replacement of the issuer registry, protected-history lookalikes and all caller-held trust pins can produce an internally consistent source-owned alternate history. A genuinely unchanged external anchor would distinguish it, but the test does not provision one.

## Trust boundary
- Dual signing is real cryptographic validation relative to local PEM keys and caller-held expected anchors. Identity independence, external key custody, separately operated challenge issuance and protected off-host highwater are unverified. This qualification has **zero** independently authenticated witnesses.
- SAPPHON-324 remains callable without SAPPHON-326. The issuer-lineage gate is an explicitly routed code path, not universal enforcement of all previous commands. Across 315→325→324 programs, atomic multi-registry transactions and privileged filesystem protection remain unimplemented.
- Historic SAPPHON-319 rows within the regression remain synthetic canonical SHA-256-valid fixtures; genuine Ed25519 is tested on the issuer enrollment rotation and signed challenge only.
- No quorum, winner, admission, settlement or recovery: `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past retains the retired issuer. Present binds every challenge to the current generation. Future requires the issuer registry to outlive a single controller's rewrite power.
