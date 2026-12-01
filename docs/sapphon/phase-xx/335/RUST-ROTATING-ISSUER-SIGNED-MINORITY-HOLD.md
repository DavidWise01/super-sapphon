# SAPPHON-335 — Issuer-Signed Minority Challenge Admission, Key Rotation & Replay Boundary HOLD

## Verified predecessor
SAPPHON-334 final commit `944e4f8b8ccda774470cccdde58541b6a7e54f0c`; [Rust CI 46559686008](https://github.com/DavidWise01/super-sapphon/actions/runs/46559686008) SUCCESS; [Pages 46559683894](https://github.com/DavidWise01/super-sapphon/actions/runs/46559683894) SUCCESS.

## Native Rust
- New dependency-free `rust/sapphon-335` verifies a genuine Ed25519 issuer-signed generation/challenge envelope against SAPPHON-315's current issuer-key rotation history, and invokes native SAPPHON-334 only if the issuer signature, frozen C reference, and issuer highwater are valid.
- `prepare <rust315> <issuer_registry> <issuer_current_anchor> <issuer_public_key> <frozen_minority333> <expected_334_head64> <nonce64> stdout` checks native 315 `authorize` and `audit` and emits canonical two-line SHA-256-self-hashed SAPPHON-335 generation envelope including current issuer generation, current issuer head, exact issuer public key digest, exact issuer current-tip anchor digest, frozen minority C manifest digest, prior SAPPHON-334 challenge ledger head and nonce. Caller signs the exact bytes with an Ed25519 private key using OpenSSL.
- `accept <rust315> <issuer_registry> <issuer_anchor> <issuer_pub> <expected_issuer_head> <rust334> <minority_registry334> <expected_minor_head64> <freeze333> <pinned_freeze_sha256> <nonce64> <envelope335> <ed25519_signature> <rust333> <original_cpC> <original_refC> <rust332> <rust330> <rust329> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` rejects current issuer-head mismatch, wrong frozen minority digest, changed exact envelope, invalid real Ed25519 signature and retired/unenrolled issuer keys before invoking native 334 `observe`. Native 334 itself validates replay uniqueness and expected head, freezes original C against actual SAPPHON-333 ancestry verification and appends the fsync'd SHA-256-linked observation.
- A success `SIGNED_ROTATING_ISSUER_MINOR_CHALLENGE_CONSUMED_HOLD` means the issuer private key authenticated this challenge relative to caller-provided public key and current source-owned 315 registry; it does not mean organizational independence. SAPPHON-334 remains independently callable, so this is a gated route, not universal restriction on all commands.

## End-to-end qualification
- Actual OpenSSL Ed25519 issuer A and successor B keypairs with native SAPPHON-315 signed enrollment and dual-signed A→B rotation.
- Original minority C is frozen in SAPPHON-333, while challenge 1 is signed by enrolled issuer A and consumed through native SAPPHON-335→334.
- A/B receipt archives are coordinately rewritten while original C stays unchanged. Native issuer registry rotates to B using both A and B Ed25519 signatures, then consumes signed challenge 2.
- Distinct invalid signer, unregistered key, retired A, stale issuer anchor, stale issuer generation head, frozen C digest replacement, expected SAPPHON-334 highwater mismatch and challenge replay all fail closed. Existing SAPPHON-334 regression also validates original C being rewritten and detached highwater rollback.
- A hostile controller can replace the whole locally controlled issuer registry, original frozen C, all three signed-receipt histories, SAPPHON-334 history and all caller-retained pins to create internally consistent but **non-authoritative** signed observations. No outside custodian is claimed.
- The historical SAPPHON-329 signed-challenge rows in this regression remain synthetic SHA-256-valid structural fixtures. The new **issuer generation envelopes and key rotation signatures** have genuinely tested Ed25519 authenticity, not historical independent custody.

## Security boundary
- Issuer private-key possession and two signatures on a rotation do not establish independent organizations or custody domains. Keys, source-owned registries and expected references are within locally mutable test control.
- Cross-registry verification is not atomic: SAPPHON-315 and 334 use separate advisory locks and subprocess readbacks. Native 335 does not globally disable direct use of SAPPHON-334 or earlier commands.
- Every result retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past retains the original signed minority. Present asks a currently enrolled issuer to sign each challenge. Future refuses admission until an independently protected custodian authenticates that history.
