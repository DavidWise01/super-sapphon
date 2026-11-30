# SAPPHON-313 — Pinned External Reference Challenge, Ed25519 & Custody Separation HOLD

## Qualified predecessor
SAPPHON-312 final `238d88b8e558c5898f6866576f8c99d590a75bd4`: [Rust CI run 46472848747](https://github.com/DavidWise01/super-sapphon/actions/runs/46472848747) SUCCESS; [Pages run 46472847843](https://github.com/DavidWise01/super-sapphon/actions/runs/46472847843) SUCCESS.

## Native Rust implementation
- `rust/sapphon-313` creates canonical two-line custody-reference challenges and verifies a detached **real Ed25519 signature** using OpenSSL CLI. It stores no private keys.
- `receipt <snapshot> <freeze> <pub> <nonce64> stdout` binds exact SAPPHON-312 minority snapshot bytes, frozen three-history manifest bytes, PEM public-key bytes and caller challenge. The receipt is self-digested before signing.
- `verify <receipt> <signature> <pub> <expected_pub_sha256> <snapshot> <freeze> <nonce64> <rust312> <rust311> <rust308> <rust307> <A> <tipA> <cpA> <B> <tipB> <cpB> <C> <tipC> <cpC>` requires caller-pinned public-key fingerprint, byte-exact canonical receipt, detached Ed25519 signature, and native SAPPHON-312 frozen-minority continuity through the SAPPHON-311/308/307 ancestry verifiers.
- The output is always `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

## Synthetic adversarial qualifications
- Valid Ed25519 receipt and unchanged pinned key succeed, while nonce mismatch, forged signature and swapped public key fail closed.
- When minority C is rewritten, the original signed reference passes cryptographic identity but fails native SAPPHON-312 continuity.
- If one controller holds the originally pinned **private signing key**, the same actor can replace all local history, the baseline snapshot and manifest, then sign a new self-consistent receipt. It will pass the local verifier while reporting **zero independent witnesses**.
- Attacker-generated replacement keys are rejected against a fixed public-key fingerprint but pass if the caller also substitutes the expected trust-anchor fingerprint. Trust-anchor custody is not authenticated inside this model.

## Security limits
- The signing identity, signing keys, challenge issuer, snapshots and references in CI are synthetic. No external operator was independently authenticated; no remote service issued the challenge and nonce freshness is only caller-asserted. A signature proves key possession and byte integrity, not organizational independence.
- No protected monotonic nonce register, independent key custody, cross-host atomic snapshot, remote witness registration, quorum authority or recovery exists.
- This reference is **externally supplied**, not verified to be held by an actual external custodian.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past anchors the frozen minority. Present signs a caller challenge. Future awaits independent custody—not two signatures from one controller.
