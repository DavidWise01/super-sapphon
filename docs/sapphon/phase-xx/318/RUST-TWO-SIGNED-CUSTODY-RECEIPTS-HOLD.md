# SAPPHON-318 — Two Signed Custody References, Independent-Challenge Claims & Coordinated Re-signing HOLD

## Qualified predecessor
SAPPHON-317 final `d5cdefc45fe38e511ad87d280514e996dc6c8e3b`; [Rust CI 46498668547](https://github.com/DavidWise01/super-sapphon/actions/runs/46498668547) SUCCESS, [Pages 46498664477](https://github.com/DavidWise01/super-sapphon/actions/runs/46498664477) SUCCESS.

## Native Rust implementation
- `rust/sapphon-318` adds two canonical signed custody-receipt claims against a frozen SAPPHON-317 dual-ledger checkpoint. Prior qualified phases are unchanged.
- `receipt <dual_freeze> <public_key> <controller_label> <nonce64> stdout` outputs a canonical two-line SHA-256 self-hashed receipt binding challenge, exact frozen checkpoint bytes, complete PEM public-key bytes, a claimed controller label and immutable HOLD fields. The caller signs the resulting complete file using external OpenSSL Ed25519; private keys are not accessed by SAPPHON-318.
- `compare <rust317> <dual_freeze> <rust315> <rotation_registry> <rotation_tip> <rust316> <challenge_registry> <challenge_tip> <nonce64> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>` first revalidates native SAPPHON-317 dual-ledger ancestry, then checks byte-exact canonical receipts, caller-supplied pinned key digests and two real detached Ed25519 signatures. It checks the frozen checkpoint and underlying dual-ledger ancestry a second time to narrow ordinary races.
- Classification distinguishes `SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD`, `DUPLICATE_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD`, and `TWO_VALID_SOURCE_OWNED_SIGNATURES_UNVERIFIED_HOLD`. All deny admission, winner and recovery.
- The CI adversarial regression creates a real native SAPPHON-315 signing-key enrollment, native SAPPHON-316 signed challenge, native SAPPHON-317 frozen dual-ledger checkpoint, then distinct source-owned Ed25519 custody signatures. It tests nonce mismatch, signature forgery, substituted public key, modified receipt, same key under different names, duplicate controller label and a completely replaced local world.

## External-custody boundary
- Two signatures can both be controlled by the same administrator. Distinct keys or labels are **not independently verified custodians**.
- An original signed receipt cannot validate against a rewritten frozen checkpoint. A controller that can replace both ledgers, the frozen checkpoint, and re-sign with both signing keys can construct a new locally consistent world. Substituting both signing key and caller-controlled trust fingerprint also escapes this local mechanism.
- Reference pinning is an obligation of the caller, not an authenticated remote custodian. All signing keys and references are synthetic CI fixtures. No out-of-band challenge issuance, outside protected monotonic reference, verified organizational key custody, distributed atomic readback, quorum or recovery exists.
- This phase verifies current source-owned native ancestry via SAPPHON-317, not all historical signatures in every archived 315/316 row. Repeating the same controller's evidence does not make it independent.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past signs an exact frozen reference. Present compares two claims without treating them as independent. Future demands authentic external custody.
