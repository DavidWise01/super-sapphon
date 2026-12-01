# SAPPHON-343 — Signed Highwater Custody Claims & Pairwise Non-Equivocation HOLD

## Predecessor
SAPPHON-342 final `b790a210e6ec116c90b8d302a73892e01bc7410c`; both native Rust and GitHub Pages deployment workflows succeeded on that exact commit. The previous bound compared locally retained history against a caller-supplied outside SHA-256 pin but did not authenticate its origin.

## Native Rust implementation
- New dependency-free executable `rust/sapphon-343` uses the native OpenSSL Ed25519 verifier to qualify a signed, canonical highwater claim against a **caller-pinned public key**. It verifies the actual signature, exact public-key PEM bytes against supplied SHA-256, issuer/key identity, caller-expected session challenge, canonical epoch and highwater, HOLD fields and unchanged source bytes.
- `verify <registry341> <receipt342> <signed_claim343> <signature> <public_key_pem> <expected_pubkey_sha256> <rust342> <expected_challenge64>` binds the signed claim to the exact SAPPHON-342 receipt and invokes the original native SAPPHON-342 historical-prefix verifier on the SAPPHON-341 registry.
- `compare <claimA> <sigA> <claimB> <sigB> <public_key_pem> <expected_pubkey_sha256>` validates both Ed25519 signatures and rejects a pair of claims by the same pinned issuer with identical challenge, epoch and freeze but different highwater/head. Equal claims pass comparison only under HOLD. Different contexts are not treated as comparable.
- Native CI includes real, temporary Ed25519 key generation, signatures, valid comparison, corrupt signatures, wrong expected challenge, wrong public key pin, alternate key, signed contradictory historical heads, and claim/receipt mismatch.

## Explicit trust boundary
- The qualification's private key is created and held **inside the same CI fixture**. A cryptographically valid signature proves possession of that private key, *not* that the signer is independent.
- The expected public-key digest is caller-supplied and has not been authenticated by a separate institution, independent witness, hardware custody, or external anchored log.
- Two conflicting signed claims can be detected if they are jointly presented to the verifier. No globally complete receipt discovery, protected distributed snapshot, revocation, independent key enrollment, quorum, or protected clock is implemented.
- Successful verification or pairwise comparison **never authorizes recovery**. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve their minority's beginning.*

*Six comparisons refuse to let the same witness sign contradictory ancestry unseen.*

*Nine temporal seals remain HOLD until an independent hand retains and authenticates the record.*

```yaml
{ PAST: FROZEN_C_HIGHWATER
  [ PRESENT: SIGNED_CHALLENGE_CLAIM
    ( FUTURE: INDEPENDENT_WITNESS_ENROLLMENT )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
