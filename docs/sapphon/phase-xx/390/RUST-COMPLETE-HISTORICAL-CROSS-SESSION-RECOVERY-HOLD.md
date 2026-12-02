# SAPPHON-390 — Complete Historical Cross-Session Challenge Recovery & Signature Reverification HOLD

## Verified predecessor
SAPPHON-389 final `a77dc0d74992a5457e4e6b90aab4ba7e13ff413f`: native Rust CI PASS and GitHub Pages PASS. Its append-only registry retains authenticated SAPPHON-388 cross-session challenge hashes, both original SAPPHON-384 frozen checkpoint pins, both SAPPHON-386 archive manifest pins, and original enrolled custodian identities. Original signed evidence was not reauthenticated from persistent bytes during an ordinary ledger-only audit.

## Native Rust extension
- `rust/sapphon-390` is a fresh read-only historical recovery verifier. It reads every `000001.a.claim`, `000001.a.sig`, `000001.a.pub` and matching `b` file from source-owned recovery storage.
- Each original SAPPHON388CUSTODY claim must match its corresponding canonical original SAPPHON-389 ledger row SHA-256 digest, challenge, four original history/archive pins, root, enrollment, original/successor count and required HOLD constitution.
- Each original Ed25519 signature is independently reverified with `openssl pkeyutl -verify` against its originally enrolled and hash-pinned public-key bytes. Missing, altered, mismatched, swapped, substituted or malformed evidence fails closed.
- Native SAPPHON-389 `audit` checks the complete append-only SHA-256 ancestry and replay uniqueness. Native SAPPHON-389 `compare` checks a caller-held frozen original highwater against a successor ledger and rejects a competing SHA-256 history or rollback while the original checkpoint remains unchanged.
- GitHub Actions runs dependency-free Rust regression and adversarial fixtures exercising two historical signed challenges, four Ed25519 signatures, missing/corrupted historic signatures, public-key substitution, swapped original receipts, privileged-claim alteration, rollback, a rehashed fork and verification after deletion of signing private-key files.

## Boundary
Historical Ed25519 validity is not proof of independently retained custody. The fixture controls both original signing key pairs, original archive bytes, local nonce ledger, and caller-supplied historical checkpoint. Coordinated replacement of all expected original pins and all source-owned evidence remains outside this conditional guarantee. No off-host protected checkpoint, WORM retention, sovereign independent custodian, external timestamp, admission, winner, quorum or recovery authorization is demonstrated.

## Seed poem · 3 / 6 / 9
*Three original commitments retain their signatures.*

*Six historical challenges preserve their authenticated ancestry.*

*Nine temporal boundaries remember every witness without surrendering authority to its keeper.*

```yaml
{ PAST: ORIGINAL_CROSS_SESSION_CLAIMS
  [ PRESENT: FULL_ED25519_REVERIFICATION
    ( FUTURE: INDEPENDENT_CUSTODY_RECOVERY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
