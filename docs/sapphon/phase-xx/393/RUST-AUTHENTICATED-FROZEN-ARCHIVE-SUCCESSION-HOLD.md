# SAPPHON-393 — Authenticated Frozen Archive Succession & Custodian Fork Challenge HOLD

## Verified predecessor
SAPPHON-392 final `7585dca6430484751f1491c2225c14c7b5f8b107` passed native Rust CI and GitHub Pages. The original SAPPHON-389 challenge ledger survives byte-for-byte in the successor, and original SAPPHON-388 claims, Ed25519 signatures and enrolled public keys survive identically across both frozen SAPPHON-391 manifests.

## New Rust verification boundary
- Native dependency-free Rust `rust/sapphon-393` requires two fresh, canonical, independently *keyed* Ed25519 assertions (not independent administrative custodians) with `SAPPHON393CUSTODY` domain separation.
- Every signature binds the exact shared challenge nonce, original/successor SAPPHON-389 ledger checkpoint SHA-256 pins, original/successor SAPPHON-391 signed-evidence archive manifest SHA-256 pins, original trust root, original SAPPHON-367 enrollment and increasing historical challenge counts.
- The original enrolled custodian public keys must match their expected original SHA-256 identities. Cryptographically valid but conflicting claims fail, as do substituted keys, missing signatures, stale nonces, altered assertions, wrong frozen original pins and false counts.
- After verifying two agreeing signatures, native SAPPHON-392 verifies both original and successor archives against their original caller-held pins, original historical ledger byte prefix and exact original archived claim/signature/public-key bytes, reauthenticating every historical Ed25519 signature.
- CI performs native Rust unit regression, dependency-free release builds and adversarial Python cases for original evidence mutation, missing receipts, corrupt signatures, substitutions, contradictory original manifest claims, stale challenges, wrong pins, coherent branch forks, historical rollback, and signature recovery after original signing-key files are removed.

## Evidentiary boundary
The fixture controls all signing keys, both original historical frozen states and both supposed outside SHA-256 pins. Two correctly signed local claims show agreement but do **not** prove independent source administration, external retention, protected highwater, quorum or recovery authority. A coherent source controller may reconstruct original and successor histories and repin all expected outside SHA-256 values. Original custody stays HOLD.

## Seed poem · 3 / 6 / 9
*Three original signatures remember their first inheritance.*

*Six authenticated challenges confront competing histories.*

*Nine temporal boundaries preserve evidence without confusing agreement with independent authority.*

```yaml
{ PAST: FROZEN_ORIGINAL_ARCHIVE
  [ PRESENT: CROSS_SESSION_SUCCESSION
    ( FUTURE: SIGNED_CUSTODIAN_FORK_CHALLENGE )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
