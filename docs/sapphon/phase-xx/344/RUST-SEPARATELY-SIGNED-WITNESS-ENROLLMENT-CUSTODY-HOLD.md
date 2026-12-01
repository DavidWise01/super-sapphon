# SAPPHON-344 — Separately Signed Witness Enrollment & Custody Role Separation HOLD

## Predecessor
SAPPHON-343 final `cc5a4d7dbc4a5704ecd8c902880a027d56478ee7`, native Rust and Pages Actions SUCCESS. That phase verified Ed25519 highwater claims under a caller-pinned key but made no independently authenticated witness enrollment claim.

## Native Rust boundary
- Dependency-free `rust/sapphon-344` CLI verifies a canonically encoded, authority-signed witness enrollment and a separately witness-signed SAPPHON-343 highwater claim.
- Two different *public keys* are mandatory: enrollment authority and witness. Both are verified using native OpenSSL Ed25519 with their **caller-provided** SHA-256 pins. The enrollment binds the witness key digest, SAPPHON-340 frozen-C manifest SHA-256, expected challenge, fixed epoch, witness-only role and immutable DENY/HOLD constitution.
- The witness's signed claim must match enrollment's expected challenge, epoch, frozen-C SHA-256, key digest and HOLD fields. Substitution of a witness key, a modified challenge, alternate signing private key, altered signed claim or mismatched trust-role digest fails.
- This verifier does not upgrade any existing witness count, commit to an external custodian, enroll public keys in a real independent registry, contact a trust authority, or grant admission, winner, quorum or recovery. An operator controlling both distinct private keys can still fabricate a coherent enrollment and claim.
- SAPPHON-343's native highwater-to-registry verification remains a separate prerequisite; SAPPHON-344's role proof does not substitute for rechecking historical highwater.

## Qualification
Native Rust tests, native OpenSSL Ed25519 fixture with two distinct generated keys, signature and challenge tampering, wrong role keys and alternate private signer. Test keys are co-located in CI: **identity differentiation is demonstrated, independent custody is not**.

## Seed poem · 3 / 6 / 9
*Three histories preserve their minority without surrendering the original.*

*Six signed comparisons distinguish identities without inventing independence.*

*Nine temporal boundaries protect the HOLD until custody has an outside witness.*

```yaml
{ PAST: SIGNED_C_HIGHWATER
  [ PRESENT: DISTINCT_ROLE_ENROLLMENT
    ( FUTURE: EXTERNAL_CUSTODIAN_PROVENANCE )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
