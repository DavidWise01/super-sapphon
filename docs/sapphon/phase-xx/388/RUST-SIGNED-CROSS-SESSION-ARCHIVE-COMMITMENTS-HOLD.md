# SAPPHON-388 — Authenticated Cross-Session Custodian Commitments & Historical Fork Confrontation HOLD

## Predecessor
SAPPHON-387 final commit `b85829989517c6eab9e52eb62d52d6893f20e4f0` passed native Rust CI and GitHub Pages. It requires two frozen histories to preserve the original ledger and all historical signed claim, signature, and public-key bytes.

## New native Rust boundary
- `rust/sapphon-388` accepts two canonical Ed25519-signed `SAPPHON388CUSTODY` assertions against the **same** fresh challenge nonce and exact original and successor SAPPHON-384 ledger checkpoint pins and SAPPHON-386 archive manifest pins.
- The claims preserve the originally enrolled custodian key fingerprints, root, SAPPHON-367 enrollment and historical record counts. Invalid signatures, substituted public keys, duplicated signers, conflicting signed assertions, malformed privileged claims, stale nonce, missing evidence or changed expected original pins fail closed.
- After the two signatures agree, native SAPPHON-387 must independently verify both historical snapshots and their byte-preserved original claims and original Ed25519 signatures. A new signed current claim cannot replace any original archived signature.
- GitHub Actions includes Rust regression, dependency-free release build and Python adversarial tests with signed contradictory claims, wrong original pins, signature loss, key substitution, branch rewrites, rollback, and verification following deletion of active private-key files.

## Qualification and limitations
The CI fixture controls both original custodian signing keys, all original and successor historical archives, all claimed 'outside' pins and the signing challenge. Two authentic local signatures do **not** demonstrate two independently managed custody domains. Coordinated source-owned replacement of all archives, expected original pins and signing keys is not prevented. No independent witness, remote WORM archive, protected highwater, quorum, admission, recovery winner or right is established.

```yaml
{ PAST: FROZEN_ORIGINAL_CROSS_SESSION_ARCHIVE
  [ PRESENT: TWO_SIGNED_CUSTODIAN_ASSERTIONS
    ( FUTURE: INDEPENDENT_CUSTODY_PROOF )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```

## Seed poem · 3 / 6 / 9
*Three original records preserve their inheritance.*

*Six signed challenges confront the rewritten past.*

*Nine temporal boundaries distinguish agreement from independent authority.*
