# SAPPHON-380 — Complete Historical Custody Commitment Recovery & Signature Reverification HOLD

## Verified predecessor
SAPPHON-379 final commit `6cc297653f8fef690124a6c8082a2e76fc96f9a6` completed native Rust CI and GitHub Pages. It appends signed custody commitment **hashes** to a local ledger and rejects repeated challenges after process restart, but historical ledger audits cannot reauthenticate prior signatures from their hashes alone.

## New Rust qualification
- `rust/sapphon-380` provides a read-only verifier for a complete source-owned archive of historical `SAPPHON378CUSTODY` claims, detached signatures and original public-key bytes.
- Each archival epoch contains `000001.a.claim`, `000001.a.sig`, `000001.a.pub` and the corresponding `b` files; all are read directly by a fresh process.
- Every original Ed25519 signature is authenticated afresh against the frozen SAPPHON-379 enrollment keys. Receipt bytes must match the immutable-format SHA-256 claim commitments retained in each canonical ledger entry.
- Every historic challenge, original SAPPHON-375 historical pin and SAPPHON-377 archive pin, trust root, enrollment and mandatory HOLD constitution must match its source row. Native SAPPHON-379 `audit` and `compare` enforce the immutable-format append-only chain and caller-retained original historical prefix.
- The adversarial suite creates two historical commitment challenges and four Ed25519 claims, then tests missing historical signatures, tampered canonical receipts, substituted public keys, rollback, coherently rewritten ancestry, wrong original pins and insufficient historical highwater.
- After deletion of the current fixture signing-key files, historical signatures can still be checked from their original receipts and public keys. Key loss is not a demonstration of original key exclusivity.
- Historical signature validity and source-owned persistence do not prove independently administered custody or authorization to recover a historical winner. The expected original checkpoint is still supplied by the same source-controlled test process. Coordinated replacement of historical claims, ledger and original outside pins remains possible to an adversary holding signing keys.
- The archive is locally mutable. File-level readback is not a protected transaction across files or an independent remote retention guarantee.

## Seed poem · 3 / 6 / 9
*Three commitments preserve the first custody.*

*Six authenticated responses remember their original challenges.*

*Nine temporal boundaries refuse to confuse a valid signature with independently retained history.*

```yaml
{ PAST: ORIGINAL_SIGNED_CUSTODY_CLAIMS
  [ PRESENT: COMPLETE_ED25519_REVERIFICATION
    ( FUTURE: INDEPENDENT_HISTORICAL_RETENTION )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
