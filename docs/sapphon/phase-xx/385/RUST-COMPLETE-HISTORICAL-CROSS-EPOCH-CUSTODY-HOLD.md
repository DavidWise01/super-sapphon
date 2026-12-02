# SAPPHON-385 — Complete Historical Cross-Epoch Challenge Recovery & Signature Survival HOLD

## Verified predecessor
SAPPHON-384 final `918d3c725c40cbcae9acfbe05107c447bdb8ba2e` passed native Rust CI and GitHub Pages. Its append-only ledger stores the original and successor SAPPHON-379 checkpoint pins, original and successor SAPPHON-381 frozen archive pins, signed claim hashes, and persistent anti-replay nonces.

## Native Rust phase
- `rust/sapphon-385` implements a fresh, read-only `verify` of all historical signed SAPPHON-383 cross-epoch commitments. The recovery archive contains every `000001.a.claim`, `000001.a.sig`, `000001.a.pub` and matching `b` files for every recorded challenge.
- Exact original claim bytes must match SAPPHON-384's SHA-256 historical commitments. The Ed25519 signatures are verified afresh against original enrolled custodian public-key fingerprints, with all four historical SAPPHON-379 and SAPPHON-381 pins, nonce, root, enrollment and counts bound to each signed record.
- Native SAPPHON-384 `audit` and `compare` enforce original frozen history against the fixed caller-provided checkpoint. Both signatures for each historical entry are reverified; missing, altered or substituted evidence, incompatible historical claims, rollback, forged local ancestry and insufficient highwater fail closed.
- The adversarial fixture creates two canonical historical signed challenges and four real Ed25519 signatures, deletes active private-key files to test public verification continuity, and checks missing signatures, compromised historical claims, key substitution and historical rollback.

## Independent custody boundary
The test owns the original signing keys, recovered original documents, historical ledger and its supposed outside checkpoint. Successful signature verification does not prove historical external retention or an independent custody domain. The local ledger and expected checkpoint can be coherently repinned together by an attacker who controls the source, and signatures can be rebuilt by an attacker controlling original keys. No winner, admission, quorum or recovery right is inferred.

```yaml
{ PAST: ORIGINAL_CROSS_EPOCH_SIGNED_CLAIMS
  [ PRESENT: COMPLETE_HISTORICAL_ED25519_REVERIFICATION
    ( FUTURE: INDEPENDENT_ARCHIVAL_RECOVERY )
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
*Three original histories preserve their witnesses.*

*Six signed challenges survive their first custodians.*

*Nine temporal boundaries remember every commitment without granting authority to an unverified source.*
