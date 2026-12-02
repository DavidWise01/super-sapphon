# SAPPHON-387 — Cross-Session Frozen Cross-Epoch Archive Reconciliation HOLD

## Predecessor
SAPPHON-386 `4832e33b28fa74962242a8f11b01776221054863` passed native Rust CI and GitHub Pages. It captures and checks the complete frozen historical cross-epoch signed-claim archive, with SAPPHON-385 fresh Ed25519 verification and caller-held original archive manifest pin.

## Native Rust boundary
- Dependency-free `rust/sapphon-387` verifies two explicitly distinct frozen historical states.
- The earlier SAPPHON-384 ledger must be the exact byte prefix of the successor SAPPHON-384 ledger, and both counts must agree with their own complete signed-claim archives; the later history must strictly extend the original.
- Every original `.claim`, `.sig` and `.pub` byte sequence must survive identically in the successor archived view, not merely be replaced by a newly re-signed document.
- Each view independently invokes SAPPHON-386, which checks original SAPPHON-386 manifest SHA-256 and invokes SAPPHON-385 to verify all historical Ed25519 claims, SAPPHON-384 canonical row ancestry, and the caller-held original historical checkpoint.
- Adversarial cases include missing and altered source files, substituted original public keys, corrupted original manifest, mismatched hashes, shortened or coherently forked histories, inconsistent highwater, and validation after deletion of current private-key files.

## Custody limits
All local fixtures, original and successor ledgers, original checkpoints and externally called expected hash arguments remain under one source-controlled test process. If the controlling operator retains signing keys and can coherently replace both original archives and the original outside commitments, the reconstructed alternative history may satisfy the same verification rules. This does not demonstrate independently governed historical custody, WORM storage, protected monotonic highwater or recovery authorization.

Every affirmative native response contains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD` and `.dlw`.

## Seed poem · 3 / 6 / 9
*Three original archives remember their first commitments.*

*Six authenticated histories preserve their ancestry.*

*Nine temporal boundaries distinguish surviving evidence from independently protected custody.*

```yaml
{ PAST: FROZEN_CROSS_EPOCH_ARCHIVE
  [ PRESENT: CROSS_SESSION_RECONCILIATION
    ( FUTURE: INDEPENDENT_CUSTODY_SURVIVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
