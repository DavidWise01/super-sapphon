# SAPPHON-377 — Frozen Historical Signed Challenge-Response Archive HOLD

## Inherited phase and corrected dependency
- SAPPHON-375 completed native Rust and Pages success on `a7991b0f52a4252faadf6b6699f9a1801f85ed96`.
- SAPPHON-376's first CI on `feed9278bf806bc1031b145fcb5891b56432ab2a` failed to parse a cast-before-comparison expression in its highwater check; Pages passed. A dedicated corrective commit `9e68a209448af336ff931b1967f262ac12f8dab8` changes that expression to an explicit parenthesized cast. SAPPHON-377 tests SAPPHON-376 as an executable prerequisite rather than silently claiming the failed run passed.

## New Rust archive boundary
- Native dependency-free `rust/sapphon-377` offers `capture` and read-only `verify`.
- Deterministic inventory of **every** `000001.a.response`, `000001.a.sig`, `000001.a.pub` and corresponding `b` evidence, repeated for every historical challenge, records exact file byte lengths and SHA-256. Each canonical line is committed into a frozen archive manifest.
- `capture` emits a canonical manifest, a manifest SHA-256 integrity line, and a printable outside digest. `verify` accepts a separately caller-retained original manifest digest, recalculates the entire manifest against recovered evidence, and rejects missing, altered, substituted or truncated responses, signatures and public keys.
- Native SAPPHON-376 is invoked as a required dependency to reauthenticate all historical Ed25519 signatures against the original SAPPHON-375 nonce-ledger commitments, enrollment and unchanged caller-pinned ledger prefix. An original checkpoint can pin an earlier history prefix while a later verifier must inspect **all** present archived records.
- The fixture tests two challenges and four Ed25519 signatures; missing evidence, altered signatures, key substitution, changed claims, source rollback, a coherent rehashed branch, altered expected archive pin and a controlled replacement of local nonce-ledger pins are rejected.

## Observational custody limits
- Signatures remain re-verifiable after the test deletes present-day private-key files; this does not prove that the signer keys were never copied, compromised or retroactively used elsewhere.
- A fixed original outside pin is only meaningful when retained beyond the attacker. Both the original history checkpoint and archive pin in the fixture are controlled by the same test process. Coordinated rewriting of local history, archive and expected pins by an operator with signing keys remains viable.
- This is an **immutable-format, source-owned archive**, not WORM storage or independent externally administered retention. No historical timestamp from an external trust domain, independently protected highwater, remotely retrieved custody receipt, atomic multi-host snapshot, quorum authority, admission or recovery capability has been demonstrated.
- Every successful response remains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three questions retain their original witnesses.*

*Six signed answers survive the passing of their keys.*

*Nine temporal boundaries preserve the original record without surrendering authority to its present keeper.*

```yaml
{ PAST: SIGNED_RESPONSES_RETAINED
  [ PRESENT: COMPLETE_ARCHIVE_AND_SIGNATURE_REVERIFICATION
    ( FUTURE: INDEPENDENT_ARCHIVAL_SURVIVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
