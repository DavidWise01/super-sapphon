# SAPPHON-376 — Full Historical Signed Challenge Recovery and Custodian Key Compromise HOLD

## Predecessor
SAPPHON-375 final `a7991b0f52a4252faadf6b6699f9a1801f85ed96`: native Rust CI and GitHub Pages passed. Its source-owned persistent ledger rejects replayed challenges but historically records only receipt hashes, not complete signed response evidence.

## Native read-only Rust qualification
- Dependency-free `rust/sapphon-376`: read-only `verify` subcommand with original SAPPHON-375 ledger, its frozen prefix checkpoint, fixed caller-retained outside SHA-256, original trust root, original enrollment and both custodian public-key pins, native SAPPHON-375 verifier, complete historical response archive and minimum retained challenge count.
- Source-owned archive names are canonical: `000001.a.response`, `000001.a.sig`, `000001.a.pub`, with matching `b` files and later challenge indices.
- Each archived response must exactly match its SAPPHON-375 SHA-256 commitment. Every Ed25519 signature is verified afresh against the **original frozen custodian public key fingerprint**, and every signed nonce, historical archive digest, original root/enrollment and anchor digest must match the corresponding recorded challenge.
- Native SAPPHON-375 `audit` validates complete local SHA-256 history, while `compare` checks the unchanged original outside historical prefix.
- The test proves that signatures can still be verified from retained receipts and original public keys after current test-owned private keys are deleted. This demonstrates **verification continuity**, not proof that the custodian was independently operated or its secret key was never copied.

## Adversarial qualification
- Two historical challenge entries and four genuine Ed25519 responses; mutation, missing original signature, substituted public key, malformed canonical receipts, truncated source ledger, stale historical minimum, rollback, and coherently rehashed historical forks are rejected.
- A rewrite of the ledger and expected outside SHA-256 alone cannot produce a matching signed archive. But an attacker who controls all original signing keys, receipt bytes and historical pins may produce an alternate coherent signed past. External immutable retention remains unverified.
- Old historical signed responses are preserved in **local fixture files**, not remotely retained evidence. A local reconstructed archive cannot prove external custody, protected time of issuance, independent organization, nonce freshness at origination, or signed timestamp from another trust domain.
- Local archive reads are not atomic distributed snapshots; no admission, historical-winner selection, independently demonstrated quorum or recovery authority is granted.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three questions preserve their original witnesses.*

*Six signed answers remain accountable to time.*

*Nine temporal boundaries refuse to forget a consumed challenge.*

```yaml
{ PAST: ORIGINAL_CUSTODY_RESPONSES_RETAINED
  [ PRESENT: ALL_ED25519_CHALLENGES_REVERIFIED
    ( FUTURE: INDEPENDENT_EXTERNAL_RESPONSE_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
