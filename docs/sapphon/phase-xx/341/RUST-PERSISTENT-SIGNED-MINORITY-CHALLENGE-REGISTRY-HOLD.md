# SAPPHON-341 — Persistent Signed-Minority Challenge Consumption & Cross-Session Replay HOLD

## Predecessor
SAPPHON-340 final commit `088a1168cbdaa08ccde43b286868506d8f06191d` qualified original frozen C survival; its frozen C reference remains the comparison anchor.

## Rust boundary
- Dependency-free `rust/sapphon-341` CLI: `init <registry> <freeze340>`, `audit <registry> <freeze340>`, and `assess-consume <registry> <fresh_nonce64> <rust340> <freeze340> <original_cpC> <original_refC> <rust339> <rust338> <rust337> <cpA> <pinA> <dirA> <tipA> <cpB> <pinB> <dirB> <tipB> <cpC> <pinC> <dirC> <tipC>`.
- Registry header binds the original SAPPHON-340 manifest hash; an append-only sequence holds each consumed caller-supplied challenge, previous record digest, frozen manifest digest, fixed HOLD fields and SHA-256 digest.
- Under an exclusive create-new sibling lock, a second invocation rejects consumed challenges, invalid ancestry, sequence discontinuities, corrupted or truncated records, mismatched frozen manifest and a lock collision. A failed native SAPPHON-340 assessment cannot consume a challenge. Durable append uses file sync before reporting success.
- Registry initialization refuses overwrite, audits do not mutate history, and all successful outputs preserve DENY/HOLD. Records are source-owned, not independent custody.

## Qualification limitations
- Local filesystem hashes cannot prevent whole-registry rollback, deletion/reinitialization, coordinated replacement of manifest and registry, process-kill lock stranding, unsafe shared filesystem lock semantics, or an adversary with write control. The highwater is **locally checked, not independently protected**.
- A newly caller-supplied challenge is not cryptographically attested by SAPPHON-340; the CLI pairs it with a successful native assessment and logs the pairing, but does not prove challenge issuance provenance. Further authorization must not rely on this.
- Append-and-sync is not a cross-process transaction against adversarial writers, and failure during append can leave an unrecoverable truncated record. This is deliberately fail-closed, not auto-repaired.
- Rust native qualification and deploy status must be read from GitHub Actions; written source alone is not PASS.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the minority's first challenge.*

*Six comparisons refuse to consume an earlier answer twice.*

*Nine temporal boundaries retain the HOLD until independent custody can attest the highwater.*

```yaml
{ PAST: SIGNED_MINORITY_C_FROZEN
  [ PRESENT: CHALLENGE_REGISTRY_APPENDED
    ( FUTURE: EXTERNAL_HIGHWATER_REQUIRED )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
