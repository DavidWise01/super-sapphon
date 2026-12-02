# SAPPHON-383 — Cross-Epoch Signed Custodian Commitments & Historical Fork Challenge HOLD

## Prerequisite
SAPPHON-382 commit `19ab3ab3a0b5185a867f4c5a467913d110aac325`: native Rust CI and GitHub Pages PASS on identical final source. It verified the exact original challenge-ledger prefix and all original archived Ed25519 claim, signature and public-key bytes survive unchanged into a successor historical archive.

## New Rust boundary
- Native dependency-free Rust `rust/sapphon-383` checks two canonical SAPPHON383CUSTODY claims, signed with two distinct original Ed25519 custodial key identities.
- Both claims bind the **same caller-specified fresh challenge**, original and successor **SAPPHON-379 checkpoint pins**, original and successor **SAPPHON-381 archive pins**, original root and SAPPHON-367 enrollment and original/successor historical challenge counts.
- The verifier rejects missing signatures, substituted public keys, unrecognized custodians, conflicting original or successor claims, stale challenge claims, a duplicated signer, malformed or privileged canonical claims and changed original expected commitments.
- Only after both signed claims reauthenticate and agree does it invoke native SAPPHON-382. The predecessor still validates historical full-chain prefix continuity, exact preserved original signed bytes, both frozen archive manifests and all historic Ed25519 signatures.
- The canonical response cannot state admission or recovery. All affirmative results contain `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Adversarial evidence and limitations
- GitHub Actions creates and controls both signing-key pairs, both historical snapshots, both expected "outside" pins, and all challenge responses. Multiple keys are not independent administration.
- Adversarial tests include signed contradiction, substituted key, missing custodian signature, malformed claim, stale challenge, historical archive replacement, coherent fork, incorrect counts, and historical re-verification after deletion of private signing-key files.
- Replacing both original/successor archives, both ledger checkpoints and all four expected pins, then re-signing fresh claims under retained original custodian keys, can construct a coherent alternative history. This stage does **not** prevent that coordinated replacement without an independently retained original commitment.
- No external custody receipt has been obtained. Local file reads are not an atomic multi-host transaction, a protected timestamp, independent trusted custody, or a recovery quorum.

## Seed poem · 3 / 6 / 9
*Three original witnesses preserve the first inheritance.*

*Six signed commitments confront competing histories.*

*Nine temporal boundaries protect continuity without mistaking agreement for independence.*

```yaml
{ PAST: FROZEN_ORIGINAL_ARCHIVE
  [ PRESENT: SIGNED_CROSS_EPOCH_RECONCILIATION
    ( FUTURE: INDEPENDENT_CUSTODIAN_COMMITMENT )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
