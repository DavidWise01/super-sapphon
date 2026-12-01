# SAPPHON-361 — Signed Custody Highwater & Cross-Session Witness Reconciliation HOLD

## Predecessor
SAPPHON-360 commit `0e27e118760c2b5fe097848bcf32f4cd8eed8752`. Native Rust CI and GitHub Pages both succeeded on the exact commit. That phase provides a source-owned, SHA-256-linked cross-session witness log with native SAPPHON-359 signature checks during append.

## Rust qualification
- New dependency-free native `rust/sapphon-361` verifies **two Ed25519-signed historical custody receipts** against pinned public-key SHA-256 digests, an expected challenge, a minimum highwater, the original enrolled SAPPHON-360 witness identities and a caller-provided fixed outside digest.
- Each receipt signs its purported custodian identity, session count, rotation highwater, SAPPHON-360 checkpoint SHA-256, witness enrollment fingerprints and immutable HOLD constitution.
- `verify` refuses a missing custodian file or signature, substituted signing key, repeated signing identity, unexpected challenge, stale highwater, contradictory validly signed history, incomplete or modified original checkpoint, or an invalid historical prefix in native SAPPHON-360.
- `compare` detects signed claims that disagree about a checkpoint or session index within the same witness/challenge context; it never selects a winner or authorizes recovery.
- CI includes two genuine Ed25519 signers and tests both a valid local full rollback and an internally consistent fork against an original fixed checkpoint.

## Explicit trust limitation
- This phase verifies **local-file signatures** and conditional historical pin comparison; there is no actual network fetch, authenticated custodian service, separately administered signing hardware, independent receipt retention, independent enrollment or protected monotonic counter.
- Both custodian keys and expected digests are produced by the same CI test process. An attacker who can replace the local witness log, both receipts and the expected outside pin can construct a different self-consistent history. The tests demonstrate this rather than call it independently protected custody.
- The compact SAPPHON-360 log preserves hashes of original signed receipts, not the original signed bytes; `audit` does not re-run all historic signatures.
- No quorum, recovery or admission is granted: `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the witnesses' original enrollment.*

*Six signed comparisons confront the custody receipt that contradicts its past.*

*Nine temporal boundaries retain HOLD until the outside history survives beyond its creator.*

```yaml
{ PAST: DUAL_WITNESS_HISTORY_FROZEN
  [ PRESENT: SIGNED_HIGHWATER_RECEIPTS
    ( FUTURE: INDEPENDENTLY_RETAINED_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
