# SAPPHON-392 — Cross-Session Frozen Archive Succession & Original Evidence Survival HOLD

## Predecessor
SAPPHON-391 final commit `deea46a723ca392b27a81d0d9427bd0c4b4cb445` passed native Rust CI and GitHub Pages. That phase checks a deterministic original manifest over every SAPPHON-388 signed custody claim, detached Ed25519 signature and enrolled public key, then invokes SAPPHON-390 to re-verify the full historical challenge registry.

## Native Rust boundary
- `rust/sapphon-392` compares two frozen archive states: original and successor. The successor must strictly extend the original SHA-256-linked SAPPHON-389 ledger by preserving the exact original ledger as a byte prefix.
- All six original historical archive bytes per challenge (two signers × claim, signature and original public key) must survive identically; equivalently re-signed substitute evidence is not accepted.
- Each independent verification *execution* invokes SAPPHON-391 against its own frozen complete original manifest and fixed original expected SHA-256, then SAPPHON-390 to reauthenticate all original Ed25519 signatures and SAPPHON-389 ledger ancestry/checkpoint.
- Challenge counts must agree with the complete historic ledger highwater and frozen archive inventories; later count must strictly exceed prior count.
- Adversarial tests use one original signed challenge followed by a successor challenge, with three archived state views' worth of validation and six Ed25519 signature-verification operations. They reject mutated or missing earlier claims, forged signatures, substituted keys, replaced archive manifest or expected pin, truncated and coherently rewritten ledger ancestry, false counts and private-key loss.

## Limits
Both archives, both expected archive SHA-256 pins, both earlier ledger checkpoints, and enrolled signing keys are source-owned in a single test process. A fully coordinated rewrite of *all* purported original hashes and signing evidence remains possible to that source controller. Passing proves continuity *relative to the unchanged original pins*, not independently protected custody. No off-host immutable original proof, quorum, admission, protected highwater, recovery winner or authority is demonstrated.

## Seed poem · 3 / 6 / 9
*Three archives preserve the first signatures.*

*Six historical witnesses survive another succession.*

*Nine temporal boundaries distinguish continuing evidence from independent authority.*

```yaml
{ PAST: FROZEN_ORIGINAL_CUSTODY_ARCHIVE
  [ PRESENT: COMPLETE_CROSS_SESSION_RECONCILIATION
    ( FUTURE: INDEPENDENT_HISTORICAL_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
