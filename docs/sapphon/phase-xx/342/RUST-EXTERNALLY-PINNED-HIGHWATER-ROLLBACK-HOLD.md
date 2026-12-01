# SAPPHON-342 — External Highwater Witnessing & Rollback Evidence HOLD

## Predecessor
SAPPHON-341 final `d8f3835a0792922db704d06c2ae33a04008a4ae5`, native Rust and Pages Actions both SUCCESS. Its source-owned, append-only registry rejects replay and malformed ancestry but cannot distinguish whole-ledger rollback from a genuinely shorter untouched state.

## Rust implementation
- Dependency-free binary `rust/sapphon-342` provides `capture <registry341>` and `verify <registry341> <receipt342> <outside_sha256>`.
- `capture` validates the entire SAPPHON-341 registry chain, creates a canonical highwater receipt binding sequence, last digest, and the original frozen-C SAPPHON-340 manifest SHA-256, and prints the separate receipt digest to be retained outside local controller control.
- `verify` requires a **caller-provided digest** for the original receipt. It checks exact receipt bytes against this digest, validates the receipt body and SHA-256, independently validates the full local SAPPHON-341 history and compares the pinned historical head at its sequence index. A valid append-only extension passes as comparison-only HOLD. Truncation below the pinned sequence, replacement of the pinned prefix, or re-pinning by rewriting only the local receipt is rejected.
- An adversary who replaces the local registry, local receipt **and caller-supplied expected digest** can create a self-consistent replacement. Thus actual independent receipt custody, independent signature authentication, and protected highwater remain **UNVERIFIED**; this phase demonstrates only comparison logic conditional on an authentic fixed external pin.
- The receipt is not an independent signature or independent witness. No external account, service, protected monotonic counter, or quorum was provisioned.
- SAPPHON-342 never changes registry or performs admission, challenge consumption, winner election, or recovery. All successful outputs retain `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD` and `.dlw`.

## Qualification scope
Native Rust tests plus Python subprocess scenarios: exact match, legitimate extension, whole-registry rollback, forged local receipt with unchanged external pin, caller-supplied repinning, independently rewritten but hash-consistent prefix, wrong pin, damaged registry, truncated receipt. Fixtures are local synthetic SHA-256-valid registry rows and do not claim externally authenticated signatures or independent custody.

## Seed poem · 3 / 6 / 9
*Three histories keep their original C boundary.*

*Six comparisons measure what a locally rewritten world conceals.*

*Nine temporal highwaters remain HOLD until an independently authenticated witness retains their ancestry.*

```yaml
{ PAST: FROZEN_MINORITY_C
  [ PRESENT: EXTERNAL_PIN_COMPARISON
    ( FUTURE: AUTHENTICATED_HIGHWATER_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
