# SAPPHON-386 — Frozen Complete Cross-Epoch Challenge Archive & Historical Custody Manifest HOLD

## Verified predecessor
SAPPHON-385 final commit `035b2958cd26329750b3525b7ca9d0280164ab30` passed native Rust CI and GitHub Pages. Its read-only Rust verifier authenticates every stored cross-epoch SAPPHON-383 Ed25519 custody claim against the SAPPHON-384 persistent nonce ledger and original frozen registry checkpoint.

## Implementation
- New native Rust `rust/sapphon-386`: `capture` builds a deterministic canonical manifest over every `000001.a.claim`, `000001.a.sig`, `000001.a.pub` and their counterpart `b` files for all recorded historical cross-epoch challenges.
- Each exact file size and SHA-256 is included. The manifest ends with its own source-controlled SHA-256 integrity line and a separately printable expected outside digest.
- Read-only `verify` checks the exact current archive against the frozen original supplied manifest and original outside digest. Only then does it invoke SAPPHON-385 to authenticate each historical signed claim and SAPPHON-384's frozen ledger prefix, with all original/successor SAPPHON-379 ledger pins and SAPPHON-381 archived commitment pins.
- Tests create two historical challenges with four real Ed25519 signatures, then reject missing or edited signed claims, altered Ed25519 signatures, substituted keys, altered manifests, replaced expected pins, truncated ledger, coherent SHA-256 fork, and original signature recovery following private-key-file loss.
- The adversarial outcome is a conditional demonstration of history continuity, not evidence of an independently protected immutable original historical manifest.

## Limits
Original enrollment, original expected outside hash, original custody archive and original two signing keys originate from a single local fixture. A coordinated actor holding original signing keys and control over every expected outside commitment can construct another internally consistent signed history. Neither independent custody, protected monotonic highwater, external timestamp nor remote independently retained WORM receipt has been evidenced. No quorum authority, admission, historical winner or recovery right is granted.

## Seed poem · 3 / 6 / 9
*Three historical commitments preserve their beginning.*

*Six signed witnesses survive successive epochs.*

*Nine temporal boundaries protect original evidence without mistaking its keeper for independent authority.*

```yaml
{ PAST: COMPLETE_SIGNED_CHALLENGES
  [ PRESENT: FROZEN_HISTORICAL_MANIFEST
    ( FUTURE: INDEPENDENT_EXTERNAL_RETENTION )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
