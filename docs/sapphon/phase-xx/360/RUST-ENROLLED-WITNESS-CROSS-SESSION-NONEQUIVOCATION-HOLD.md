# SAPPHON-360 — Persistent Root-Witness Enrollment, Cross-Session Non-Equivocation & Fixed Historical Highwater HOLD

## Predecessor
SAPPHON-359 final `a8a9fbc5c77462eff6561d86dd0126b9c3989883` — both native Rust CI and GitHub Pages passed on the exact commit. It validates two signed root-registry historical checkpoint claims for one challenge.

## New Rust boundary
- Dependency-free `rust/sapphon-360` implements `init`, `audit`, `append`, `capture` and `compare` over a source-owned canonical SHA-256-linked witness session registry.
- The initial immutable header enrolls the original root, frozen-C digest and **two distinct pinned Ed25519 witness key fingerprints**. They remain fixed across subsequent local sessions.
- Each appended historical observation requires two canonical SAPPHON-359 witness receipts with the same session challenge, historical root-rotation count and checkpoint digest. Native SAPPHON-359 must verify both original Ed25519 signatures and invoke SAPPHON-358 fixed-root-history comparison before mutation.
- Each source-owned row binds the unique challenge, strictly increasing historical rotation highwater, two distinct receipt hashes, historical checkpoint digest, predecessor chain digest and immutable HOLD constitution. Duplicate challenges, stale highwater, conflicting valid signed claims, altered witness identity or signatures and damaged ancestry reject.
- `capture` emits a canonical two-line witness-history checkpoint plus `OUTSIDE_SHA256`; `compare` requires the unchanged original caller-supplied hash and verifies that the pinned history remains an exact prefix of the local log. Later sessions can be appended without rewriting older evidence.

## Qualification boundary
- The CI fixture creates both Ed25519 signing keys in one process, so the signer count is not independent custody. The expected outside pin and root registry are also locally controlled.
- A source controller can roll back the local witness ledger to genesis, or rewrite a complete fork. A fixed outside checkpoint exposes that discrepancy, but **coordinated substitution of ledger and expected outside pin** still produces a self-consistent alternative history.
- `audit` checks the recorded hash chain, not every historical Ed25519 signature afresh. Signature authentication happens during `append`, and the ledger retains receipt digests rather than complete original signed evidence.
- The original SAPPHON-358 registry is source-owned and compact. This phase cannot verify independently protected monotonic counters, cross-host custody, durable enrollment outside the code owner, or independent quorum.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the original root and both enrolled witnesses.*

*Six signed comparisons refuse the contradiction hidden by a repeated challenge.*

*Nine temporal boundaries preserve the pinned past without claiming independent custody.*

```yaml
{ PAST: ROOT_SUCCESSION_FROZEN
  [ PRESENT: PERSISTENT_SIGNED_WITNESS_HISTORY
    ( FUTURE: EXTERNALLY_ENROLLED_MONOTONIC_CUSTODY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
