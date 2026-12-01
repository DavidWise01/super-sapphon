# SAPPHON-366 — Signed Witness-History Finality & Coordinated Repinning HOLD

## Verified predecessor
SAPPHON-365 final SHA `19a48dfb73872abd6fe0e8d597fbefe1e940b1cd`: native Rust CI and GitHub Pages succeeded. Its local SHA-256 chain records two signed revocation checkpoint comparisons per session. It preserves a fixed historical prefix only when the caller's outside pin is unchanged.

## New Rust verification
- A dependency-free `rust/sapphon-366` binary validates two distinct Ed25519 signatures on **canonical historical finality claims**. Each claim binds signing-key fingerprint, fresh comparison challenge, complete source-owned historical highwater (sessions and revocations), SHA-256 of the exact SAPPHON-365 checkpoint, original revocation root, enrollment digest and both immutable witness identity pins.
- `verify` requires matching signed history, a supplied original checkpoint pin, expected challenge and minimum session count, then invokes SAPPHON-365 `compare` to prove the pinned record is an exact historical prefix of the local witness-session chain.
- `compare` detects fully signed contradictory histories; it does not select a winner, authorize quorum or mutate custody.
- Substituted signing keys, missing signing evidence, changed source bytes, incompatible enrollments, stale session receipts, altered checkpoint, rollback below a frozen highwater and coherent alternate source branches fail closed.

## Adversarial verification and limitations
- GitHub Actions fixtures create two genuine OpenSSL Ed25519 signing keys and exercise signed agreement, conflicting valid signed claims, invalid/missing keys, stale highwater, altered original enrollment, local rollback and coherent fork rejection.
- The suite deliberately demonstrates **coordinated-repinning non-detection**: when the same test process controls the full local history, both signing keys, the checkpoint and caller-provided expected pin, it can produce an alternate internally valid signed world. The qualification is not a proof of an independently retained checkpoint.
- The binary reads local files and invokes local executable SAPPHON-365; it does not perform an external service fetch, independently authenticate custodian organizations, prove durable remote retention, nor revalidate every historical Ed25519 signature stored only by digest in SAPPHON-365.
- Source-owned execution, caller-controlled pins, and non-atomic cross-file reads remain explicit constraints. `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the original revocation.*

*Six signed comparisons confront competing historical witnesses.*

*Nine temporal boundaries preserve HOLD until an independently retained past survives the source.*

```yaml
{ PAST: ORIGINAL_REVOCATION_PINNED
  [ PRESENT: DUAL_SIGNED_FINALITY_CLAIMS
    ( FUTURE: EXTERNALLY_CUSTODIED_HISTORICAL_PIN )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
