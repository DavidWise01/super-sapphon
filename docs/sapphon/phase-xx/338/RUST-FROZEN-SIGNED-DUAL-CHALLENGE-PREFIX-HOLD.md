# SAPPHON-338 — Frozen Issuer-Signed Challenge History, Receipt Exchange & Coordinated Historical Re-Signing HOLD

## Verified predecessor
SAPPHON-337 final commit `af2e3d92ec808f0ac9a9ff283732391d1acc3d3d`; [Rust CI 46568601836](https://github.com/DavidWise01/super-sapphon/actions/runs/46568601836) SUCCESS; [Pages 46568600082](https://github.com/DavidWise01/super-sapphon/actions/runs/46568600082) SUCCESS.

## Rust interface
- `rust/sapphon-338` captures an immutable-looking *caller-retained* SHA-256 checkpoint of the original SAPPHON-337 signed dual-historical challenge ledger, including the exact original receipt prefix, original dual SAPPHON-336 checkpoint fingerprint, original consumed nonce and historical signed ledger head.
- `capture <rust337> <signed_registry337> <current_tip337> <session_nonce64> stdout` validates native 337 `audit` and `readback`, and produces a canonical two-line SHA-256-self-hashed historical prefix checkpoint with mandatory HOLD fields.
- `verify <checkpoint338> <rust337> <signed_registry337> <current_tip337> <session_nonce64>` verifies canonical checkpoint seal and mandatory security fields, native 337 `audit` and `readback`, exact original receipt bytes, frozen row count, unchanged first dual-history fingerprint and session nonce. The result distinguishes `EXACT_SIGNED_CHALLENGE_HISTORY_HOLD` from `APPEND_ONLY_SIGNED_CHALLENGE_EXTENSION_HOLD`.
- Legitimate SAPPHON-337 Ed25519-signed challenges across a real native SAPPHON-315 A→B issuer-key rotation preserve the exact original receipt prefix, while rollback, stale current-tip anchors, rehashed source-owned history and mismatched original frozen checkpoint fail closed.

## Adversarial qualification
- The test extends native SAPPHON-337's actual signature and key-rotation qualification with first- and second-challenge historical freezes, exact and append-only readbacks, replay rejection, controlled rollback to one signed receipt against a two-receipt freeze, forged historical issuer fingerprint with a self-consistently rehashed SHA-256 ledger, and local replacement of all historical source-owned references.
- A controller who replaces the source-owned issuer registry, signed-minority ledger, signed-dual-challenge history, *and* original locally retained checkpoint can fabricate an internally consistent view. Comparison against an **unchanged** original frozen historical prefix detects divergence; replacing both data and original reference cannot be detected by source-owned hashes alone.
- Actual SAPPHON-337 Ed25519 challenge signatures and SAPPHON-315 rotation signatures are verified in the end-to-end workflow. SAPPHON-338's historical read-only audit does **not** re-verify individual old signatures; its provenance is bounded to the original SAPPHON-337 SHA-256-linked ledger. Synthetic SAPPHON-329 historical rows are structural fixtures, not independent external signatures.

## Verification boundary
- All checkpoints and retained anchors belong to the caller's local custody, not a remote protected custodian. SAPPHON-338 is a read-only comparison, not an atomic multi-registry transaction or universal admission gate.
- Independent organizational issuer identification, external immutable highwater, protected hardware monotonic memory, quorum, winner, admission, recovery and independent witnesses remain unverified.
- Every positive result retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past seals each signed challenge. Present permits inherited successors without rewriting history. Future requires independently protected evidence before recovery.
