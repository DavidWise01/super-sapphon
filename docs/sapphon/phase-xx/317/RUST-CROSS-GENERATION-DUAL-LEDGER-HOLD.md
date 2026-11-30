# SAPPHON-317 — Cross-Generation Dual-Ledger Highwater, Ancestry Rewriting & Source-Owned Custody HOLD

## Qualified predecessor
SAPPHON-316 final commit `00736fc149fdfb585d6c136d683b254fbca53726`. [Final Rust CI 46497972267](https://github.com/DavidWise01/super-sapphon/actions/runs/46497972267) SUCCESS; [Pages deployment 46497970768](https://github.com/DavidWise01/super-sapphon/actions/runs/46497970768) SUCCESS.

## Implementation
- Native Rust `rust/sapphon-317` verifies two histories jointly: the source-owned SAPPHON-315 enrollment-rotation sequence and SAPPHON-316 signed generation challenges. No prior frozen release is modified.
- `capture <rust315> <rotation_registry> <rotation_tip_anchor> <rust316> <challenge_registry> <challenge_tip_anchor> <challenge64> stdout`: calls native 315/316 `audit` and `readback`, then emits an exact canonical two-line self-hashed record of both ledger row counts, previous heads, byte-level SHA-256 historical prefixes and caller challenge.
- `verify <frozen_checkpoint> <rust315> <rotation_registry> <rotation_tip_anchor> <rust316> <challenge_registry> <challenge_tip_anchor> <challenge64>`: reaudits both ledgers, requires current exact tip references, rejects any missing pinned historical prefix row, altered SHA-256 ancestor or mismatched caller challenge. Legitimate append-only extensions retain both pinned ancestry digests.
- Regression uses real OpenSSL Ed25519 signatures during SAPPHON-315 dual-signed A→B→C key rotations and SAPPHON-316 generation-bound challenge consumption. Tests exact checkpoints, multiple extensions, nonce mismatch, independent rollback of each ledger, and replacement of both registries by an attacker-controlled signing key.
- Original caller-retained freeze detects both-ledger replacement. If the attacker replaces both logs **and the caller-held freeze**, the new local state passes structural verification; that case never grants independent custody or recovery.
- Records only `EXACT_DUAL_HIGHWATER_HOLD` and `DUAL_APPEND_ONLY_EXTENSION_HOLD`, never a winner or custody election.

## Trust boundary
- All tests are synthetic with source-owned keys and references. Independent signing custody, remote challenge issuance, outside protected highwater, hardware monotonicity and atomic multi-process observations remain unverified.
- This is a read-only structural historical-prefix verifier; signatures are validated during native 315/316 test generation and are not reauthenticated in every historical 317 row.
- The local current-tip readback and history read occur in separate processes. A privileged rollback-and-restore can still evade observation, and a controller who can rewrite the external reference can manufacture an apparently consistent history.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past pins both ledgers. Present compares descendants against preserved reference bytes. Future refuses to confuse a source-owned replay with independent custody.
