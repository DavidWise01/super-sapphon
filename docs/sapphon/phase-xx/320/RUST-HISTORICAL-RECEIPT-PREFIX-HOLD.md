# SAPPHON-320 — Historical Receipt Prefix, Challenge-Highwater Continuity & Coordinated Archive Rewrite HOLD

## Qualified predecessor
SAPPHON-319 final `2758b942ceda6a1b96ab245ac589130cb6f86361`. [Native Rust CI 46502453148](https://github.com/DavidWise01/super-sapphon/actions/runs/46502453148) SUCCESS and [GitHub Pages 46502451942](https://github.com/DavidWise01/super-sapphon/actions/runs/46502451942) SUCCESS.

## Native Rust
- `rust/sapphon-320` implements canonical, self-hashed caller-retained historical prefix checkpoints of SAPPHON-319 paired signed-receipt ledgers.
- `capture <rust319> <receipt_registry> <current_tip319> <session_nonce64> stdout` runs native 319 `audit` and `readback`, reads exact historical ledger bytes, and seals row count, last SHA-256 chain head, exact prefix SHA-256, the final observed receipt challenge and a separately caller-supplied session challenge in a two-line source-owned checkpoint.
- `verify <checkpoint320> <rust319> <receipt_registry> <current_tip319> <session_nonce64>` validates the checkpoint's canonical self-hash and mandatory HOLD fields, native 319 current tip, and byte-exact prefix of all previously frozen historical records. Outputs `EXACT_FROZEN_RECEIPT_HIGHWATER_HOLD` or `APPEND_ONLY_RECEIPT_EXTENSION_HOLD`.
- Historical rollback, conflicting prior receipt data, conflicting historical challenge, altered checkpoint, stale detached current tip and malformed SHA-256 ledger are rejected. The checkpoint's session nonce must be exactly the supplied caller nonce.
- Regression uses synthetic canonical SHA-256-valid **structural** SAPPHON-319 rows to isolate prefix and highwater logic. Fresh Ed25519 signature validation is NOT rerun for every synthetic row; the SAPPHON-318/319 predecessor regression separately tested signed paired receipts.
- The test deliberately replaces all historical rows and generates a new self-consistent local checkpoint and detached anchor. The replacement passes local verification but remains non-authoritative, demonstrating why independently held, immutable outside reference evidence is still required.

## Limits
- The caller-retained checkpoint has no independently authenticated signer, issuer, timestamp or protected monotonic highwater. A controller capable of rewriting both archive and all caller-held pins can manufacture matching source-owned evidence.
- Linux file reads and native 319 separate process audits are not a distributed atomic snapshot, and source-owned SHA-256 hashes do not prove remote control or physically immutable data.
- Zero independent witnesses; no quorum, winner, admission, quarantine release, settlement or recovery authorization.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past remembers each receipt's exact prefix. Present accepts only authenticated-to-the-current-source ancestry. Future must obtain genuinely independent custody.
