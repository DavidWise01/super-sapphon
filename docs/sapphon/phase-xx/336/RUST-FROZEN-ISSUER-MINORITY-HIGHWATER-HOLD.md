# SAPPHON-336 — Historical Issuer Generation & Signed-Minority Highwater Reconciliation HOLD

## Verified predecessor
SAPPHON-335 final source `ccc1445c0fa78a05e051f27952b8315bae4bb78c`. [Rust CI 46565421639](https://github.com/DavidWise01/super-sapphon/actions/runs/46565421639) SUCCESS; [Pages deployment 46565418891](https://github.com/DavidWise01/super-sapphon/actions/runs/46565418891) SUCCESS.

## Native Rust interfaces
- `rust/sapphon-336` captures and verifies one combined caller-retained historical reference over a native SAPPHON-327 frozen issuer-enrollment/rotation checkpoint and native SAPPHON-334 source-owned signed-minority observation highwater.
- `capture <rust327> <frozen_issuer_cp327> <rust315> <issuer_registry> <issuer_tip315> <rust334> <minority_registry> <minority_tip334> <session_nonce64> stdout` requires a valid SAPPHON-327 issuer historical-prefix comparison and native SAPPHON-334 audit/readback, then emits a strict two-line SHA-256-self-hashed SAPPHON-336 checkpoint. It pins the exact bytes of the SAPPHON-327 checkpoint, row count and chain head of the minority history, full minority-prefix digest, original C freeze digest, session nonce, and mandatory HOLD security fields.
- `verify <checkpoint336> <rust327> <frozen_issuer_cp327> <rust315> <issuer_registry> <issuer_tip315> <rust334> <minority_registry> <minority_tip334> <session_nonce64>` independently rechecks the caller-retained issuer checkpoint bytes, native SAPPHON-327 original issuer history against the current issuer's real key-rotation ledger, native SAPPHON-334 hash-linked signed-minority observation history, and the exact prefix of the original minority observation rows. Legitimate appended issuer rotations and new minority observations qualify without changing either frozen prefix.
- Native 327 distinguishes exact vs descendant issuer history; native 336 distinguishes exact vs appended minority observations. A highwater rollback below a retained two-observation checkpoint, rewritten historical minority receipts, changed issuer history, substituted original issuer checkpoint, changed session nonce, or stale current-tip anchor is rejected.

## End-to-end adversarial regression
- Real OpenSSL Ed25519 current issuer A signs a SAPPHON-335 challenge; the original issuer generation 1 and first signed-minority C observation are frozen before rotation.
- Issuer A and B each sign the canonical native SAPPHON-315 rotation; issuer B signs a fresh SAPPHON-335 challenge consumed through native SAPPHON-334 while the original C evidence survives coordinated A/B rewrites.
- The original combined checkpoint verifies both legitimate historical extensions. Adversarial tests include stale issuer anchor, stale minority tip, rollback to a locally valid shorter minority history, rehashing historical minority rows with altered assessment digests, substitution of the entire issuer registry, changing the original issuer checkpoint, and rewriting both source-controlled histories together with all caller-held pins.
- Replacement of all local archives and historical checkpoints can pass a newly generated *self-consistent* source-owned reference. A controller who controls every source and retains every pin may choose a different history without detection by the new local pins. No independent custody is proven.
- Structural historical SAPPHON-329 rows remain synthetic SHA-256-valid regression fixtures. The A→B issuer transition and actual SAPPHON-335 issuer challenges are verified using genuine Ed25519 signatures. Historic source-owned receipt rows are not signed evidence from independent external organizations.

## HOLD boundary
- The frozen references are caller-retained, not externally authenticated. Current key ownership does not prove independent identity or custody. SAPPHON-315 and SAPPHON-334 use separate cooperating-process locks, and the SAPPHON-336 read-only verification is not an atomic snapshot across both.
- Older bypassable CLI paths are unchanged. This phase does not claim universal admission gating.
- Always `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past freezes issuer and minority ancestries. Present extends two histories without rewriting their common beginning. Future requires protected outside custody before recovery.
