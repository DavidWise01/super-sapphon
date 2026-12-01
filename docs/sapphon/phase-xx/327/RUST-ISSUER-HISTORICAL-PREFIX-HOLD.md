# SAPPHON-327 — Retained Issuer-Key History Prefix, Rotational Highwater & Coordinated Rewrite HOLD

## Verified predecessor
SAPPHON-326 final commit `562976634581c4da68b6490eda68de6481008d03`; [native Rust run 46541774270](https://github.com/DavidWise01/super-sapphon/actions/runs/46541774270) SUCCESS; [Pages 46541772028](https://github.com/DavidWise01/super-sapphon/actions/runs/46541772028) SUCCESS.

## Native Rust implementation
- `rust/sapphon-327` adds a **caller-retained** historical prefix checkpoint to the issuer-key SAPPHON-315 lineage that SAPPHON-326 uses to enroll and rotate genuine Ed25519 issuer-signing keys.
- `capture <rust315> <issuer_registry> <issuer_current_anchor> <nonce64> stdout` calls native `audit` and `readback`, verifies the canonical issuer ledger and current head, and emits a self-hashed two-line SAPPHON-327 checkpoint containing exact original issuer row count, original chain head, full prefix SHA-256, then-current issuer key fingerprint, and caller session challenge.
- `verify <frozen_checkpoint327> <rust315> <issuer_registry> <issuer_current_anchor> <nonce64>` rechecks both native 315 operations and all canonical fields, then requires the previous frozen history to be an **exact prefix** of the current registry. It accepts lawful A→B→C rotations without loosening historical ancestry and distinguishes `EXACT_ISSUER_HISTORY_HOLD` from `APPEND_ONLY_ISSUER_ROTATION_HOLD`.
- Previous source files and historical evidence are not rewritten. The checkpoint's own SHA-256 does not authenticate who retained it.

## Qualification
- Native Rust tests for SAPPHON-315, 326 and 327; release builds for 315 and 327; end-to-end Python with **real Ed25519 signatures from both old and new issuers** on canonical dual-signed A→B→C rotation transitions.
- Rejects wrong session challenge, stale current-tip anchor, rollback to an earlier still-consistent local state against a later retained checkpoint, forged issuer-ledger genesis, and changes to an earlier issuer prefix hidden beneath a replacement current tip.
- Demonstrates that a fully rewritten source-owned issuer ledger, **and a newly generated matching checkpoint**, can pass local self-consistency; the original caller-retained checkpoint rejects the substituted issuer lineage. Distinguish comparison against an unchanged original from comparison where the controller replaces the original reference too.

## Verification limits
- The externally supplied 'freeze' is a caller-held source-owned reference, not a working outside custody service or authenticated witness. Full coordinated substitution, including changing all historical references, defeats purely local comparison.
- No independent issuer identity, protected monotonic hardware, third-party highwater retention, atomic cross-registry readback, authenticated remote challenge service, recovered quarantine, quorum or winner. Previous SAPPHON-325/326 challenge operations are not globally altered or intercepted by this new read-only prefix command.
- Every result retains `independent_authentication=UNVERIFIED`, `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past preserves every issuer generation. Present verifies each successor against the original prefix. Future requires an independently protected historical reference before recovery.
