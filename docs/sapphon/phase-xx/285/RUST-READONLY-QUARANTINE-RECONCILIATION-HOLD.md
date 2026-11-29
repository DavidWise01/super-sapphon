# SAPPHON-285 — Quarantined Transaction Reconciliation, Read-Only Recovery Evidence & Commit Classification

## Frozen predecessor
SAPPHON-284 final commit `aa02b14359fbf1b9ee6439cc9ae87fc5271a5070`.
The predecessor's two GitHub Actions runs (46299468359 and Pages 46299468049) are retained, not overwritten or reinterpreted.

## Implementation
- `rust/sapphon-285` is a **separate Linux native, read-only executable** invoked as `sapphon-285 audit <state_dir> <rust283_binary>`.
- Opens an **existing** `intent.lock` for a shared flock. No lock creation, file creation, acknowledgment, recovery, retry, mutation or state repair.
- Reads, bounds and validates the exact original `transaction.intent`, `transaction.attempt`, optional `transaction.ack` and full `key-ledger.log`. Calls native SAPPHON-283 `audit` before accepting any ledger successor as genuine source-owned sequence evidence.
- Outputs intent/attempt/ack SHA-256 digests and observed head, bounded one-line classification, and irreversible **recovery HOLD**.
- `PREPARED`: intent present; no attempt and no successor. `NO_ROW`: valid attempt, no successor. `MATCHED_ROW`: valid attempt, exactly one intended successor, missing acknowledgment. `CONFLICT`: unexpected successor, extra successor, or row without attempt. `ACK_CONFIRMED`: source-owned matching acknowledgment. `INDETERMINATE`: incomplete or corrupt proof, absent lock, ledger audit failure, mismatched acknowledgment or missing ancestry.
- Even `ACK_CONFIRMED` never implies external custody or permission to release HOLD. Outputs always bind `recovery_authorized=false`, `lock_cleared=false`, `independent_admission=DENY`, `winner=NONE`, `watermark=.dlw`.
- Tests use actual 282/283/284 OS binaries and crash injection. Each read-only audit checks SHA-256 state snapshot equality before and after. No silent acknowledgment is written.

## Nonclaims and known limits
This audit is source-owned and contingent on a trusted, uncompromised native SAPPHON-283 auditor executable. A malicious actor with filesystem write access may replace all local evidence or the lock path; shared flock protects only cooperative writers. SHA-256 of local state is not independent custody authentication. No fsync/power-loss guarantee is claimed. Historical contradictory source-owned branches remain retained without a chosen winner. Host CI and GitHub Pages deployment require separate verification.

**Independently authenticated witnesses = 0 · independent admission = DENY · winner = NONE · recovery_authorized = false · lock_cleared = false · decision = HOLD.**

`{{i}} .dlw`

Past preserves original intent. Present observes consequences without intervention. Future remains reserved: evidence is not permission.
