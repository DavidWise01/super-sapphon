# SAPPHON-249 — Escrow Receipt Replay, Whole-State Rollback & Three-Ancestry Negative Control HOLD

## Verified predecessor
SAPPHON-248 corrected [Actions 46210245617](https://github.com/DavidWise01/super-sapphon/actions/runs/46210245617) and [Pages 46210245618](https://github.com/DavidWise01/super-sapphon/actions/runs/46210245618) both completed SUCCESS on source `3e1f28b0c9d22b3e7e6e4dd204097aaf20bf20f5`. Earlier failed SAPPHON-248 runs remain preserved as separate qualification evidence.

## SAPPHON-249 implementation
- Two **genuinely signed Ed25519** escrow JSON files, `qualification/sapphon-249-escrow-0.json` and `qualification/sapphon-249-escrow-1.json`, were generated with a temporary signing key. The private key was not committed. Their signature verifies canonical escrow receipt bodies with the same key, while sequence 1 cryptographically links to the complete sequence-0 envelope.
- Each receipt binds the exact byte SHA-256 of BOTH complete synthetic SAPPHON-241 fork records. Both receipt bytes are pinned to immutable source revision `52663cf91c74ac95c5746711c88d5ccc9770bebe`. Their signing key pin is `5c01a8f59b5797eb0916c27cd4dc8447cd41482dfc5f7485642cebcc83c6d05e`.
- `qualification/sapphon-249-escrow-targets.json` deliberately declares **three distinct custodian labels and URLs** but one `DavidWise01/super-sapphon` ancestry and **one signing key**. Two URLs return the identical sequence-1 receipt. Sequence 0 is a deliberate stale-readback control.
- `tools/sapphon_249_escrow_ancestry_audit.py` performs bounded HTTPS readback, exact raw-byte SHA-256 and Ed25519 signature verification, declared-key pin comparison, stale sequence detection, duplicate receipt detection, custody ancestry accounting, and whole-state comparison against a restored older local snapshot via SAPPHON-248. It preserves all receipts and both conflicting fork bodies.
- `tools/test_sapphon_249_escrow_ancestry_audit.py` contains 16 tests of stale escrow, duplicate byte copies, false witness promotion, key/byte pin mismatch, offline source, changed content, missing fork history, restored snapshot behind remote escrow, and deterministic report digest.
- `.github/workflows/sapphon-249-escrow-audit.yml` runs the tests, fetches the **three actual source-owned escrow URLs** and **both complete synthetic fork histories** over HTTPS on a hosted runner, retains a serialized restored local snapshot, and archives the report.

## Evidence boundaries and no promotion
The URLs are different network retrieval surfaces but **not independent custody**. A source owner can replace source-controlled pins, labels or the purported operator, and a replayable static escrow receipt does not constitute a freshly signed challenge response. The fixture's key was source-owned, not independently provisioned, and its two versions do not prove durable monotonic escrow or authenticated UTC. A successful comparison can detect local rollback only **relative to newer available evidence**; rolling back the only escrow evidence together with the local snapshot remains unexcluded.

Three purported custodians sharing one signer and repository ancestry constitute **one source ancestry, zero authenticated independent witnesses**. Neither three HTTPS URLs nor cryptographic validity creates a new witness. All fork histories remain retained; recovery cannot be granted or the lock cleared.

## Qualification matrix
| Gate | State |
|---|---|
| SAPPHON-248 corrected final CI / Pages | VERIFIED SUCCESS |
| Two chained signed source-owned escrow fixtures | COMMITTED |
| Three HTTPS URLs with one common ancestry | COMMITTED |
| SAPPHON-249 verifier + 16 regression cases | COMMITTED; HOSTED RESULT TO VERIFY |
| Actual HTTPS escrow + fork readbacks | CONFIGURED; HOSTED RESULT TO VERIFY |
| Three independently controlled custodians | NOT DEMONSTRATED |
| Independent durable highwater / true post-restart remote readback | HOLD |
| Fork winner selection / recovery | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present audits ancestry. Future reserves. Repeated source evidence does not multiply witnesses.**
