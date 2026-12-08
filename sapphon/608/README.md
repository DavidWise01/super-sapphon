# SAPPHON-608 — Exact Original SAPPHON-607 Acquisition Recovery After Lost Acknowledgment

**AUTHORITY HOLD.** Implementation, 14 signed-journal tests, hosted Actions workflow and HTML have been published. The original SAPPHON-607 source and SAPPHON-606 prerequisites remain execution-unverified until a real native test result is observed.

## Loss boundary

SAPPHON-607 consumes one verifier-signed acquisition query and retains its source 598, 605 and 606 checkpoints in a signed local acquisition receipt. A process can commit that receipt and lose the delivery acknowledgment before the calling verifier retains the new acquisition tip. Reissuing the original acquisition is not safe: the original nonce is already consumed.

SAPPHON-608 adds a **read-only, source-owned original receipt recovery**. The verifier supplies:
- the original **signed SAPPHON-607 acquisition query**;
- a *new*, independently signed SAPPHON-608 recovery probe with a fresh nonce that names the original query digest and the same acquisition signing key;
- the independently retained predecessor acquisition highwater and enrolled verifier/acquirer public keys and enrollment digest.

The code opens the SAPPHON-607 SQLite database with `mode=ro`, scans journal ancestry with a bounded batch size (1–4096), and refuses any gap, missing row or more than one successor following the retained predecessor. It compares the one candidate's original spent nonce, query hash and source tips to the original signed query. It invokes the inherited SAPPHON-607 full journal auditor against the candidate highwater, verifies original certificate byte canonicality and signed source receipt ancestry, then returns the **original signed 607 acquisition receipt byte-for-byte** together with the source 598, 605 and 606 exact signed certificates.

Only a separately signed ephemeral SAPPHON-608 recovery envelope is newly generated; it binds the fresh probe, original query, exact committed predecessor/successor tips, original 598/605/606 digests and SHA-256 byte commitments. The recovery envelope is **not** a second acquisition, does **not** consume another original nonce and is **not** durably retained in this phase.

`verify_recovery608` requires enrolled verifier and acquisition keys; independently retained predecessor, original 598, 605 and 606 tips; valid signatures of both requests and both receipts; exact original-digest parity; and a matching signed recovery envelope. A missing, forged, replayed acquisition request or forked predecessor fails closed.

## Test design

`test_recover608.py` defines 14 native cases:
1. Exact signed original acquisition certificate and source byte parity.
2. Recovery does not add a second acquisition or consume another original nonce.
3. Fresh recovery probes yield identical original 607 receipt bytes.
4. Forged recovery-probe signature rejected.
5. Substituted original signed acquisition query rejected.
6. Incorrect externally retained predecessor rejected.
7. Missing original committed row rejected.
8. Substituted original 598 bytes rejected.
9. Substituted stored signed 607 receipt rejected.
10. Forged recovery-envelope signature rejected.
11. Readback after restart under independently supplied committed highwater.
12. Source-owned database byte size unchanged by recovery.
13. Externally mismatched source 598 highwater rejected.
14. Another committed successor after the retained predecessor rejected.

The fixture uses an actual `acquisition607` SQLite schema and cryptographically signed original 607 receipts; it does **not** contact a production 598 keeper or real remote custodian. The inherited 607 auditor validates its signed canonical journal. Native tests are authored but have **not** been run in this turn.

## Run

`.github/workflows/sapphon608.yml` performs syntax compilation and the dedicated recovery tests after push. The workflow's outcome is an independent execution datum, not presumed from a successful source-code commit.

```bash
PYTHONPATH=sapphon/589:sapphon/590:sapphon/591:sapphon/592:sapphon/593:sapphon/594:sapphon/595:sapphon/596:sapphon/597:sapphon/598:sapphon/603:sapphon/604:sapphon/605:sapphon/606:sapphon/607:sapphon/608 python sapphon/608/test_recover608.py
```

## Still on HOLD

- The SAPPHON-607 original 598/605/606 fixture lineage and the corrected SAPPHON-606 predecessor audit must pass actual native execution.
- No independent remote administration, offsite highwater, mutually authenticated transport, Rust parity, hardware power interruption or hosted Pages deployment has been verified.
- `_audit` reconstructs cryptographic trust against the observed candidate tip; the **predecessor**, not that observed successor, is the independently retained checkpoint. If all authorities can be rewritten together, this still does not establish independent finality.
- The acquisition ledger's full scan is bounded by batch size for working memory but unbounded in history/time. The new readback probe itself is read-only and is not permanently consumed, so repeated probe delivery is not proof of a one-use retrieval service.
- Recovery verifies the original SAPPHON-607 journal records but does not recontact original source 598 and index 606 on every readback. The receipt's anchored exact source commitments are documentary evidence of the original acquisition.

## Next natural bound — SAPPHON-609

**Independently Retained Signed Acquisition-Highwater Acceptance & Cross-Session Response-Loss Reconciliation.** Enroll a separately administered keeper for SAPPHON-607 highwater, durably accept its original signed receipt plus the 608 recovery envelope, and require historical rollback detection after a distinct process/session restart. Do not release finality absent independently verifiable historical retention.

`FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY`.
