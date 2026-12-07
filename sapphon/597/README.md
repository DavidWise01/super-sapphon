# SAPPHON-597 — Exact Original Adoption Readback After Lost Acknowledgment

**AUTHORITY HOLD.** The reference code and 12 focused adversarial cases are published. Native execution of the repository's complete inherited Python dependency chain and GitHub Pages deployment are NOT verified in this turn. Git access from the local test container was blocked by DNS resolution, so no PASS count is asserted.

## New boundary

SAPPHON-596 adopted a recovered SAPPHON-594 certificate into a separately signed custody journal. If the 596 transaction commits but its acknowledgment is lost, repeating `adopt()` is forbidden. SAPPHON-597 instead issues an authenticated **read-only adoption lookup** from the exact originally committed row.

The SAPPHON-597 signed verifier query binds: a fresh nonce, exact hashes of the original SAPPHON-594 authorization and SAPPHON-595 recovery probe, a trusted **predecessor adoption tip** and **predecessor recovery tip**, and enrolled origin digest. It requires the original SAPPHON-595 signed evidence, not an unverified hash-only assertion.

The lookup:
1. Opens the adopter SQLite store in **URI mode=ro**. It never creates missing storage.
2. Requires precisely one unacknowledged successor beyond the externally supplied predecessor adoption tip.
3. Validates both original authorization signatures and the SAPPHON-595 witness readback.
4. Reuses the complete SAPPHON-596 signed ancestry audit with the observed successor tip.
5. Returns the **exact original canonical SAPPHON-596 adoption certificate** and exact preserved SAPPHON-594 recovery certificate.
6. Signs a fresh *ephemeral response envelope* binding query nonce, predecessor and successor adoption tips, source hashes and exact original byte hashes.

**No new adoption row, readback challenge row, or recovery slot is inserted.** The signed read-only response envelope provides nonce-binding, not durable nonce consumption; identical signed queries can be repeated. The verifier must separately retain the successor adoption digest before considering it admitted as an externally retained highwater.

## Test specification

`test_readback597.py` defines 12 dedicated cases: exact original adoption equality; no new rows; distinct fresh probes return the same adopted certificate; stale predecessor; incorrect source probe hash; unauthorized query signer; missing adopted row; corrupted signed adopted certificate; altered original recovery evidence; forged response envelope; missing successor; and lost-delivery readback with a retained predecessor.

Run with `cryptography` and inherited SAPPHON module directories 492/574/584/585/588/589/590/591/592/593/594/595/596/597 in `PYTHONPATH`:

`python sapphon/597/test_readback597.py`

**Status: tests authored, not natively executed.** The local runtime could not resolve GitHub for a clone; GitHub connector commits and source readback succeeded separately.

## Residual HOLD boundaries

- A caller-supplied predecessor only demonstrates rollback resistance if it was independently retained and authenticated before the present query. Its independence is not established by this code.
- A new response envelope is not proof of offsite archival storage, service authentication, independent administrators, or physical power-loss resilience.
- The adopter’s private key is supplied to the read-only function for signing the ephemeral response; the filesystem still opens read-only, but this is **not an independently hosted service**.
- The exact-one-successor constraint intentionally refuses additional pending adoptions or skipped ancestry rather than repairing the source.
- The SAPPHON-596 verifier validates the recovered receipt and signed source envelope. Deployment still needs remote, separately administered source and adopter services to prove independent custody.

## Next natural bound — SAPPHON-598

**External Adoption-Highwater Acceptance & Durable One-Use Readback Consumption.** Separately retain and sign the recovered SAPPHON-596 successor tip, and establish a persistent challenge transcript for adoption-certificate readbacks. Reconcile a crash between external highwater acceptance and its response delivery without issuing a counterfeit successor.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
