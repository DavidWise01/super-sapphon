# SAPPHON-595 — Read-Only Committed Recovery-Receipt Readback

**AUTHORITY HOLD.** Reference implementation and 12 dedicated test cases are committed to GitHub. They have **not** been executed against the complete native repository lineage in this session. Deployment of GitHub Pages and independently administered custody remain unverified.

## Why this phase exists

SAPPHON-594 returns original readback evidence and commits a one-use, signed recovery receipt. If that signed recovery receipt commits but its delivery is interrupted, retrying SAPPHON-594 is prohibited by the consumed recovery authorization.

SAPPHON-595 solves the narrow documentary readback case without consuming another recovery slot or synthesizing replacement evidence. A fresh verifier-signed **read-only probe** names:
- the exact original SAPPHON-594 recovery authorization digest,
- the externally retained *predecessor* recovery tip,
- the separately retained witness admission and transcript tips,
- the original enrollment digest,
- a fresh verifier probe nonce.

The verifier opens the existing witness SQLite file with **URI mode=ro**, selects exactly one successor beyond the caller's retained predecessor, validates the full inherited witness/transcript/recovery audit chain, and checks canonical original response, transcript, and recovery receipt bytes. All evidence is returned unchanged as parsed canonical signed objects. The service signs a **new probe response envelope** binding the nonce, original authorization hash, predecessor and committed recovery tips, and exact SHA-256 of all three documents. This envelope is documentary freshness evidence, not a replacement original recovery certificate.

The response envelope is generated without writing another nonce, transcript, or recovery receipt. Repeated authorized **read-only probes** can return the same original certificate; they do not re-consume the signed SAPPHON-594 recovery request.

## Test specification

`test_readback595.py` contains 12 selected cases: exact original certificate equality; no new row consumption; different probe nonce returns identical original receipt; wrong predecessor; wrong original authorization digest; forged probe; deleted original recovery row; corrupted recovery certificate; substituted original response; stale transcript pin; post-commit response-loss recovery; and missing committed successor refusal.

Run in a Python environment with `cryptography` and all SAPPHON inherited Python module directories (492, 574, 584, 585, 588, 589, 590, 591, 592, 593, 594, 595) on `PYTHONPATH`:

`python sapphon/595/test_readback595.py`

**Publication is not test execution**. Native qualification is pending.

## Trust and crash boundaries

1. Recovery requires the original signed recovery authorization and an independently retained predecessor tip. If these are missing, HOLD. Reading the mutable database's latest tip and treating it as independently retained is unacceptable.
2. Exact-one-successor logic rejects ambiguous gaps and multiple new receipts; no automatic repair is performed.
3. Freshness of the new envelope depends on the enrolled witness key and verifier challenge. The read-only probe nonce is not durably consumed, so repeating a signed read-only probe is possible; there is intentionally no one-use claim for that operation.
4. The original source, witness and transcript are still not under proven independent administrative control. A compromised witness signing key plus substituted external pins can counterfeit ancestry.
5. A read-only verification does not prove power-loss durability or cross-database atomicity. Return of a signed certificate also does not mean its highwater was committed to an independent authority.
6. The entire original signed recovery authorization must be supplied and validated; a digest-only request is insufficient.

## Next natural bound — SAPPHON-596

**Independent Highwater Adoption of Recovered Commit:** require a separate verifier to durably acknowledge the recovered SAPPHON-594 successor, retaining both the prior and new tips with signed ancestry. Reconcile abrupt interruption of that external adoption without treating observed source bytes as independent finality.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
