# SAPPHON-594 — Original Transcript Acknowledgment Recovery

**AUTHORITY HOLD.** Source/test files are published. The 10 adversarial tests have not been executed against the complete repository dependency chain in this turn. GitHub Pages and physical crash durability remain unverified.

## What changes

SAPPHON-593 commits one-use readback challenges, exact signed responses, and signed transcript certificates together. If the response fails to reach its verifier after this commit, SAPPHON-594 does **not** call `readback()` a second time. It looks up the original consumed nonce and exact original request hash and returns the *original* response and original transcript certificate from the witness journal. It requires a **separate, verifier-signed recovery authorization** naming the original nonce, original request digest, enrolled witness source, retained witness admission tip, retained transcript tip, and externally retained prior recovery tip.

The recovery authorization is one-use. Its signed acknowledgment is stored in `recovery_receipts594` with an ordinal, SHA-256 of original response bytes and transcript bytes, the precise original transcript certificate digest, and the previous recovery receipt tip. The recovery receipt chain and original evidence are audited together; a missing original record, substituted signature, deleted recovery receipt, stale highwater, or replay is HOLD.

The recovery authorization and receipt consume **one recovery slot**, not another witness-readback challenge slot. The original response is never reconstructed or re-signed.

## Test specification

`test_recover594.py` defines ten tests:
1. Exact original signed response and transcript returned.
2. Reopen with the retained recovery receipt tip.
3. Refuse missing or stale external recovery highwater.
4. Refuse repeated recovery authorization.
5. Refuse unauthorized recovery signer.
6. Refuse incorrect original request fingerprint.
7. Refuse deleted original response.
8. Refuse corrupted signed recovery receipt.
9. Exception before commit rolls back recovery.
10. POSIX `fork`/`os._exit` before commit leaves no recovered acknowledgment.

Run from a configured Python environment with the inherited SAPPHON directories (492, 574, 584, 585, 588, 589, 590, 591, 592, 593 and 594) on `PYTHONPATH` and `cryptography` installed: `python sapphon/594/test_recover594.py`.

These are **specified** tests, not a 10/10 PASS claim. A hard process exit before commit is not the same as unexpected physical power loss.

## Remaining qualifications

- SAPPHON-594 uses a separate signed recovery request to authorize return of the already consumed readback record. That is not a new readback challenge.
- The witness database and current reference witness key may still be controlled by the same administrator as the source; independent external custody remains unproven.
- The verifier must retain the original readback and recovery highwater outside the mutable witness database; missing retention must HOLD.
- If the recovery acknowledgment itself commits but its response is lost, a second identical request is rejected. Read-only retrieval of the committed recovery receipt with authenticated lost-response replay is a **new boundary**, not yet implemented.
- Abrupt exit between commit and external highwater retention can produce a pending successor. No distributed atomicity or automatic repair is claimed.

## Next natural bound — SAPPHON-595

**Committed Recovery-Receipt Readback After Lost Recovery Acknowledgment.** Authenticate a fresh read-only recovery probe that returns the exact already-committed recovery receipt, without inserting a new recovery row or generating replacement original certificates. Bind its authorization to an independently retained historical highwater or explicit pending-admission boundary.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
