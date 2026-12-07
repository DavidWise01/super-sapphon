# SAPPHON-599 — Exact Original Keeper-Acceptance Readback After Delivery Loss

**AUTHORITY HOLD.** Implementation and 12 targeted adversarial tests committed. Native integration test execution, remote custodial separation, physical power-loss resilience, and hosted GitHub Pages remain unverified.

## New documentary boundary

In SAPPHON-598, the keeper atomically consumes a verifier-signed SAPPHON-597 readback challenge and commits a signed acceptance certificate to its journal. If that commit succeeds but the response fails to reach the verifier, a second `accept()` call is prohibited. SAPPHON-599 recovers **the exact original committed SAPPHON-598 receipt**, without creating an additional keeper acceptance row or consuming another challenge.

A fresh verifier-signed SAPPHON-599 read-only query binds a nonce, original consumed SAPPHON-597 query hash, independently retained **predecessor** acceptance tip, independently retained predecessor adoption tip, and enrolled source digest. The complete original signed SAPPHON-597 query and recovered original adoption evidence must be available—not just their digests.

`readback599.py` opens the existing keeper SQLite database in URI `mode=ro`, checks there is exactly one committed successor beyond the retained predecessor, replays the full SAPPHON-598 signed acceptance ancestry audit against the observed successor, and validates exact stored bytes for the keeper acceptance, original adoption certificate, and original adoption-readback envelope. It refuses gaps, missing original records, substituted certificates, divergent ancestor pins, and ambiguous multiple pending successors. The response includes the original canonical certificates, unchanged, and a **new signed response envelope** that binds the fresh query nonce, original query hash, predecessor and successor tips, and exact byte SHA-256 fingerprints.

The query itself is **read-only and not durably consumed**. Multiple properly authenticated read-only queries may return the same original certificate, but they cannot create another SAPPHON-598 acceptance. This is not an idempotent write or a claim of single-use readback queries.

## Qualification specification

`test_readback599.py` defines 12 selected tests: original signed keeper receipt parity; no additional consumed slot; different query nonces with the same original; forged query signer; unknown predecessor; altered original query hash; deleted acceptance; changed acceptance receipt; changed original adoption bytes; changed original readback envelope; forged keeper response envelope; and refusal to retrieve an acceptance that was never committed.

Use a native Python environment with `cryptography` and SAPPHON predecessor modules 492, 574, 584, 585, 588, 589, 590, 591, 592, 593, 594, 595, 596, 597, 598, and 599 on `PYTHONPATH`:

`python sapphon/599/test_readback599.py`

**Test cases are written, not reported PASS.** Git publication and file readback are not Python execution. A separate keeper SQL database is not independent custodial authority.

## Remaining HOLD boundaries

- The caller must authenticate and independently retain predecessor acceptance and adoption tips. Reading them out of the mutable keeper database and calling them external invalidates the boundary.
- SAPPHON-599 signs the response envelope using a keeper key supplied directly to the local function. No remotely administered service, independent key protection, mutually authenticated transport, or immutable third-party history is demonstrated.
- Repeated signed read-only queries can be replayed; they are nonce-bound to their response, not persistently spent.
- The exact-one-pending-successor rule intentionally rejects missing or multiple new acceptances. No invented repairs or reconstructed history.
- The signed keeper journal remains local and susceptible to coordinated replacement if the adversary also controls all independently trusted pins and signer enrollment.
- Physical crashes and cross-domain atomicity have not been qualified.

## Next natural bound — SAPPHON-600

**Independent Finality-Source Retention & Two-Witness External Checkpoint Parity.** Obtain a separately administered, externally persistent acceptance highwater and compare two independent acquisition paths against the original SAPPHON-598 signed certificate. Preserve HOLD until both historical custody and original byte identity survive adversarial restart.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
