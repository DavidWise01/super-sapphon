# SAPPHON-565 — Signed Reconciliation Certificate & Retained Inventory Floor

**Selected qualification:** 13/13 new + 16/16 inherited reconciliation tests PASS; `ResourceWarning` elevated to an error for the full 29-test selection. The 565 test class inherits the 564 tests; the selection runs each exactly once.

## Protocol

`certificate565.py` introduces a persistent, append-only signed inventory-floor chain. An operator-signed certificate binds canonical inventory digest, count, ordinal, predecessor hash, and a fixed historical enrollment digest. The verifier requires a caller-held historical tip; **never infer this tip from the origin-controlled ledger**.

- On issuance, audit the prior tip, require full admission/retention reconciliation, and recheck immediately before appending.
- On readback, validate every chain link, signature, predecessor, enrollment, and exact pinned final tip.
- When both origin admission and local receipt stores are erased but the original floor and verifier pin survive, reject the replacement.
- Never create a missing receipt, repair `PENDING`, replay an old nonce, or silently redefine genesis.

## Boundaries

SQLite file separation is **not** independent administrative custody. SQLite `synchronous=FULL` is not proof of remote persistence or physical power-loss finality. A joint rewrite of origin data, signed floor and every verifier pin still succeeds as an explicit counterexample. Full SAPPHON historical test chain has not been rerun. **AUTHORITY HOLD**.

Run `python -W error::ResourceWarning -m unittest -v test_certificate565` (45 passes because inherited tests are discovered twice), or inspect `new565.log` / `inherited565.log` for the independent 13 + 16 test selection.

**Hegemonic. Diodic. Temporal.**
