# SAPPHON-585 — Atomic Recovery-Nonce Highwater

**Qualification:** 15/15 new adversarial tests PASS, in three completed groups of five, all with `-W error::ResourceWarning`. Inherited SAPPHON-584 regression **INCOMPLETE**: 10 cases passed before the runner timed out at the eleventh. Do not interpret this as full regression qualification.

## Design

`recovery585.py` extends SAPPHON-584 original signed read-receipt recovery. Recovery nonce consumption, original signed recovery response, and SAPPHON-585 signed highwater certificate now share **one SQLite transaction** (`BEGIN IMMEDIATE` → `COMMIT`).

Each SAPPHON-585 certificate commits the ordinal, recovery nonce, request hash, signed-response hash, original read nonce, historical original-read tip, and preceding recovery highwater tip. Startup and admission re-audit the recovery rows and certificates against a caller-pinned recovery tip. Missing, substituted, or truncated records refuse admission; no historical reconstruction occurs.

## Observed qualification

* 15/15 new tests passed, including mTLS readback, restart, replay denial, joint row deletion with surviving pin, forged signatures, corrupted response and certificate, controlled exception at the first transaction insert, sequential recoveries and historical read-tip advancement.
* SAPPHON-584 inherited run reached ten passing tests; the command timed out during the eleventh and is not claimed as a complete pass.
* A controlled exception before commit tests SQLite rollback. **An actual `os._exit` inside the new recovery transaction has not been qualified**; this is not a physical power-loss test.

## Boundary — AUTHORITY HOLD

The original signed read evidence is not independently retained; the new recovery highwater is in the same database as the recovery receipt. A surviving verifier pin detects a complete local reset, but if the database, key, and verifier pin are all replaced together, a false genesis remains possible. No separate administrative or cross-host finality is claimed. Hosted GitHub Pages deployment must be checked separately.
