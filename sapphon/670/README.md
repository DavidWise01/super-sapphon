# SAPPHON-670 — interrupted recovered-receipt admission

SAPPHON-670 extends the exact SAPPHON-669 local admission transaction
with two distinct subprocess termination points:
- exit 83: after INSERT, before SQLite COMMIT. Admission must roll back;
- exit 84: after SQLite COMMIT, before caller acknowledgment. Exact original
  signed evidence must survive process reopening with no repeat admission.

Controls #477–484 cover both interruption boundaries, replay with the same
and different challenges, inconsistent retained commitment, substituted
original signed bytes, idempotent read-only recovery and retained row tamper.

The retention pin, signed receipts and keys are controlled CI fixtures,
not an independent remote custodian. Hard subprocess exits are not physical
power-loss tests; only the 670 SQLite journal is transactionally committed.
**INDEPENDENT FINALITY: HOLD.**
