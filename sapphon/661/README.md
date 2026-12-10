# SAPPHON-661 — durable one-use acknowledgment-branch admission

Accept an exactly pinned, unique SAPPHON-660 acknowledgment branch and
persist the selected branch path, historical predecessor, acknowledgment
challenge and checkpoint, original signed witness receipt bytes, underlying
658 admission commitment, and one-use selection token in one SQLite WAL/FULL
transaction.

Tests #405–412 cover exact consumption, same-token replay after restart,
fresh-token duplicate checkpoint, original-byte recovery, wrong retained
commitment, wrong predecessor, conflicting signed-receipt acknowledgment
branch and retained-byte tampering.

The supplied checkpoint is a synthetic CI fixture, **not** authenticated
out-of-band by an independently operated custodian. The local atomic
transaction does not prove durability under physical power loss or
cross-database atomicity. **Independent finality: HOLD.**
