# SAPPHON-669 — durable one-use recovered-receipt branch admission

SAPPHON-669 consumes an exactly pinned, uniquely selected SAPPHON-668
recovery-receipt candidate in a separate SQLite WAL/FULL transaction.
It retains exact original signed witness bytes, selected 667 journal path,
current receipt highwater and sequence, predecessor, original SAPPHON-666
admission nonce and commitment, and a unique one-use admission challenge.
Every readback revalidates the original 666 admission commitment.

Eight controls #469–476: exact selection, durable challenge replay,
fresh-challenge duplicated highwater, original-byte recovery after restart,
forged retained commitment, conflicting predecessor, competing valid
receipt branch, and retained original-byte corruption.

**Independent finality: HOLD.** Caller-supplied checkpoint pins are local CI
fixtures rather than independently signed externally retained history.
Atomicity covers only the local 669 journal, not all upstream databases;
physical power-loss survival remains unverified.
