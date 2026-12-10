# SAPPHON-665 — durable one-use recovery-acknowledgment branch admission

SAPPHON-665 adds an independent local SQLite WAL/FULL journal consuming an
exactly selected SAPPHON-664 candidate once. The journal stores the exact
original signed witness receipt bytes, selected branch path, challenge,
admission identity/commitment, retained sequence, predecessor and highwater
alongside the one-use nonce and an SHA-256 commitment over these fields.

The eight new controls (#437–444) test first admission, nonce replay across
restart, fresh-nonce repeated highwater refusal, exact byte readback,
substituted retained commitment, competing predecessor, alternate valid
history and local retained original-byte tampering.

**Independent finality: HOLD.** Supplied checkpoint pins are local CI
fixtures, not authenticated out-of-band records from a separate custodian.
SQLite local atomicity does not prove cross-database or physical power-loss
durability. This is not an independently signed remote custody protocol.
