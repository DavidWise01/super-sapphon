# SAPPHON-659 — durable witness admission acknowledgment succession

SAPPHON-659 adds a separate SQLite WAL/FULL append-only acknowledgment
chain. Each successor binds a one-use challenge, exact signed witness
checkpoint bytes, original 658 admission commitment, sequence, and the
previous acknowledgment digest. Each full-history audit re-verifies the
original 658 admission; recovery requires the caller's retained current
sequence and highwater and returns only the original bytes.

Eight controls cover two distinct successful acknowledgments, nonce replay
after restart, a new challenge for an already acknowledged admission,
exact byte readback, stale retained tip, conflicting predecessor and
retained original-byte tampering.

**Boundaries:** A digest-linked acknowledgment is NOT a separately
signed remote custodian acknowledgment. CI signer identity and externally
retained pins are local test fixtures; separate administrative retention,
power-loss durability and distributed database atomicity remain unverified.

**Independent finality: HOLD.**
