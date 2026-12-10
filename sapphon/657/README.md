# SAPPHON-657 — durable one-use signed witness-branch admission

SAPPHON-657 consumes the uniquely verified SAPPHON-656 witness branch in a
new SQLite WAL/FULL journal. It stores the original canonical signed
checkpoint bytes, exact selected branch, predecessor and retained 654
highwater together with a unique one-use token and resulting admission hash.

Eight adversarial controls cover successful admission, replay after restart,
the same signed checkpoint under a different token, original-byte recovery,
a mismatching retained admission pin, a competing signed branch, a changed
654 highwater, and mutated retained bytes.

**Scope:** The witness and the supplied external pins are synthetic CI
fixtures. Local database atomicity does not demonstrate atomicity across
separate journals, live external custody, power-loss survival, or separate
administrative authority. Independent finality remains **HOLD**.
