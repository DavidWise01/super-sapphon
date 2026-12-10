# SAPPHON-649 — signed custody challenge succession

The 648 local enrollment is reused without replacing its signing key or
externally supplied highwater. Every new signed challenge binds a sequence,
one-use nonce, current 646 evidence digest and exact preceding 649 receipt.
An append-only SQLite WAL/FULL journal validates the entire historical chain
on readback and persists consumed nonce records across restart.

Adversarial tests cover valid first/second successors, repeated nonce,
sequence skipping, predecessor substitution, external highwater rollback,
retained predecessor conflicts, tampered historical bytes and post-commit
readback after restart.

**Limitations:** An actual independently operated remote custodian is not
enrolled. The two successors in CI are synthetic records signed by a fixture
key, and local SQLite is not a substitute for independently retained external
highwater. Machine crash, filesystem corruption and remote live failure are
not qualified by these unit tests. Independent finality remains **HOLD**.
