# SAPPHON-648 — durable external enrollment and signed freshness

A pinned custodian public key, identity, expected remote URL, operator name,
signed 645 checkpoint SHA-256, and externally retained highwater are all
required at enrollment. A local SQLite journal (FULL-sync WAL) makes enrollment
immutable across restarts and consumes a signed nonce exactly once.

The custodian challenge must bind the exact signed SAPPHON-646 evidence
digest and the current trusted highwater. No trusted value is taken from
the untrusted custodian HTTP response. Failure or inconsistency causes HOLD.

**Scope:** CI uses a synthetic signer and *local* durable enrollment. The
model does not independently establish administrative separation, real
external durable storage, remote challenge transport, or crash recovery from
machine failure. Source GitHub rollback and external highwater divergence
remain operational tests for a genuinely enrolled custodian.

**Independent finality: HOLD.**
