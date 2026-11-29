# SAPPHON-290 — Detached Highwater Anchors, Rollback Evidence & Custody Separation

## Qualified predecessor
SAPPHON-289 final commit `7ab34cc746e46782d4138ba11d6e0d0b512ffd01`, hosted [native CI 46310869019](https://github.com/DavidWise01/super-sapphon/actions/runs/46310869019) SUCCESS and [Pages 46310868864](https://github.com/DavidWise01/super-sapphon/actions/runs/46310868864) SUCCESS.

## Implementation
- New native Rust binary `sapphon-290` operates read-only on original transaction state and witness nonce registry. It does not create or modify a registry, original transaction file, acknowledgment or retained anchor.
- `capture <registry> <witness> <public_key> <rust289> stdout` invokes native SAPPHON-289's audited register head, records witness name, ledger row count, nonce highwater and current head, and emits deterministic two-line text with SHA-256 self-digest to stdout. The caller may separately retain the bytes.
- `inspect <detached_anchor> <registry> <witness> <public_key> <rust289>` authenticates local anchor *integrity against its own stored hash* and runs the live native 289 audit. It classifies `EXACT_SOURCE_OWNED_HOLD`, `REGISTRY_ROLLBACK_HOLD`, `SAME_HEIGHT_CONTRADICTION_HOLD`, or, when the claimed ancestor row is actually present in the later audited ledger, `DESCENDANT_SOURCE_OWNED_HOLD`. Divergent prefix yields `DIVERGENT_ANCESTRY_HOLD`.
- `compare <anchorA> <anchorB>` retains original bytes and distinguishes exact agreement, contradictory same-height anchors, different-height unresolved anchors, and witness substitution. It never selects a winner.
- Integration tests use native 282/283/284 transaction state, 287 captured bundle, real 288 Ed25519 signatures, real 289 key-pinned nonce journal, and new 290 detached readback. They exercise an earlier legitimate ledger prefix restored under a later retained anchor; missing anchors; tampering; same-height conflicting observations; and exact original transaction state nonmutation.

## Safety boundary
- **Detached is not independent.** The caller saves a self-hashed stdout artifact; no remote custodian, trusted clock, independent key authority, authenticated persistent head, or tamper-evident external write-once storage is established.
- If an attacker can modify both retained anchor and registry, a matching self-hash cannot expose replacement. Stored anchors must have truly independent trustworthy custody to provide rollback resistance against a privileged local actor.
- The ancestor recheck is after SAPPHON-289's own audit and is not pinned to a single atomic file snapshot; a hostile concurrent writer is outside the defended boundary. Cooperative source-owned workflows are exercised.
- Original contradictory historical custody evidence remains retained; recovery, lock clearance, independent witness admission and winner election remain prohibited.

**Independently authenticated witnesses = 0 · admission DENY · winner NONE · recovery_authorized false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past retains an observed head. Present compares without rewriting. Future requires external custody evidence before admission.
