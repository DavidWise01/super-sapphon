# SAPPHON-532 — Pinned Custodian Handoff & Durable Readback

**Phase CLXII · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **34/34 focused Python tests PASS**: 14 new SAPPHON-532 handoff tests and 20 inherited SAPPHON-531 detached-witness tests.
- A broader inherited regression attempt did **not** complete: an inherited historical-witness fixture raised `checkpoint body substitution`, followed by timeout. Do not claim a full inherited-suite PASS.
- No separately administered external infrastructure was deployed or tested.

## New boundary

`handoff532.py` models a receiving custodian independently provisioned with the exact preexisting SAPPHON-531 anchor digest and four public identities. The receiver validates the complete original witness export, signs a one-time adoption certificate, stores it with SQLite synchronous FULL, and answers origin-signed fresh-nonce challenges with its signed historical handoff. Verifiers require the original predecessor anchor, old witness identity, new custodian identity and exact handoff digest.

Local tests cover legitimate handoff, restart/readback, replay idempotence, nonce conflict, truncated export, predecessor or signing-key substitution, mutated DB record, stale local enrollment, and a deliberate shared-administrator rewrite counterexample.

## HOLD

- New custodian and predecessor signer run within a shared local test administrator. The receiver's pinned predecessor is a constructor argument; this reference does not independently prove how it was provisioned, or protect it against replacement by a privileged administrator.
- Shared-admin replacement of all keys, pins and records still creates a consistent alternative history (demonstrated in test 14). No independent finality or remote service is claimed.
- The `verify532` function authenticates a nonce-bound response but does not provide a durable nonce-consumption registry across caller restart.
- Database handoff is a single SQLite transaction, not a distributed atomic commit or hardware power-loss test.

## Run

```
python -m unittest test_handoff532 test_anchor531 -v
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-533

Independent host/administrator deployment with separately retained pinned predecessor, multi-session nonce consumption and external readback against locally reconstructed histories.

**Hegemonic. Diodic. Temporal.**
