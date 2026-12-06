# SAPPHON-551 — Durable TLS Activation Intent & Retained Credential Tip

**Phase CLXXXI · December 6, 2026 · AUTHORITY HOLD**

## Qualification

- **58/58 selected tests PASS**: 13 new intent tests, 12 inherited TLS-550 tests (imported by the 551 suite), 17 SAPPHON-549 live rollover cases, and 16 SAPPHON-548 key-regression cases.
- The selected run used `PYTHONWARNINGS=ignore::ResourceWarning` to limit output; **not a warning-clean run**. Inherited test paths leak SQLite connections, and intentional mTLS disconnects produce server-side BrokenPipeError traces.
- New code is a **local reference**, not an independent remote custodian.

## Changes

- `intent551.py` stores a durable `PREPARED → COMMITTED → ACTIVE` activation-intent record that binds the original TLS fingerprint, successor certificate fingerprint, signed TLS-enrollment digest, signed service-key transition digest, predecessor tip and successor tip.
- A second SQLite ledger preserves a retained highwater tip. A surviving highwater rejects local TLS journal rollback or deletion of activation-intent history.
- Exact recovery reactivates the original enrolled certificate/key only after verifying the original committed TLS ledger state; no replacement signed certificate is synthesized.
- Adversarial tests reject duplicate activation preparation, absent/corrupt intent, changed evidence, unintended certificate, and a deleted local TLS epoch while the tip survives.

## IMPORTANT LIMITS / HOLD

1. **Interruption is simulated after TLSLedger550.rotate returns**: that method already commits the database and switches the in-memory SSL context. The test validates exact restart readback, **not** actual crash at the pre-context-switch window.
2. The intent and retained-tip ledgers are **not atomically committed** with the TLS succession ledger or server context. This is not atomic distributed credential activation.
3. All three databases and signing credentials are under shared administration. Deleting all three ledgers resets locally visible history; explicit counterexample passes as expected.
4. A single outstanding intent is supported; multi-epoch history and append-only independent retention are not yet qualified. A server restart with a separately administered historical tip is not demonstrated.
5. No production TLS credentials, cross-host custodian, hardware power-loss test, independently pinned highwater, GitHub Pages deployment, or finality release is claimed.

## Reproduce

From `sapphon547/`:

```bash
python -m unittest test_intent551 test_live549 test_service548 -q
```

Expected **58 tests**, exit 0, with inherited warning/diagnostic output. The reference archive contains the exact source, test log and SHA-256 manifest.

## Next natural bound — SAPPHON-552

Move to an append-only, transactionally reconciled activation-intent protocol with a *true crash before context swap* test, live client pin continuity, and external independent highwater verification.

**Hegemonic. Diodic. Temporal.**