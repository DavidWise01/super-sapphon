# SAPPHON-553 — Supervised Server Restart & Historical TLS Activation

**Phase CLXXXIII · 2026-12-06 · AUTHORITY HOLD**

## Actual qualification

- **17/17 selected tests PASS**, comprising 8 new SAPPHON-553 full-service child-process tests and 9 inherited SAPPHON-552 process-crash cases.
- A new child process instantiates fresh TLS database handles and a fresh listening TLS server, verifies the original durable signed successor enrollment, and recovers a PREPARED activation after the original child was terminated at the post-SQLite-commit / pre-context-switch boundary.
- The supervised server is then forcibly killed and restarted again in a new process. The original successor TLS fingerprint and application signing key continue to authenticate; the TLS ledger still has exactly one transition.
- Stale client TLS fingerprint, wrong successor certificate, deleted transition, missing intent and conflicting retained tip fail closed.
- The local three-ledger joint rollback counterexample is explicitly reproduced.

## Restart semantics

The inherited `Intent551` constructor intentionally returns HOLD when a PREPARED intent has a committed TLS row. Therefore a supervised recovery process must **not invoke normal admission auditing before recovery**. It initializes a recovery-only object from persisted paths, then executes `Crash552.reconcile_after_crash`, which verifies the signed TLS ancestry, exact original intent, certificate fingerprint and retained tip before activation. It does not manufacture a replacement enrollment or consume a new nonce.

## Remaining HOLD

1. Child process is spawned using POSIX `fork` under one test administrator; the responder's signing-key state is inherited. This is not remote independent-host key custody.
2. The inherited server handler emits BrokenPipe diagnostics during intentional client rejection; SQLite helper methods emit Python ResourceWarnings. **17/17 PASS is not a warning-clean qualification**.
3. No physical power-cut test, fsync device-attestation, remote operator credential handoff, or independent historical witness retention.
4. Coordinated deletion of TLS, activation-intent and retained-tip histories remains a demonstrated shared-administrator failure.

## Reproduce

Run in an isolated POSIX test environment with `cryptography` installed:

```bash
cd sapphon547
python -m unittest test_crash552.Crash552Tests test_restart553.Restart553Tests -q
```

## Next — SAPPHON-554

Independent-host historical tip survival with pinned remote verifier, plus warning-clean resource lifecycle and exact restart receipt export. Authority remains HOLD until external administration can be demonstrated.

**Hegemonic. Diodic. Temporal.**
