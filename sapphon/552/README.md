# SAPPHON-552 — Real TLS Activation Crash Recovery

**Phase CLXXXII · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **67/67 selected tests PASS**: 9 SAPPHON-552 fork/os._exit crash tests, 13 SAPPHON-551 intent tests, 12 SAPPHON-550 TLS tests, 17 SAPPHON-549 live rollover tests, and 16 SAPPHON-548 service-key tests. `selected552.log`.
- Real child-process death occurs **after the TLS SQLite transition commits** and **before server.context is replaced**. The parent keeps its original TLS context; the child does not survive to activate credentials.
- On restart, `reconcile_after_crash()` confirms the exact original signed TLS transition, frozen intent body, original predecessor and matching certificate fingerprint. It then promotes PREPARED to COMMITTED, activates the actual certificate, persists a local tip, and marks ACTIVE. Recovery never creates a new enrollment or nonce.
- No original certificate is synthesized when the committed row is missing. Rollback, altered intent, wrong certificate and conflicting retained tip fail closed.

## Intent and crash boundary

```
PREPARED -- TLS SQLite COMMIT -- os._exit(76)
                                   |
                          parent reads original row
                                   |
                       reverify signed ancestry
                                   |
                         COMMITTED -> ACTIVE
```

The test forces process termination via POSIX `fork()` and `os._exit()`. It is not a device power-loss test or evidence of hardware fsync durability. The test service remains managed by the originating administrator; the retained floor is another local SQLite ledger.

## Remaining HOLD boundaries

1. Shared-root full replacement of TLS ledger, intent and retained tip is still undetectable without independently retained external history; a counterexample is tested.
2. The TLS context is process-local. The forced termination occurs in a **forked child**; the parent resumes recovery. The test does not demonstrate a complete separately administered remote-service restart or atomic rotation of TLS and application signing keys.
3. The suite prints inherited SQLite `ResourceWarning` and TLS `BrokenPipeError` diagnostics from intentional negative cases. The 67-test run passes but is not warning-clean.
4. Only the selected SAPPHON-548–552 suites ran. No full historic regression, hardware power-loss test, or independently operated custodian was qualified.

## Reproduce

```
cd sapphon547
python -m unittest test_crash552.Crash552Tests test_intent551.Intent551Tests test_tls550.TLS550Tests test_live549.Live549Tests test_service548.Service548Tests -q
cd ..
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-553

Supervised server-process restart with on-disk TLS activation intent and a separately administered witnessed highwater. Validate crash-before-commit, crash-after-commit, remote ack interruption, and unauthorized complete-history replacement across real process restart.

**Hegemonic. Diodic. Temporal.**
