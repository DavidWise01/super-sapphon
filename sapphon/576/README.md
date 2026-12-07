# SAPPHON-576 — Live mTLS Publication Authorization & Exact Original Receipt Recovery

**Qualification:** 16/16 focused live mTLS tests PASS and 20/20 inherited SAPPHON-575 publication tests PASS; 36/36 selected. Both invoked with `-W error::ResourceWarning`.

## Implemented

- `live576.py`: `PublicationServer576` dispatches `publish` and `recover` over mutually authenticated TLS, while the client verifies the pinned server certificate SHA-256 fingerprint on the same connection.
- `Custodian576.recover`: checks an origin-signed, nonce-bound recovery request and an exact expected historical tip and count. A single SQLite transaction consumes the recovery-challenge nonce and returns an operator-signed envelope embedding the originally retained receipt bytes in hex. It does **not** consume or reissue the original publication nonce.
- `PublicationClient576.recover`: verifies the operator signature, challenge digest, enrollment, floor, retained checkpoint, canonical original response bytes, and original receipt signature.
- `LiveOrigin576.recover_remote`: requires the original local PENDING record, retrieves original bytes, and commits the original receipt after verification against the remote original.
- `test_live576.py`: 16 adversarial cases, including an actual `os._exit(76)` client termination after remote commit and restart recovery.

## Observations and limits

- The focused 16 tests and inherited 20 tests pass with Python ResourceWarning promoted to error. Logs: `focused576.log`, `inherited576.log`.
- Atomic publication nonce/certificate/receipt retention remains on the **remote SQLite** transaction introduced in SAPPHON-575. The origin journal is separate; it is not a distributed atomic transaction.
- The recovery-challenge ledger is durable and one-use; the original receipt stays unchanged. The operator and origin keys are administered by the same local test fixture. **Independent administration/finality HOLD.**
- No physical power-loss certification, externally retained immutable pin, multi-host deployment, or independent custody was demonstrated.
- GitHub Pages deployment must be separately verified; source publication does not prove Pages availability.

## Run

```bash
python -W error::ResourceWarning test_live576.py
python -W error::ResourceWarning -m unittest -v test_publication575.Publication575Tests
sha256sum -c SHA256SUMS
```

**Next natural bound — SAPPHON-577:** Atomic remote recovery-evidence retention and separately administered historical challenge highwater.

*Three records preserve the original. Six boundaries authenticate interruption. Nine witnesses refuse invented receipts.*

**Hegemonic. Diodic. Temporal.**
