# SAPPHON-574 — Remote mTLS Acknowledgment Witness & Protected Pin Readback

**State:** DOCUMENTARY PASS / INDEPENDENT AUTHORITY HOLD.

## Verified qualification

- New remote-acknowledgment tests: **18/18 PASS**, `python -W error::ResourceWarning test_remote_ack574.py`.
- Inherited SAPPHON-573 acknowledgment tests: **14/14 PASS**, `python -W error::ResourceWarning test_ack573.py`.
- **32/32 selected tests PASS**. No detected `ResourceWarning` in either selected run.

## Mechanism

The reference `RemoteAcknowledgment574` accepts the exact original SAPPHON-573 operator-signed acknowledgment certificate only when a separately signed origin-publication authorization agrees with its digest, historic predecessor, enrollment digest, and floor tip. A separate SQLite `ack` journal enforces ordered append, entire-chain re-audit and duplicate predecessor rejection. A separate SQLite `reads` table retains read-request nonces, and the witness signs nonce-bound historical readback. The mTLS client verifies the TLS server fingerprint on the same connection as its signed response, the operator signature, whole signed certificate chain, and an externally supplied exact historical tip. Read nonces survive witness restarts.

**Scope:** Loopback mTLS service, test-generated CA, independent *database file* only. Neither separately administered hosting, independently owned keys, nor a tamper-proof physical highwater has been demonstrated. Deleting both journal and verifier-held pin enables false genesis. Publication authorization nonces are signature-bound but not independently consumed in a durable global publication-nonce ledger; identical certificate replay is rejected by predecessor checks. The remote journal does not atomically commit with the originating SAPPHON-573 journal. Power-loss fsync durability is not qualified.

## Reproduce

```bash
python -W error::ResourceWarning test_remote_ack574.py
python -W error::ResourceWarning test_ack573.py
sha256sum -c SHA256SUMS
```

## Files

- `remote_ack574.py` — remote witness, mTLS server/client and signed history validation
- `test_remote_ack574.py` — 18 focused adversarial tests, including intentional shared-custody counterexample
- `ack573.py` and other inherited code — frozen regression baseline
- `new574.log`, `inherited574.log` — selected test output
- `index.html` — phosphor-green HTML witness topology
- `SHA256SUMS` — release inventory excluding itself

## Next boundary — SAPPHON-575

**Remote publication-nonce ledger & dual-ledger interruption reconciliation.** Atomically retain origin-publication authorization replay state with remote acknowledgment admission, and challenge interrupted publication against the original origin and remote historical tips. **AUTHORITY HOLD** until separately administered independent custody exists.

*Three signatures preserve original history. Six boundaries authenticate checkpoint succession. Nine witnesses refuse reconstructed ancestry.*

**Hegemonic. Diodic. Temporal.**
