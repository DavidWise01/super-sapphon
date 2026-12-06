# SAPPHON-530 — Encrypted Historical Admission & Signed External Enrollment

**Phase CLX · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **99/99** local regression tests PASS: 85 inherited from `test_remote527`, `test_outboard528`, and `test_remote529`, plus 14 new `test_secure530` cases.
- Loopback mTLS (TLS 1.2 minimum, certificate chain validation, required client certificate, hostname validation) wraps the Ed25519-signed nonce-bound SAPPHON-529 protocol.
- The externally signed enrollment document binds the remote signing public key, the fifth witness key, origin signing key, and a frozen sequence/tip. The remote authority refuses readback below the floor or unauthorized advancement beyond it.
- Tests reject wrong CA, hostname, origin signer, remote signer, operator key, mutated enrollment, stale tip, and missing client credentials; they verify normal readback and restart.

## Protocol semantics

`secure530.py`: `MutualTLSServer530`, `MutualTLSClient530`, `signed_enrollment`, `verify_enrollment`, and `EnrolledAuthority530`.

An external operator signs the enrollment. Its public key must be independently pinned by the remote deployment. The originating operator must not control the remote signing key, floor certificate, or SQLite journal. Mutual TLS authenticates and encrypts transport, but **does not establish independent administration or protected storage**.

The enrollment floor is an exact head, not a dynamic remote-origin-controlled update. Any advance requires an explicit new signed enrollment from the operator. The test demonstrates that a common administrator holding all remote/enrollment keys can replace the journal and sign a new lower floor, evading rollback detection.

## Reproduce

```bash
python -m unittest test_remote527 test_outboard528 test_remote529 test_secure530 -v
sha256sum -c SHA256SUMS
```

This suite generates short-lived **test-only** RSA CA and server/client certificates at runtime. Do not deploy its keys or share them as credentials.

## Limits — HOLD

1. No independent remote host or separate administrator was provisioned.
2. Tests are on loopback, with one process controlling the test CA and enrollment authority.
3. The original SAPPHON-521/522 live source-to-original custody acquisition is not integrated with this TLS layer end-to-end.
4. No external hardware key store, independent retained checkpoint, network partition endurance, power-loss durability, production publication or externally evidenced finality is claimed.
5. Client certificates prove possession of TLS credentials; application-level Ed25519 keys remain independently checked. Revocation, certificate rotation and emergency recovery are not yet qualified.

## Next — SAPPHON-531

Reproducibly deploy remote storage and operator credentials outside the originating administrator, anchor an externally retained checkpoint, and challenge complete origin-side reconstitution using that independently held history.

**Hegemonic. Diodic. Temporal.**