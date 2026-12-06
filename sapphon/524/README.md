# SAPPHON-524 — Cross-UID Crash, Restart & Coordinated Rollback

**Qualification (2026-12-06): 18/18 local tests PASS** — 8 inherited SAPPHON-523 tests plus 10 new SAPPHON-524 tests. This qualifies the two-process Linux UID pin/checkpoint integration, not a full five-service live original-ledger deployment.

## Boundaries implemented
- Pin UID 65522, checkpoint UID 65523, highwater client UID 65521; SO_PEERCRED; protected Ed25519 signing keys.
- A distinct checkpoint.sqlite signed ledger binds the precise original pin acknowledgment digest and retained highwater tip.
- Nonce-bound, signed checkpoint tip readback before pin acknowledgment.
- Exact signed-ack replay across process restarts.
- HOLD on stopped checkpoint, one-sided rollback, conflicting certificate, and substituted checkpoint.
- Explicit recover reconciles exactly one committed-but-unanchored pin against the original signed acknowledgment.

## Adversarial result
A coordinated root rollback of BOTH pin and checkpoint ledgers is accepted by the same-host system. The test suite deliberately reproduces this vulnerability: it is an expected failure of independent historical custody, not a successful finality proof.

**AUTHORITY HOLD.** Separate Linux UIDs are not independently administered witness custody. The shared-root administrator can control both histories. Source, witness, original custody and highwater services were not integrated in the 524 process test. Source sidecars remain non-atomic relative to upstream reservation databases. No hardware power-loss, external tip preservation, native Rust migration or production Pages deployment is claimed.

## Reproduce (isolated root-capable Linux test environment)
python -m unittest test_protected523 test_checkpoint524 -v
sha256sum -c SHA256SUMS

Complete reference package: SAPPHON-524-reference.zip supplied with the qualification conversation; includes checkpoint524.py, test_checkpoint524.py, inherited dependencies, logs and hashes. This README alone is not the source archive.

## Next: SAPPHON-525
Use an independently administered, externally retained signed checkpoint on every admission; then integrate original-ledger readback across the full service chain.

**Hegemonic. Diodic. Temporal.**