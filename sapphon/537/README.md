# SAPPHON-537 — mTLS Detached Historical Readback & Remote Floor Challenge

**Phase CLXVII · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **152/152 selected local Python tests PASS**: 140 inherited SAPPHON-531—536 regression tests (`inherited537.log`) plus 12 new local network/TLS tests (`new537.log`). These runs were separate, using their corresponding fixtures, not a unified cross-host deployment.
- **12/12 new local loopback mTLS tests**: legitimate signed readback, fresh nonces, mismatched floor, wrong authority Ed25519 key, wrong origin Ed25519 signer, TLS hostname mismatch, omitted client certificate, origin rollback with surviving external seal, deleted seal refusal, replacement-boundary counterexample, stopped service, and non-mutating readback.
- SHA-256 manifest checks all included artifacts, excluding itself. Archive has the exact tested source and dependency chain.

## New protocol boundary

`host537.py` adds a transport-facing, **public-only** historical-verification service. It re-verifies the SAPPHON-536 original sealed database using the enrolled public signatures and refuses any observed ordinal/tip that differs from its separately supplied frozen floor. It signs an Ed25519 challenge response binding nonce, request digest, ordinal, tip and witness ordinal. Network transport uses mutual TLS, hostname verification, a pinned authority signing key, and origin-signature authentication. Failure to reach the verifier or match the pinned floor gives HOLD.

The `test_host537.py` service is on `127.0.0.1` under the same local administrator. It demonstrates a *remotely deployable* protocol, not actual independent custody. A live remote-host/independent-principal deployment was NOT executed.

## Verification limitations

1. All material—including simulated remote service credentials, CA, signers and floor—is provisioned by one local test administrator; origin/host separation is a role boundary only. The origin administrator can jointly replace these records unless independently protected in real deployment.
2. The prior SAPPHON-536 sealed SQLite journal is not observed as an atomic snapshot with originating ledgers. Source reservation sidecar completion is not a distributed transaction.
3. The verifier refuses unapproved advancement. A real external custodian must authorize signed reenrollment of any new head, maintaining historical pins and rejecting predecessor substitution.
4. The selected regression is **not** the entire older repo test-discovery suite; hardware crash, power failure, cross-host availability, remote administrative control, Rust migration and GitHub Pages deployment are unverified.
5. The deliberate joint-control counterexample keeps **AUTHORITY HOLD** in effect. No independent historical finality is claimed.

## Run

```sh
cd sapphon537
python run537.py
python -m unittest test_anchor531.Anchor531Tests test_handoff532.Handoff532Tests test_nonce533.Consumption533Tests test_external534.External534Tests test_concurrent535.Concurrent535Tests test_seal536.Seal536Tests -v
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-538

Provision on a genuinely independently administered host. Publish a durable, externally signed retained-floor commitment and prove authority separation with a remote readback transcript and independent custodial attestation. Preserve HOLD if provenance, authority or transfer cannot be demonstrated.

**Hegemonic. Diodic. Temporal.**