# SAPPHON-556 — Operator-Held Historical Enrollment Escrow

**Phase CLXXXVI · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **15/15** new escrow/adversarial tests PASS (`new556.log`), including one real loopback mTLS readback verified against a signed escrow record.
- **27/27** inherited SAPPHON-555/554 selected tests PASS (`inherited556.log`).
- **42/42 selected tests PASS.** Inherited code emits SQLite resource warnings during cleanup. No warning-clean full historical regression claim.
- `SHA256SUMS` freezes the supplied source, tests, logs, README, and HTML bytes. The ZIP is an export, not independent custody.

## Implemented boundary

`escrow556.py` creates an operator-signed immutable *genesis* seal containing the original SAPPHON-555 enrollment digest, exact SAPPHON-554 signed historical receipt digest, ordinal, and TLS tip. A separately provisioned verifier pins the operator public key, genesis seal SHA-256, and signed escrow-row SHA-256. Every admission checks these pins, the operator certificate, original witness receipt, the enrolled historical details, and a signed remote witness response. The real mTLS integration test uses the existing `Client555` transport, which authenticates the server and verifies the nonce/request digest.

The escrow is an append-only SQLite reference with exact first-record replay and guarded single-writer admission. This release deliberately permits only the initial escrow epoch; live external authority rotation and historical multi-row transitions remain unimplemented.

## Adversarial boundary

A surviving out-of-band verifier pin detects erased escrow history or replacement of the enrolled witness receipt. An administrator controlling the escrow file **and** replacing every verifier pin and signing key can still create a fresh, internally consistent genesis. The test reproduces this counterexample as an expected limitation, **not** a finality PASS.

## Limitations and HOLD

1. The supposed external operator is a locally generated fixture. Separate administrators, separate machines, and independently preserved credentials were **not** demonstrated.
2. The external pin is an input to the verifier; this code does not securely provision, distribute, or physically preserve it.
3. Network verification is in a loopback mTLS test; no real cross-host or independent cloud deployment.
4. The ordinary detached verification function expects a response already verified by the mTLS client; it additionally checks the witness Ed25519 signature but does not independently verify the nonce challenge. Only `Client555.read` supplies full nonce/request binding.
5. No simulated storage-layer atomicity or independent durability, no hardware power-loss test, no full SAPPHON-517–555 regression. Inherited SQLite ResourceWarnings remain.
6. **RELEASE FINALITY = HOLD** until independent administration and out-of-band checkpoint survival are empirically verified.

## Run

```bash
cd sapphon556
python -m unittest test_escrow556 -v
python -m unittest test_witness555 test_anchor554 -v
sha256sum -c SHA256SUMS
```

## Next — SAPPHON-557

Qualify out-of-band provisioning across a genuine independent authority, then test complete originating-host compromise against operator-held history that the originating administrator cannot replace.

**Hegemonic. Diodic. Temporal.**