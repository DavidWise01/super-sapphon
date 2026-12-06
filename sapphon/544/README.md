# SAPPHON-544 — Protected Genesis & Mutual-TLS Historical Readback

**Phase CLXXIV · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **14/14 new tests PASS** (`new544.log`).
- **25/25 selected inherited tests PASS**: 13 from SAPPHON-543 and 12 from SAPPHON-542 (`inherited544.log`).
- **39/39 selected PASS**, local Linux/Python/Ed25519/SQLite/mTLS reference.
- SHA-256 manifest verified in the reproducible SAPPHON-544 reference archive.

## Implementation

`guard544.py` provides a signed historical enrollment binding the witness public key, original pin key, retained sequence, journal ordinal, digest and signed-certificate hash. The witness service refuses missing, rolled-back or unenrolled advanced heads. `TLSClient544` verifies mutual TLS, hostname/CA, response signature, nonce, request digest and exact enrolled floor. The service is read-only: it does not accept caller-originated floor advancement.

## Adversarial findings

Passed: wrong hostname/CA, absent client certificate, wrong witness/provisioning key, altered enrollment, deleted retained floor, unenrolled advancement, read-only denial, nonce-bound response and separate-process public-key readback.

**Negative test:** a shared-root custodian can replace both the witness history and the operator-signed enrollment. Reconstituting identical signed genesis bytes cannot be differentiated from historical survival without external evidence. Local service isolation is **not** independent administration.

## Unqualified

No separately administered remote host, distributed reenrollment transaction, atomic original publication-to-witness flow, hardware power-loss qualification, Rust migration, or deployed GitHub Pages verification.

## Reproduction

Use the downloadable SAPPHON-544-reference.zip with Python and cryptography:

```sh
python test_guard544.py
sha256sum -c SHA256SUMS
```

The test runner selects the `test_544_` cases, rather than the entire inherited hierarchy. The 25 inherited cases were run separately.

## Next — SAPPHON-545

Independent remote owner enrollment, externally held immutable history, and acknowledged multi-epoch reenrollment.

**Hegemonic. Diodic. Temporal.**
