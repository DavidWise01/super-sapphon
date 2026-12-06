# SAPPHON-538 — Pinned Custodian Provisioning & Historical Challenge

**Phase CLXVIII · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **166/166 selected local tests PASS:** 140 inherited SAPPHON-531–536 checks, 12 SAPPHON-537 mTLS transport checks, and 14 new SAPPHON-538 authority-provisioning checks. Three separately executed suites, not one cross-host deployment.
- `authority538.py` requires an Ed25519-signed provisioning record binding origin key, remote authority key, SAPPHON-536 enrollment digest, frozen ordinal/tip, and custody-domain assertion. A separately signed attestation binds that exact provisioning digest.
- Signed nonce challenges and responses bind both the provisioning digest and the attestation digest. The detached policy checks the SAPPHON-536 historical seal using public keys only, rejecting rollback, signer substitution, altered enrollment, origin replacement, stale response, and corrupt records.
- A separate Python process successfully validates the signed seal with public-only inputs. Readback does not mutate the sealed ledger.

## Important trust boundary

The administrative separation in the test is only **an assertion inside an Ed25519 certificate**. The test itself generates the origin, remote, and administrator signing keys in a single sandbox. Nothing here proves that a distinct legal/operational principal or truly remote machine controls the historical seal. A joint administrator can re-provision a replacement history if they control the signing root and all pinned verifier records. Therefore **AUTHORITY HOLD** and no external finality claim.

The SAPPHON-538 module is a public-key validation and challenge protocol; it is not an operating-system provisioning system or a secure remote key-management platform. TLS transport is exercised by the separately inherited SAPPHON-537 tests, not by the new 538 policy suite. No external host, external HSM/KMS, hardware power-loss, production deployment, or Pages deployment verified.

## Reproduce

In a Linux environment with Python cryptography:

```sh
python test_authority538.py
python run537.py
python -m unittest test_anchor531.Anchor531Tests test_handoff532.Handoff532Tests test_nonce533.Consumption533Tests test_external534.External534Tests test_concurrent535.Concurrent535Tests test_seal536.Seal536Tests -v
sha256sum -c SHA256SUMS
```

The 14 new cases include complete local rollback counterexample where the historical trust anchor is re-enrolled, ensuring the acceptance boundary is not overstated.

## Next natural bound — SAPPHON-539

Obtain an independently administered remote witness with independently retained keys and head, deploy the 538 pin and remote mTLS challenge across distinct administrative principals, and capture a signed third-party readback transcript. Do not release finality before actual external custody is observable.

**Hegemonic. Diodic. Temporal.**