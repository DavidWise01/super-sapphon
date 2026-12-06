# SAPPHON-539 — Third-Party Historical Readback & Install-Once Trust Anchor

**Phase CLXIX · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **180/180 selected local tests PASS**: 140 inherited SAPPHON-531–536 custody checks (139 from replayed log + one explicitly rerun inherited concurrency case), 12 SAPPHON-537 mutual-TLS checks, 14 SAPPHON-538 provisioning checks, and 14 new SAPPHON-539 anchor/readback checks.
- New protocol in `thirdparty539.py`: install-once canonical public trust anchor binds the original signed provision and attestation digests, pinned public keys, custody domain, ordinal and historical tip. Its trusted SHA-256 digest must be provisioned outside the historical store and cannot be silently updated.
- Nonce-bound Ed25519 readback is verifiable with public keys only, including by a separate Python process. Readback is side-effect-free. A surviving trust anchor and sealed history detect originating-record replacement and rollback.
- New adversaries cover missing/corrupt/replaced anchor, wrong independently supplied trust digest, substituted remote/origin signers, stale replay, changed signed response, and absent retained seal.

## Exact security boundary

This is a **local reference**, not an independently administered remote host. The origin, witness, anchor and the original trusted digest remain under the same test administrator. `install_anchor` uses `O_EXCL`, `fsync(file)` and `fsync(directory)` to prevent accidental overwrite, but root can replace its bytes. If root replaces both the anchor and the verifier's trusted digest, the new history can appear internally consistent. Test `test_81_trust_anchor_replacement_counterexample` documents this gap. **AUTHORITY HOLD; RELEASE FINALITY unverified.**

The historical chain is verified against signed SAPPHON-538 provisioning assertions; those assertions alone do not prove independent custodian ownership. The new 539 suite uses offline public-key readback, not a newly deployed remote host, HSM, cross-admin network, or production service. No power-loss durability test or live source-to-pin five-service end-to-end qualification is claimed. Existing SAPPHON-537 mTLS tests are inherited separately.

## Reproduce

From this directory in a Linux Python environment with `cryptography` installed:

```bash
python test_thirdparty539.py
python run539.py
python -m unittest test_concurrent535.Concurrent535Tests.test_27_concurrent_unique -v
sha256sum -c SHA256SUMS
```

`run539.py` replays exact inherited fully named test cases from SAPPHON-538's logs (139 + 12 + 14); it is paired with the explicit additional test to complete the 140 inherited custody cases. `run539.py` is not a generalized automatic regression-discovery harness.

## Next natural bound — SAPPHON-540

**Genuine Separate-Principal Custody Enrollment & Independently Retained Historical Tip.** Deploy a remote witness under a distinct administrator and bind its independently held key and immutable historical head into the local admission process. Require independently acquired cross-host readback before release; keep HOLD until that deployment evidence exists.

**Hegemonic. Diodic. Temporal.**