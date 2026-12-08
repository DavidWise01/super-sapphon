# SAPPHON-611 — Authenticated HTTPS Witness Readback & Enrollment Pins

**TRANSPORT QUALIFICATION: 14/14 PASS locally, and GitHub Actions CI SUCCESS on commit cd78a542 (run 48073777740).** The first run failed on test CA certificate extensions; the test CA was corrected with Subject Key Identifier, Authority Key Identifier and CA Key Usage, then all 14 tests passed. No production remote-witness run, independent custodian or hosted Pages deployment has been observed. **INDEPENDENT CUSTODY: HOLD.**

## What is implemented

`transport611.py` adds an explicit HTTPS endpoint contract `POST /v1/checkpoint-readback` for **SAPPHON-610** challenge exchange. Its `Enrollment` is supplied by the calling verifier and includes: endpoint, a pinned SHA-256 digest of the server TLS certificate DER bytes, explicit trusted CA file, client mTLS certificate/key paths, four distinct Ed25519 public keys for witness/verifier/custodian/acquisition, shared enrollment digest, externally pinned previous witness and custody tips, original 607 acquisition tip, exact 609 checkpoint digest, and expected 610 witness ordinal.

The client enforces a server CA chain and hostname check using Python SSL; presents its own mTLS identity to the endpoint; additionally checks the peer certificate's exact pinned digest **before transmitting the challenge**; refuses HTTP, URL credentials and unexpected paths; enforces timeouts and bounded query/response sizes; accepts only HTTP 200 with JSON content; rejects redirects; and independently verifies the returned SAPPHON-609 custody signature and SAPPHON-610 response signature.

The Ed25519 response must bind the exact original signed verifier challenge, current witness ordinal, original source acquisition tip, externally supplied witness/custody predecessors, exact 609 checkpoint digest and enrollment digest. Wrong, forged, replayed, or rotated identities fail closed. The protocol requires a separately supplied enrollment file/config; it does **not** silently trust keys or highwaters returned by the responding server.

## Local evidence

The 14-case `test_transport611.py` suite creates an ephemeral RSA test CA, server certificate with `localhost` SAN, and client certificate. It launches a localhost TLS HTTP server requiring client certificates and sends real signed readback requests over a TLS socket. Distinct Ed25519 signing keys create synthetic 609/610 signed evidence. There is no mock bypass of TLS authentication, although the server response itself is pre-computed fixture evidence rather than a live 610 database admission.

Local run: `python -m unittest -v test_transport611.py`.

Adversarial cases:
1. Successful mutual TLS, server pin and signed readback.
2. Wrong server cert pin rejected.
3. Substituted signed response rejected.
4. Wrong original 607 tip rejected.
5. Stale witness tip rejected.
6. Different enrolled witness signer rejected.
7. Oversized response rejected.
8. Non-TLS endpoint rejected.
9. Unexpected endpoint path rejected.
10. Untrusted CA rejected.
11. Missing client credentials rejected.
12. Modified original checkpoint rejected.
13. Wrong ordinal rejected.
14. Duplicate signer enrollment rejected.

**Test result observed:** `Ran 14 tests ... OK` after fixture certificate repair. GitHub Actions run [48073777740](https://github.com/DavidWise01/super-sapphon/actions/runs/48073777740) completed successfully with the local-mutual-tls job. This is hosted CI execution of the localhost fixture, not a connection to an external witness.

## Boundaries not proven

- The HTTPS server in the local suite is a **localhost fixture**, not a separately administered witness deployment. The client implementation does not provision or administer a remote server, nor attest hardware custody.
- A pinned TLS certificate and CA authenticate a configured network peer but do not establish organizational/legal independence, durable offsite retention, or correct remote state after compromise.
- Client readback has no durable local consumption journal: 610's original witness service must consume the nonce in its own authenticated transaction. The test fixture serves precomputed evidence without executing the 610 journal.
- No externally retained signed enrollment ceremony, remote process/host proof, real source-598 custody chain, Rust parity, physical power-loss qualification, independent git Pages deployment or multi-datacenter atomicity is established.
- The client checks one configured 610 response and fixed external highwaters, not a migration to another witness key. Key rotation must be independently witnessed, signed and explicitly enrolled.

## Next natural bound — SAPPHON-612

**Independent Witness Server Admission & Signed Enrollment Ceremony**: deploy/configure a real separate mTLS server that calls the original SAPPHON-610 durable challenge-consumption authority, requires pinned client identity, and supplies an externally counter-signed enrollment/retained historical checkpoint. Verify across separate processes and sessions, stopping on any disagreement.

```
FINALITY => ORIGINAL RECOVERY
        AND SIGNED SUCCESSION
        AND INDEPENDENT CUSTODY
```
