# SAPPHON-566 — Live mTLS Signed Inventory Floor

**Qualification:** 15/15 new live TLS cases + 29/29 inherited SAPPHON-565 certificate and reconciliation cases = **44/44 selected PASS**. Both suites ran with `-W error::ResourceWarning` and completed without resource warnings.

## Boundary

`live566.py` binds the original SAPPHON-559 mTLS historical-receipt service to SAPPHON-565's signed inventory floor. The origin signs a nonce-bound request. The server verifies the historical floor and exact admission/receipt inventory **before consuming the nonce**, then signs a response containing the historical receipt and the pinned inventory-floor certificate. The verifier checks the server's TLS DER certificate fingerprint on that same connection, pinned enrollment, nonce, request digest, operator signatures, original history, floor tip, floor certificate, and frozen inventory digest.

The test suite covers live readback, replay, same-database restart, wrong floor/inventory pins, substitute TLS authority, floor truncation, simultaneous admission and receipt erasure, changed origin, wrong client certificate, substituted origin key, missing floor after restart, unexpected floor advancement, malformed nonce, and removed enrollment.

## Explicit HOLD

- **No independent custodian demonstrated:** all TLS fixtures are loopback/local and under the same administrator.
- No cross-database atomic transaction joins original nonce consumption, reconciled receipt retention and signed floor issuance. An interrupted attempt can consume a nonce without a surviving application-level final response.
- The verifier must receive its expected floor/inventory pins through an out-of-band trusted channel; replacing all pins and identities is still a successful alternate-genesis counterexample.
- TLS certificate acceptance and signed readback are qualified in the same connection, not a host deployment or hardware-backed signing service.
- Full historical SAPPHON-517–564 regression is **not** rerun. Only the selected 44 tests above are qualified.

Run from this release directory:

```shell
python -W error::ResourceWarning -m unittest -q test_live566.Live566Tests
python -W error::ResourceWarning -m unittest -q test_certificate565.Certificate565Tests
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**