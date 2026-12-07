# SAPPHON-582 — Retained Read-Nonce Highwater & Historical Replay Rejection

**Selected qualification: 35/35 PASS.** The 20 new adversarial cases completed in two independent batches (12+8); the 15 inherited SAPPHON-581 cases completed separately. All test invocations used `-W error::ResourceWarning`.

## Architecture

`nonce582.py` extends SAPPHON-581's frozen-history mTLS custodian with a separately persisted, operator-signed nonce highwater. Each completed historical read is recorded in its original `reads` SQLite journal and appended to the `anchors` journal with ordinal, nonce, request hash, original signed-response SHA-256, and the previous retained tip.

Before any further admission the service reconciles **the complete original reads journal** with **the signed retained anchor chain** and the supplied verifier-held tip. Changed, truncated, or missing records fail closed. An authenticated `audit` request returns an operator-signed, nonce-bound, mTLS-served highwater result, checking the TLS peer fingerprint on the same connection.

The two database writes are **not atomic together**. If the process crashes after original read consumption but before retained anchor publication, further reads are blocked pending external inspection; it does not invent or repair missing anchors. If the retained journal and original journal are both erased, a **surviving verifier pin detects the rollback**. If that pin is also lost, fresh genesis can appear valid; the test preserves this negative result.

## Files

- `nonce582.py`: retained read-nonce chain, strict reconciliation, authenticated readback client
- `test_nonce582.py`: twenty new fault-injection and live-mTLS adversarial cases
- `run582.py`: explicit selection of only SAPPHON-582 tests (avoids inherited fixture re-execution)
- `first582.log`, `remainder582.log`: complete new-test runs (12+8)
- `inherited582.log`: inherited SAPPHON-581 run (15)
- `SHA256SUMS`: payload manifest
- `index.html`: phosphor-green status visualization

## Reproduce

```sh
python -W error::ResourceWarning run582.py 0 12
python -W error::ResourceWarning run582.py 12 20
python -W error::ResourceWarning test_provision581.py
sha256sum -c SHA256SUMS
```

**HOLD:** independent operator administration, atomic original/anchor commit across databases, physical power-loss durability, and hosted GitHub Pages were not established. This remains a local reference despite separate storage and mTLS transport.

## Next natural bound: SAPPHON-583

Atomic read-nonce admission with remote retained highwater, followed by crash-before-anchor and restored-read receipt qualification. Do not advertise independent custody without an independently controlled trust root.

*Three records preserve the original. Six boundaries authenticate read history. Nine commitments refuse reconstructed custody.*

**Hegemonic. Diodic. Temporal.**
