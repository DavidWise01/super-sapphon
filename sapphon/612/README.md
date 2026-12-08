# SAPPHON-612 — mTLS Server Admission to the Original SAPPHON-610 Witness Journal

**BUILD / INTEGRATION HOLD — GitHub Actions run 48079676557 FAILED before tests: ModuleNotFoundError: No module named 'succession492'. Independent custody remains HOLD.**

This phase takes SAPPHON-611's authenticated *client* and connects it to an HTTPS server whose backend is the original `CheckpointWitness610.readback` implementation. Unlike SAPPHON-611's precomputed localhost response fixture, the server routes each valid signed challenge into the existing signed SAPPHON-610 SQLite journal's `BEGIN IMMEDIATE` admission. Its nonce is consumed in that original journal. The server returns the exact signed response, checkpoint, and witness tip produced by that transaction.

## Trust boundary

- HTTPS server requires a client TLS certificate issued by an explicitly configured CA, plus an exact SHA-256 DER certificate fingerprint pin; client certificate pinning is checked before processing any query.
- The verifier's Ed25519 signing public key, enrollment digest, retained witness highwater, original SAPPHON-609 checkpoint source, and witness signing key are supplied to the server **out of band**, not accepted from a request.
- POST route is fixed to `/v1/checkpoint-readback`; signed requests must be canonical JSON, use `Content-Type: application/json`, and fit a 64 KiB ceiling. Responses are bounded to 256 KiB.
- The checkpoint provider is a caller-supplied read-only function; the server refuses a digest mismatch and never takes checkpoint bytes from the request.
- The existing 610 journal, not an HTTP cache or another reconstructed journal, signs the response and consumes the one-use challenge nonce.
- Errors return HOLD and do not release signed finality.

The server does not provision or control the witness operator. It can be deployed on a separate host but **neither a different host nor independent control has been observed**. The caller's highwater still needs genuine off-host retention.

## Test specification

`test_server612.py` defines 7 integration scenarios against a real localhost TLS listener and existing `CheckpointWitness610` class:
1. A verifier's signed challenge passes mTLS and commits the original witness journal.
2. Retrying the same original nonce fails; exactly one journal entry remains.
3. The original journal is reopened using its signed retained highwater.
4. Incorrect server TLS certificate fingerprint blocks admission.
5. Stale externally pinned witness predecessor is refused.
6. Substituted source checkpoint bytes fail before journal admission.
7. Wrong enrolled client certificate fingerprint fails closed.

The test uses real Ed25519 records, a test mTLS CA and localhost server, with signed synthetic SAPPHON-609 source checkpoint evidence. No real external witness operator, off-host retained highwater, independent key custody, remote production deployment or physical power-loss durability is established. An actual GitHub Actions test conclusion must be inspected before claiming these cases passed.

## Run

```bash
PYTHONPATH=sapphon/492:sapphon/589:sapphon/590:sapphon/591:sapphon/592:sapphon/593:sapphon/594:sapphon/595:sapphon/596:sapphon/597:sapphon/598:sapphon/603:sapphon/604:sapphon/605:sapphon/606:sapphon/607:sapphon/608:sapphon/609:sapphon/610:sapphon/611:sapphon/612 python sapphon/612/test_server612.py
```

## Remaining HOLD

- The localhost integration tests are not independent multi-operator or remote-host evidence.
- SAPPHON-610 and its inherited 607–609 historical source commitments require executable upstream native regression tests; this phase cannot by itself certify those previous stages.
- Real operator enrollment, external signed highwater release, immutable offsite retention, audit by an external observer and hardware crash durability are unverified.
- The SAPPHON-612 mTLS client pin is a test certificate. Production certificate rotation and hardware signing-key custody need an independently signed trust transition.

## Next natural bound — SAPPHON-613

**Remote Enrollment Ceremony & Original Witness Source-Checkpoint Readback.** Introduce a separately signed, externally administered witness enrollment record pinning the 610 key, mTLS identity, checkpoint authority and retained highwater before any admission. Prove two-process restart and original historical checkpoint readback after signed enrollment rotation. Retain finality HOLD until independent control is demonstrable.

```
FINALITY => ORIGINAL RECOVERY
        AND SIGNED SUCCESSION
        AND INDEPENDENT CUSTODY
```


## Exact CI interruption · 2026-12-08

The first workflow execution was inspected in GitHub Actions [run 48079676557](https://github.com/DavidWise01/super-sapphon/actions/runs/48079676557). Checkout, Python 3.13 installation, dependency installation and `compileall` completed. The test invocation then failed on import at `sapphon/612/test_server612.py:14`:

```text
ModuleNotFoundError: No module named 'succession492'
```

This is an **inherited upstream dependency** of `witness610.py` and `retention609.py`; no native SAPPHON-610 tests were executed. A check of `sapphon/492/succession492.py`, repository-root `succession492.py` and several alternate paths found none. Code search did not resolve its location. Do not create a synthetic cryptographic replacement or claim the missing original ledger has been validated.

**Stop point:** reconcile the original `succession492.py` source, its transitively imported modules, and historical provenance in the repository before rerunning the 610→612 integration. The SAPPHON-612 implementation is published but **not qualified**. Local SAPPHON-611 transport 14/14 remains a separate verified result and must not be conflated with this test.
