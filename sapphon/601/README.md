# SAPPHON-601 — Original SAPPHON-598 Readback + Two Signed Witness Challenges

**AUTHORITY HOLD — implementation and 12 cross-lineage test cases committed; SAPPHON-601 native execution NOT VERIFIED.**

## Real source integration, not regenerated fixtures

`original_readback601.py` reads an existing SAPPHON-598 `accepted598` SQLite database in URI `mode=ro`. It calls the **original SAPPHON-598 `ExternalAcceptance598._audit`** against an externally provided accepted highwater and enrolled keeper/adopter/verifier keys. It extracts the **exact stored original acceptance certificate bytes**, checks canonical identity using both original `succession492` and SAPPHON-600 canonicalizers and checks both digest implementations match the externally retained highwater. It will not silently create an empty database or sign a replacement original.

The previously committed SAPPHON-600 `Witness600` logic can then admit the original accepted certificate into two witness journals, requiring each witness to own a distinct enrolled Ed25519 key and historical witness-tip commitment. **These two witness journals remain LOCAL in this reference implementation**; no network endpoint, remote process, or independent administration has been demonstrated.

## Authenticated one-use readback

`ChallengeWitness601` issues a witness-signed response to a **verifier-signed**, identity-bound readback request that carries the expected witness highwater, expected challenge-transcript highwater, trust enrollment digest and a 64-hex nonce. The witness consumes the nonce and persists the signed response together in **one SQLite transaction**. Readback transcripts are checked against independently caller-retained expected transcript tips upon restart. Missing, erased, forged or stale transcripts HOLD. Both new responses must be verified by `verify_pair601`, which requires **explicit enrolled verifier and witness public keys**, the original keeper highwater, independent historical witness tips, exact source-byte parity and matching signed response hashes.

## Native qualification specification

`test_original_readback601.py` defines 12 selected cases:
1. SAPPHON-598 original database audit + byte parity.
2. Dual enrolled, signed one-use readback.
3. Replay rejection.
4. Retained transcript-tip restart.
5. Deleted transcript rejection.
6. Changed original keeper acceptance rejection.
7. Absent original keeper acceptance rejection.
8. Missing second witness rejection.
9. Forged signed challenge rejection.
10. Altered external source-tip rejection.
11. Exception before commit leaves no consumed nonce.
12. POSIX hard-exit before commit leaves no consumed nonce.

The test fixture extends the **actual SAPPHON-598 acceptance test lineage**, rather than constructing only synthetic SAPPHON-598-shaped signed records. It requires all inherited Python files exposed by PYTHONPATH for SAPPHON-492, 574, 584, 585, 588, 589, 590, 591, 592, 593, 594, 595, 596, 597, 598, 600 and 601, plus `cryptography`.

Run:

```bash
python sapphon/601/test_original_readback601.py
```

**Actual SAPPHON-601 test results: NOT EXECUTED in this turn.** GitHub clone access from the local container failed due to DNS. The 15/15 SAPPHON-600 local tests were rerun and passed; that does **not** prove the new SAPPHON-601 integration.

## Known limitations

- **Remote** witness signing, transport authentication, live remote acquisition and independently retained historical source checkpoints have not been implemented. The Python class is a local transport-neutral reference adapter.
- Distinct local signing keys and databases do not prove independent custody. A single operator could still control both witness services, all witness private keys and externally supplied pins.
- A witness challenge response is locally durable to SQLite's transaction boundary, but a crash after commit and before external transcript-tip retention requires separate pending-ack reconciliation. Do not replay an already consumed challenge.
- POSIX process exit is not sudden hardware power-loss testing, and no network or multi-database atomicity is claimed.
- The cross-protocol digest parity condition is deliberately fail-closed. A difference between `succession492` and SAPPHON-600's canonicalization or Ed25519 format must be diagnosed and resolved through an explicit, authenticated migration, never silently converted.
- Native test execution and hosted GitHub Pages remain unverified.

## Next natural bound — SAPPHON-602

**Externally Retained Dual-Challenge Highwater and Authenticated Response-Loss Reconciliation.** Preserve original signed witness challenge responses across post-commit acknowledgment loss; reconcile each against independently retained predecessor transcript tips without consuming a second nonce. Add real cross-process and authenticated remote-source coverage, keeping independent finality HOLD until two actual administrative custodians can be verified.

`FINALITY => ORIGINAL AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY`.
