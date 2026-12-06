# SAPPHON-533 — Durable Nonce-Consumption Registry

**Phase CLXIII · December 6, 2026 · AUTHORITY HOLD**

## Qualification

**50/50 focused local Python tests PASS**: 20 inherited SAPPHON-531 detached-witness tests, 14 inherited SAPPHON-532 handoff tests, and 16 new SAPPHON-533 consumption tests. The run is an in-process SQLite reference, not an independently hosted administrative or power-loss qualification.

## New boundary

`nonce533.py` extends `HandoffCustodian532` with a signed, hash-chained `consumed` SQLite registry. Each 256-bit nonce is unique; its signed consumption receipt binds ordinal, original challenge digest, enrolled handoff tip, and previous receipt digest. `BEGIN IMMEDIATE` serializes admission; `synchronous=FULL` is enabled. Repeat challenges return HOLD even after restart.

A lost response after a committed consume cannot be resent under the current protocol. The caller may have an ambiguous outcome. SAPPHON-534 should add separate authenticated receipt-recovery challenges without consuming the original nonce again.

## Security boundary

1. Deleting the entire local consumption registry can erase the observed nonce history if there is no externally pinned tip. The 533 test suite explicitly reproduces this counterexample.
2. SQLite durability is not a hardware power-loss or remote retention proof.
3. The Linux UID boundary, mutually authenticated TLS, live original-ledger acquisition, and independent administration are not integrated into the 533 test harness.
4. Concurrent admissions are tested across SQLite connections, but not multi-host independent administrators.
5. The focused 50-test run does not assert the entire historical project regression.

## Reproduce

```sh
python -m unittest test_anchor531.Anchor531Tests test_handoff532.Handoff532Tests test_nonce533.Consumption533Tests -v
sha256sum -c SHA256SUMS
```

The complete source, test suite, inherited dependencies, log and checksum manifest are distributed in `SAPPHON-533-reference.zip`. This README alone does not contain executable source.

## Next natural bound — SAPPHON-534

**Externally Pinned Consumption Tip & Read-only Interrupted-Reply Recovery.** Authenticate a separately retained ordinal/digest floor before acceptance, and provide nonce-bound recovery for the original signed receipt.

**Hegemonic. Diodic. Temporal.**
