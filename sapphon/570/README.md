# SAPPHON-570 — Atomic Remote Receipt Admission & Consumed-Nonce Inventory Floor

**New qualification: 14/14 PASS** (`python -W error::ResourceWarning test_atomic570.py`). The broader inherited SAPPHON-569 test class timed out after 26 observed PASS entries; it is **not** a completed regression.

## Protocol

`atomic570.py` adds `AtomicCustodian570`, a local SQLite transactional authority that atomically records the detached nonce-consumption record and the original signed floor receipt on the **same database connection**. A `BEGIN IMMEDIATE` / `COMMIT` encloses both inserts. If the child process exits after the first insert but before the second, the SQLite transaction rolls back both writes. This is proven by an actual `os._exit(70)` process test followed by exact-nonce retry and verification.

It audits inventory linkage between `consumed` and `originals`, including request digest, original signed history, floor tip, enrollment, response bytes, and signature. Recovery remains authenticated via SAPPHON-569's mTLS recovery path and never silently synthesizes a lost receipt.

## Security boundaries

- **PASS**: 14 new tests, including real mid-transaction process termination, restart readback, exact-byte recovery, duplicate nonce rejection, receipt deletion, consumed-nonce deletion, tampering, and service outage.
- **HOLD**: the `consumed` and `originals` rows can be deleted together by a shared administrator without a surviving external inventory pin. A deliberately retained test documents this.
- **HOLD**: client journal and custodian DB are separate transaction domains. No distributed atomicity, independent administration or physical power-loss durability is proven.
- **UNQUALIFIED**: complete inherited regression timed out; see `inherited570.log` for partial evidence.

## Run

```bash
python -W error::ResourceWarning test_atomic570.py
python -W error::ResourceWarning -m unittest -v test_recovery569.Recovery569Tests
```

The second command may take significant time and did not complete in this release run.

**Next natural bound: SAPPHON-571 — Retained Atomic Inventory Tip & Surviving Cross-Custodian Verification.**

Hegemonic. Diodic. Temporal.