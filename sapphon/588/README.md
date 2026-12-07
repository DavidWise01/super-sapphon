# SAPPHON-588 — Protected Recovery-Pin Succession & Cross-Process Historical Admission

Status: **17/17 selected tests PASS** (12 new + 5 inherited hard-exit cases). **AUTHORITY HOLD**.

## Scope

The new `PinSuccession588` keeps signed, append-only acknowledgment records in a
separate SQLite custody journal. Each acknowledgment binds a signed original
SAPPHON-585 recovery anchor, the original anchor predecessor and ordinal,
recovery tip, custody predecessor, enrollment tip, floor tip, and retained
custodian signing identity. The custodian checks against an expected historical
custody tip provided by its verifier; the custody database alone cannot prove
rollback resistance.

`server588.py` opens the separate custody journal, validates its signed chain,
obtains the original recovery highwater from that verified chain, and opens the
fresh witness process using that retained tip. The successor checks the entire
original recovery-anchor inventory for exact correspondence. A completed
recovery is acknowledged to custody before returning a successful response.

**Fail-closed gap:** the recovery transaction and custody acknowledgment are
separate commits. If the source commits but the custody acknowledgment does not,
subsequent startup refuses admission. No retrospective repair is performed by
this reference implementation. A trusted externally mediated reconciliation
protocol is a later bound.

## Verification

- `python -W error::ResourceWarning test_succession588.py --start 1 --end 3`: **3/3 PASS**
- `python -W error::ResourceWarning test_succession588.py --start 4 --end 7`: **4/4 PASS**
- `python -W error::ResourceWarning test_succession588.py --start 8 --end 12`: **5/5 PASS**
- `python -W error::ResourceWarning test_crash586.py`: **5/5 PASS**
- Source and test files plus all inherited dependencies are included in the reference ZIP.
- `SHA256SUMS` covers every ZIP payload except itself.

## Unqualified boundaries

The recovery/source transaction and custody acknowledgment are **not distributed-atomic**.
Both SQLite databases and every signing key remain under one test administrator.
There is **no independent custodian, external witness retention, or physical
power-loss verification**. Concurrent processes with stale in-memory pins require
external synchronization; this local reference refuses a stale expected tip.
A coordinated replacement of *both* databases, signer identities, and every
verifier-held historical pin can still establish a false genesis. **AUTHORITY HOLD**.

## Next — SAPPHON-589

Signed, one-use pending-acknowledgment reconciliation for crashes between the
recovery source commit and the custody receipt, preserving original bytes.
