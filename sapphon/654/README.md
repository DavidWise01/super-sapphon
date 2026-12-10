# SAPPHON-654 — retained reconciliation consumption

A separate SQLite WAL/FULL journal persists exact signed original receipt
bytes and the verified SAPPHON-653 admission commitment, nonce, sequence,
predecessor, and reconciliation digest in one transaction. On restart, a
caller must present its retained tip; the verifier also rechecks the original
653 admission. Duplicate consumption, competing pins and altered history
are rejected.

Eight new model tests cover first use, two replay forms, restart readback,
stale highwater, substituted admission, conflicting predecessor and altered
signed bytes.

**Limitations:** Trusted tips are test fixtures within GitHub CI, not an
independently operated external custodian. The separate 653 and 654 journals
do not form one distributed atomic transaction. Power-loss and external
custody durability remain unverified.

**Independent finality: HOLD.**
