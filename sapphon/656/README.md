# SAPPHON-656 — signed retained checkpoint branch selection

A separately supplied 655 checkpoint sequence, digest and predecessor
are compared against all candidate signed witness journals. The complete
655 chain is verified under the exact enrolled witness key, and the terminal
original signed bytes are checked against the retained 654 checkpoint.

Every candidate is audited independently; only **one unique** candidate
matching the pinned highwater is selected. Nonmatching signed forks,
restored older histories, replaced witness keys, wrong predecessors,
duplicated candidates and changed reconciliation pins are rejected.

The eight 656 tests use local fixture keys and local journals.
**They do not establish independent external custody, hardware crash
durability, GitHub Pages publication, or actual out-of-band retention.**

**Independent finality: HOLD.**
