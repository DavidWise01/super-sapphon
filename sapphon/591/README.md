# SAPPHON-591 — Witness-Signed Reconciliation Highwater

**Status: AUTHORITY HOLD; tests committed but NOT executed in this session.**

Extends SAPPHON-590 with a separate signer key, signed checkpoint sequence, custody count, reconciliation count, custody tip, recovery tip, and SHA-256 predecessor checkpoint digest. The fresh verifier requires both the entire chronological signed checkpoint list and the expected latest digest supplied by its caller. It then reopens and validates the original source and the SAPPHON-589 custody ledger.

Test design: eight SAPPHON-591 cases: valid signing; substituted retained digest; foreign signer; count rollback; forged predecessor; missing ancestry; missing custody receipt; create-only export. Do not report PASS without executing all tests using actual repository import dependencies.

To run, configure PYTHONPATH with the original SAPPHON-492/574/584/585/588/589/590 module directories and this directory, then run `python sapphon/591/test_highwater591.py`.

**Residual boundaries:** witness signing keys may share one administrator with original/custody keys. `retain_create_only` creates an ordinary local file; not independent immutable storage. Caller-provided signed history and expected latest digest are not themselves independently attested by this module. Snapshot reads of different SQLite files are not distributed atomic. Power-loss durability, access-control enforcement, and remote readback are not qualified.

**Next: SAPPHON-592** — authenticated separately administered witness endpoint and independently retained highwater, rejecting a substituted source/custody genesis after restart.

Finality => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
