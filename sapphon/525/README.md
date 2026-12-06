# SAPPHON-525 — Historical Witness Admission & Three-Ledger Rollback

**Phase CLV · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **18/18** focused SAPPHON-525 local tests PASS (`python -m unittest test_external525.CrossUid525Tests -v`).
- Includes ten inherited SAPPHON-524 cases adapted to the new pin/checkpoint/witness service, plus eight SAPPHON-525-specific cases (the original joint rollback case is modified to expect HOLD).
- Separate local service UIDs: pin 65522, checkpoint 65523, historical witness 65524; highwater test caller UID 65521.
- The local baseline pin/checkpoint suites were previously qualified in SAPPHON-524. This phase does **not** run full live SAPPHON-521/522 source-to-original acquisition end to end.

## Protocol changes

`external525.py` adds a historical witness service with an append-only signed SQLite ledger storing the **exact SAPPHON-524 checkpoint certificate**, its SHA-256 digest, pin digest, token, previous tip, and new tip. The witness independently signs an acknowledgment and nonce-bound tip response. A protected pin service queries this witness before admitting tip reads or new pins. A single interrupted checkpoint-to-witness transfer can be recovered by requesting the original checkpoint receipt with a fresh signed nonce and verifying it against the original pin acknowledgment. It never synthesizes a replacement historical receipt.

### Qualified cases

- Three-service signed agreement, restart and byte-identical replay.
- Reject stopped checkpoint or historical witness; reject one-sided checkpoint, pin, or external rollback.
- Detect **coordinated pin+checkpoint rollback with surviving historical witness**.
- Recover exactly one original checkpoint committed before the witness anchor.
- Detect certificate substitution, conflicting tokens, unauthorized peer and corrupt historical storage.
- Replaying the same pin certificate returns exactly one stored historical witness row.

### Explicit negative result: shared-root rollback

If root replaces **all three** databases, all three services report the historical ZERO tip. The test `test_17_all_three_ledgers_joint_root_rollback_still_undetected` reproduces this vulnerability. Three Linux UIDs are not independent administration. A host-root compromise can also replace enrollment material. Therefore **independent historical finality remains HOLD**.

No remote-host independent custodian, hardware power-loss, externally notarized tip, native Rust migration, protected end-to-end live source service, production deployment, or GitHub Pages publication has been proven. Source completion sidecars remain non-atomic relative to original reservation rows. 

## Reproduce (test-only root-capable Linux environment)

```bash
python -m unittest test_external525.CrossUid525Tests -v
sha256sum -c SHA256SUMS
```

The tests drop from root into temporary separate Linux UIDs; do not run against production services. The package includes inherited SAPPHON-522–524 dependencies, exact source, tests, logs, and manifest.

## Next natural bound — SAPPHON-526

Provision a physically or administratively independent historical custodian. Pin and highwater admission must verify the *external* signed tip against separately retained history. Test replacement of all local ledgers while the remote witness survives, before asserting any release finality.

**Hegemonic. Diodic. Temporal.**