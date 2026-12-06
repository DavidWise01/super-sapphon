# SAPPHON-535 — Concurrent Consumption Admission & Retained Observation

**Phase CLXV · 2026-12-06 · AUTHORITY HOLD**

## Reproducible local qualification

**98/98 focused tests PASS** (20 SAPPHON-531, 14 SAPPHON-532, 16 SAPPHON-533, 18 SAPPHON-534, and 30 SAPPHON-535 including 18 adapted inherited tests and 12 new cases). See `tests535.log`.

The initial broad automatic test-discovery command ran **158 tests with 2 errors** in the older `Nonce533Tests` readback assumptions (`KeyError: 'retained_tip'`). Those inherited cases are superseded by the explicit qualified classes, but that broad discovery run is **not PASS**. Do not present it as full-regression clearance.

Run the exact focused qualification:

```bash
python -m unittest test_anchor531.Anchor531Tests test_handoff532.Handoff532Tests test_nonce533.Consumption533Tests test_external534.External534Tests test_concurrent535.Concurrent535Tests -v
sha256sum -c SHA256SUMS
```

## Newly implemented

- `Witness535` retains **exact SAPPHON-534 signed external pin certificates** in a third SQLite file, chained to an independently keyed signed witness observation per ordinal.
- `Custodian535` compares the local consumed sequence, signed external pins, and signed witness chain before admission. The same-host `flock` serializes cooperating cross-connection writers across local and external transactions.
- Fresh nonces are admitted once. Four concurrent duplicate submissions admit exactly one; five distinct concurrent submissions admit exactly five original receipts.
- Interrupt-after-local and interrupt-after-external checkpoints leave admission on HOLD until an explicit, bounded replay of the **original** persisted receipt or pin. Replay never signs a replacement nonce-consumption certificate.
- An origin-signed readback uses a fresh nonce and does not alter any of the three ledgers. A surviving witness detects simultaneous erasure of the first two ledgers.

## Unresolved boundaries

1. **Shared administrative root controls all three SQLite files and signing keys.** A three-ledger rollback counterexample is explicitly reproduced and accepted by the local reference. This is **not independent custodial finality**.
2. The filesystem lock serializes **cooperating, same-host instances only**, not untrusted writers or separate hosts. It is not a multi-host consensus or atomic distributed transaction. Power-loss durability is untested.
3. The exact independently administered remote deployment, external enrollment pins, and complete SAPPHON-521/522 live source-to-finality integration remain unverified.
4. Crash recovery is explicit and bounded; no automatic historical repair is authorized. A simultaneous loss of local, external and witness records cannot be distinguished from an original empty state by these local records alone.
5. The test is a Python Linux reference; Rust migration and hosted GitHub Pages qualification are unverified.

## Next natural bound — SAPPHON-536

**Independent administrator escrow, sealed witness enrollment and cross-host readback.** Require administrator-independent signed historical checkpoints before permitting further one-use admission; challenge full local replacement against independently retained head evidence.

**Hegemonic. Diodic. Temporal.**