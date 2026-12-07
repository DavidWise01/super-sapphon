# SAPPHON-572 — Pinned Inventory Admission & Historical Readback

**Selected qualification: 35/35 PASS**, with Python `ResourceWarning` converted to errors. New: 18/18; inherited SAPPHON-571: 17/17.

## Implementation

`gate572.py` extends SAPPHON-571's atomic custodian with an explicit verifier-provided `PinnedInventory571` checkpoint. The live mTLS `respond()` path denies admission when no checkpoint has been enrolled. An exact historical checkpoint must match the signed nonce/receipt inventory before the next write. After a successful write, the previous checkpoint becomes stale, so all subsequent admissions HOLD until a successor checkpoint is explicitly acknowledged against the original predecessor tip and exact single-ordinal advancement.

The gate does **not** silently refresh its checkpoint from mutable origin data, reconstruct lost receipts, or repair historical mismatch. Inherited recovery reads remain under their own signed-receipt validation. Bootstrapping a nonempty historical pin in the fixture uses `InventoryCustodian571.issue_atomic` directly, only to prepare fixtures; production bootstrap needs its own independently authenticated enrollment process.

## Threat model and limitations

- **PASS:** pin-required live mTLS admission, stale-writer rejection, explicit next-tip acknowledgment, replay denial, service-side audit, signed historical readback and rollback detection while the enrolled pin survives.
- **HOLD:** independent operator custody, remote pin persistence, crash-atomic cross-domain checkpoint publication, separate-host testing, power-loss durability and recovery of missing pinned identity.
- **Known counterexample:** a shared administrator replacing every trust pin alongside every history can still construct a new alternate genesis. This reference has no independently administered external custodian.
- The local pin is retained in process memory for this reference, not durably across a complete custodian restart. The SAPPHON-573 target is a separately retained, signed, restart-persistent pin handshake.

## Reproduce

```sh
python -W error::ResourceWarning test_gate572.py
python -W error::ResourceWarning test_inventory571.py
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**