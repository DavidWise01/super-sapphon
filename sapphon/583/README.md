# SAPPHON-583 — Atomic Read-Nonce Admission & Retained Highwater

**Qualification:** 15/15 new tests PASS in two completed warning-as-error batches (8+7). Inherited SAPPHON-581 regression log reports 15/15 PASS, although the command wrapper subsequently reported a timeout; see `inherited583.log`. **AUTHORITY HOLD** remains in force.

## Architecture

`atomic583.py` replaces SAPPHON-582's sequential writes to `reads` and a second anchor database with a single SQLite `BEGIN IMMEDIATE` transaction. Each successful historical read inserts the consumed nonce, original signed response, and a signed predecessor-bound `atomic_anchors` certificate before committing. A preadmission audit requires complete correspondence between the original response bytes, signed inventory chain, and verifier-supplied historical tip.

The 15 adversarial tests include two actual child-process `os._exit(83)` interruptions: after inserting `reads` but before inserting the anchor, and after inserting the anchor but before `COMMIT`. SQLite rolls back both writes; the original challenge can then be admitted after restart. Deletion, corruption, wrong signing identity, unexpected floor tip, and replay are denied. Deliberate counterexample: jointly deleting reads and anchors **and** losing the original verifier pin permits alternate empty history.

## Reproduction

```sh
python -W error::ResourceWarning run583.py 0 8
python -W error::ResourceWarning run583.py 8 15
python -W error::ResourceWarning test_provision581.py
sha256sum -c SHA256SUMS
```

## Limitations

- This is atomicity in **one SQLite database**, not distributed atomicity across host administrators.
- No separately operated custody service, physical power-loss/fdatasync durability proof, or GitHub Pages deployment is established.
- `inherited583.log` contains the complete 15/15 test PASS summary, but the execution wrapper reported a timeout; do not describe that command as unconditionally clean.
- Retained historical verifier pins remain necessary; losing both tables and all pins defeats rollback detection.

## Next natural bound — SAPPHON-584

**Protected External Atomic-Inventory Pin & Independent Readback:** connect the atomic checkpoint to a separately enrolled surviving historical witness, preserve its original signing identity across restart, and challenge origin replacement without silent recovery.

*Three records commit as one. Six boundaries authenticate original read history. Nine witnesses refuse reconstructed ancestry.*

**Hegemonic. Diodic. Temporal.**
