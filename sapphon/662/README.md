# SAPPHON-662 — crash-interrupted acknowledged branch admission

Tests exact transaction boundaries by terminating a subprocess after
SQLite INSERT but before COMMIT (exit 83), and after COMMIT but before
the admission caller receives acknowledgment (exit 84). A restarted
SAPPHON-661 journal is audited with independently supplied commitment,
acknowledgment highwater and exact original signed witness bytes.

Controls #413–420 test rollback, committed-byte preservation, both forms
of replay, wrong retained commitment, substituted original, repeated
read-only reconciliation and local row tampering.

**Independent finality: HOLD.** Fixture pins are local, not held by a
separate custodian. Process exits do not demonstrate physical power-loss
survival. The separate 658, 659 and 662 databases do not share an atomic
distributed commit.
