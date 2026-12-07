"""SAPPHON-590: restart-only verification of the SAPPHON-589 custody boundary.

This is a *reference qualification harness*, not independent finality.
The original recovery source is immutable in this operation.
"""
import sqlite3
from contextlib import closing
from succession492 import Hold, ZERO
from reconcile589 import PendingReconciliation589

PROTO = "SAPPHON-590-hard-exit-reconciliation-v1"

def restart_audit(path, custodian_key, anchor_public, enrollment_tip, floor_tip,
                  origin_public, response_public, retained_tip, source_path,
                  retained_reconciliation_count):
    """Verifier must supply the tip retained outside the custody SQLite database."""
    checker = PendingReconciliation589(
        path, custodian_key, anchor_public, enrollment_tip, floor_tip,
        origin_public, response_public, retained_tip)
    state = checker.audit_reconciliation()
    if not isinstance(retained_reconciliation_count, int) or retained_reconciliation_count < 0:
        raise Hold('missing external reconciliation count')
    if state['reconciliation_count'] != retained_reconciliation_count:
        raise Hold('externally retained reconciliation count mismatch')
    source = checker.check_source(source_path)
    if state['custody_tip'] != source['custody_tip']:
        raise Hold("restarted ancestry mismatch")
    with closing(sqlite3.connect(path)) as db:
        rows = db.execute(
            "SELECT nonce, recovery_nonce, custody_tip FROM reconciliation589 ORDER BY rowid"
        ).fetchall()
        if len(rows) != state["reconciliation_count"]:
            raise Hold("reconciliation row count mismatch")
        if len({r[0] for r in rows}) != len(rows) or len({r[1] for r in rows}) != len(rows):
            raise Hold("duplicate consumed challenge or original recovery")
        if rows and rows[-1][2] != retained_tip:
            raise Hold("retained custody highwater mismatch")
    return state

def assert_unacknowledged(path, retained_tip):
    """After a pre-commit kill there must be no phantom custody acknowledgment."""
    with closing(sqlite3.connect(path)) as db:
        count = db.execute("SELECT COUNT(*) FROM pin_succession588").fetchone()[0]
        reconciled = db.execute("SELECT COUNT(*) FROM reconciliation589").fetchone()[0]
    if count or reconciled or retained_tip != ZERO:
        raise Hold("phantom acknowledgment across pre-commit crash")
    return True
