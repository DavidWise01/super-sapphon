"""SAPPHON-590 POSIX hard-process-exit boundary tests.

Run with the same PYTHONPATH/dependencies as SAPPHON-589.
A forked child exits with os._exit(77); parent performs a fresh SQLite read.
These are process-crash tests, not hardware power-loss tests.
"""
import os
import sqlite3
import unittest
from contextlib import closing
from succession492 import Hold, ZERO, public
from test_reconcile589 import Reconcile589Tests
from crash_replay590 import restart_audit, assert_unacknowledged

@unittest.skipUnless(hasattr(os, "fork"), "POSIX fork required")
class Crash590Tests(Reconcile589Tests):
    def restarted(self, tip):
        return restart_audit(
            self.custody.path, self.custodian_key, public(self.rkey),
            self.enrollment_tip, self.ftip, public(self.origin), public(self.fkey),
            tip, self.pdb)

    def fork_exit(self, callback):
        pid = os.fork()
        if pid == 0:
            try:
                callback()
            except BaseException:
                os._exit(99)
            os._exit(77)
        got, status = os.waitpid(pid, 0)
        self.assertEqual(got, pid)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 77)

    def test_590_01_kill_before_commit_no_phantom(self):
        self.pending()
        challenge = self.challenge()
        def child():
            self.custody._interrupt589 = lambda point: os._exit(77)
            self.reconcile(challenge)
        self.fork_exit(child)
        assert_unacknowledged(self.custody.path, ZERO)
        self.custody._interrupt589 = lambda point: None
        receipt = self.reconcile(challenge)
        self.assertEqual(self.restarted(receipt["body"]["custody_tip"])["count"], 1)

    def test_590_02_ack_committed_response_lost(self):
        self.pending()
        challenge = self.challenge()
        def child():
            self.reconcile(challenge)
            os._exit(77)  # committed in SQLite; reply never leaves child
        self.fork_exit(child)
        with closing(sqlite3.connect(self.custody.path)) as db:
            tip = db.execute("SELECT custody_tip FROM pin_succession588").fetchone()[0]
        self.assertEqual(self.restarted(tip)["reconciliation_count"], 1)
        with self.assertRaises(Hold):
            self.custody.reconcile(self.pdb, challenge)

    def test_590_03_missing_external_tip_holds(self):
        self.pending()
        receipt = self.reconcile()
        with self.assertRaises(Hold):
            self.restarted(ZERO)
        self.assertEqual(self.restarted(receipt["body"]["custody_tip"])["count"], 1)

    def test_590_04_truncated_ack_holds(self):
        self.pending()
        receipt = self.reconcile()
        tip = receipt["body"]["custody_tip"]
        with closing(sqlite3.connect(self.custody.path)) as db:
            db.execute("DELETE FROM reconciliation589")
            db.commit()
        # A missing reconciliation receipt is NOT presently rejected by inherited
        # _audit_reconciliation_db: do not certify this gap as PASS.
        with self.assertRaises(Hold):
            self.restarted(tip)

if __name__ == "__main__":
    unittest.main(verbosity=2)
