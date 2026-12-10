"""Eight SAPPHON-689 signed-witness checkpoint succession controls."""
import unittest
from dual_highwater614 import Hold
from checkpoint676 import GENESIS
from test_checkpoint688 import Checkpoint688Tests
from succession689 import CheckpointSuccession689

NONCE1="sapphon689-checkpoint-challenge-001"
NONCE2="sapphon689-checkpoint-challenge-002"

class Succession689Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Checkpoint688Tests("test_621_separately_retained_signed_checkpoint_readback")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.path.parent/"witness_checkpoint_succession689.db"
        self.ledger=CheckpointSuccession689(self.path)
        self.addCleanup(self.ledger.close)
    def restart(self):
        self.ledger.close();self.ledger=CheckpointSuccession689(self.path)
    def admit(self,nonce=NONCE1,tip=GENESIS,request=None):
        return self.ledger.admit(request if request is not None else self.fx.request(),nonce,tip)
    def test_629_first_authenticated_checkpoint_admission(self):
        entry=self.admit()
        self.assertEqual(self.ledger.audit(entry["tip"])["count"],1)
    def test_630_cross_session_checkpoint_tip_survives(self):
        entry=self.admit();self.restart()
        self.assertEqual(self.ledger.audit(entry["tip"])["count"],1)
    def test_631_duplicate_challenge_after_restart_denied(self):
        entry=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.admit(tip=entry["tip"])
    def test_632_new_challenge_same_checkpoint_denied(self):
        entry=self.admit()
        with self.assertRaisesRegex(Hold,"already admitted"):
            self.admit(NONCE2,entry["tip"])
    def test_633_stale_pinned_predecessor_denied(self):
        self.admit()
        with self.assertRaisesRegex(Hold,"highwater rollback"):
            self.admit(NONCE2,GENESIS)
    def test_634_substituted_signed_checkpoint_denied(self):
        request=self.fx.request()
        request["trusted_checkpoint_sha"]="f"*64
        with self.assertRaisesRegex(Hold,"digest mismatch"):
            self.admit(request=request)
        self.assertEqual(self.ledger.audit()["count"],0)
    def test_635_mutated_retained_record_denied(self):
        entry=self.admit()
        self.ledger.db.execute("UPDATE admissions SET checkpoint_sha=? WHERE ordinal=1",
                               ("f"*64,))
        with self.assertRaisesRegex(Hold,"commitment altered"):
            self.ledger.audit(entry["tip"])
    def test_636_deleted_history_rejected_by_pinned_tip(self):
        entry=self.admit()
        self.ledger.db.execute("DELETE FROM admissions WHERE ordinal=1")
        with self.assertRaisesRegex(Hold,"highwater rollback"):
            self.ledger.audit(entry["tip"])
if __name__=="__main__":unittest.main(verbosity=2)
