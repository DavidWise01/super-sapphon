"""SAPPHON-677: eight cross-session local pin succession controls."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint676 import make_checkpoint,GENESIS
from test_checkpoint676 import Checkpoint676Tests
from succession677 import Succession677

class Succession677Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Checkpoint676Tests("test_525_signed_checkpoint_exact_original")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.path.parent/"pins677.db"
        self.ledger=Succession677(self.path)
        self.addCleanup(self.ledger.close)
    def restart(self):
        self.ledger.close();self.ledger=Succession677(self.path)
    def admit(self,seq=1,previous=GENESIS,tip=GENESIS,pin=None):
        return self.ledger.admit(self.fx.fx.fx.path,pin or self.fx.pin,
            self.fx.path,self.fx.public,self.fx.digest,tip,seq,previous)
    def advance(self,previous):
        self.fx.checkpoint=make_checkpoint(self.fx.pin,self.fx.signer,2,previous)
        self.fx.save()
    def test_533_first_checkpoint_exact_pin(self):
        self.assertEqual(self.admit()["sequence"],1)
    def test_534_cross_session_expected_tip_retained(self):
        result=self.admit();self.restart()
        self.assertEqual(self.ledger.audit(result["tip"])["sequence"],1)
    def test_535_replayed_checkpoint_denied(self):
        result=self.admit()
        with self.assertRaisesRegex(Hold,"stale"):
            self.admit(tip=result["tip"])
    def test_536_valid_second_checkpoint_succeeds(self):
        first=self.admit();self.advance(first["tip"])
        second=self.admit(2,first["tip"],first["tip"])
        self.assertEqual(self.ledger.audit(second["tip"])["sequence"],2)
    def test_537_stale_external_pin_denied(self):
        first=self.admit()
        with self.assertRaisesRegex(Hold,"externally expected tip mismatch"):
            self.admit(tip=GENESIS)
    def test_538_competing_predecessor_denied(self):
        first=self.admit();self.advance("f"*64)
        with self.assertRaisesRegex(Hold,"competing predecessor"):
            self.admit(2,"f"*64,first["tip"])
    def test_539_mutated_history_denied(self):
        first=self.admit()
        self.ledger.db.execute("UPDATE pins SET commitment=? WHERE seq=1",("f"*64,))
        with self.assertRaisesRegex(Hold,"retained history altered"):
            self.ledger.audit(first["tip"])
    def test_540_deleted_history_external_tip_denied(self):
        first=self.admit()
        self.ledger.db.execute("DELETE FROM pins WHERE seq=1")
        with self.assertRaisesRegex(Hold,"externally expected tip mismatch"):
            self.ledger.audit(first["tip"])
if __name__=="__main__":unittest.main(verbosity=2)
