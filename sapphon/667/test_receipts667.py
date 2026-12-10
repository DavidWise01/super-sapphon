"""SAPPHON-667: eight tests of original signed recovery receipt succession."""
import unittest
from test_recovery666 import Recovery666Tests
from test_admission665 import N1,N2
from test_acknowledgments663 import CH2
from test_admission661 import TOKEN2
from checkpoint619 import GENESIS
from dual_highwater614 import Hold,raw
from receipts667 import Receipts667

C1="custodian-667-recovered-receipt-001"
C2="custodian-667-recovered-receipt-002"

class Receipts667Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery666Tests("test_445_precommit_hard_exit_rolls_back")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.admission=self.fx.admit666()
        self.path=self.fx.f.path.parent/"receipts667.db"
        self.chain=Receipts667(self.path,self.fx.f.ledger)
        self.addCleanup(lambda:self.chain.close())
    def first(self,challenge=C1,nonce=N1,commitment=None,ack=None,
              original=None,previous=GENESIS):
        return self.chain.consume(challenge,nonce,
            commitment if commitment is not None else self.admission["commitment"],
            ack if ack is not None else self.admission["highwater"],
            original if original is not None else self.fx.original(),previous)
    def restart(self):
        self.chain.close()
        self.fx.reopen666()
        self.chain=Receipts667(self.path,self.fx.f.ledger)
    def second(self,previous):
        # A second valid signed original advances 655, 659, 662 and 663 first.
        x=self.fx.f.fixture
        ack663=x.fx
        second663=ack663.second(x.first["highwater"])
        row=ack663.chain.db.execute("""SELECT admission_commitment,
             acknowledgment_checkpoint,original FROM records WHERE sequence=2""").fetchone()
        receipt=self.fx.f.ledger.interruptible_admit(
            N2,[ack663.path],2,second663["highwater"],x.first["highwater"],
            CH2,TOKEN2,row[0],row[1],row[2])
        return self.chain.consume(C2,N2,receipt["commitment"],
             second663["highwater"],row[2],previous)
    def test_453_one_exact_signed_receipt(self):
        got=self.first()
        self.assertEqual(self.chain.latest(),(1,got["highwater"]))
    def test_454_two_successive_original_receipts(self):
        first=self.first()
        second=self.second(first["highwater"])
        self.assertEqual(self.chain.latest(),(2,second["highwater"]))
    def test_455_replayed_challenge_after_restart_denied(self):
        first=self.first();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.first(previous=first["highwater"])
    def test_456_fresh_challenge_same_admission_denied(self):
        first=self.first()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.first(challenge=C2,previous=first["highwater"])
    def test_457_exact_original_readback_after_restart(self):
        first=self.first();self.restart()
        result=self.chain.recover(1,first["highwater"],C1,self.admission["commitment"])
        self.assertEqual(result["original"],self.fx.original())
    def test_458_stale_retained_highwater_denied(self):
        self.first();self.restart()
        with self.assertRaisesRegex(Hold,"highwater rollback"):
            self.chain.recover(1,GENESIS,C1,self.admission["commitment"])
    def test_459_competing_predecessor_denied(self):
        first=self.first()
        with self.assertRaisesRegex(Hold,"predecessor mismatch"):
            self.second(GENESIS)
        self.assertEqual(self.chain.latest()[0],1)
    def test_460_retained_signed_original_tampering_denied(self):
        self.first()
        self.chain.db.execute("UPDATE receipts SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaises(Hold):self.chain.latest()

if __name__=="__main__":
    unittest.main(verbosity=2)
