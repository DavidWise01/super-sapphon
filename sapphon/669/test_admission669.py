"""SAPPHON-669: eight durable one-use receipt selection adversarial controls."""
import unittest
from test_selection668 import Selection668Tests
from test_receipts667 import C1,C2
from test_admission665 import N1
from receipts667 import Receipts667
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from admission669 import Admission669

CH1="custodian-669-receipt-selection-001"
CH2="custodian-669-receipt-selection-002"

class Admission669Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Selection668Tests("test_461_exact_original_after_restart")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.fx.path.parent/"selection669.db"
        self.ledger=Admission669(self.path,self.fx.fx.fx.f.ledger)
        self.addCleanup(lambda:self.ledger.close())
    def admit(self,challenge=CH1,paths=None,previous=GENESIS,highwater=None,
              original=None,commitment=None):
        x=self.fx;f=x.fx
        return self.ledger.consume(challenge,paths if paths is not None else [f.path],
            1,highwater if highwater is not None else x.first["highwater"],
            previous,C1,N1,commitment if commitment is not None else f.admission["commitment"],
            f.admission["highwater"],
            original if original is not None else f.fx.original())
    def restart(self):
        self.ledger.close()
        self.ledger=Admission669(self.path,self.fx.fx.fx.f.ledger)
    def test_469_exact_first_receipt_admission(self):
        result=self.admit()
        self.assertEqual(self.ledger.audit(),1)
        self.assertEqual(result["independent_finality"],"HOLD")
    def test_470_one_use_challenge_replay_after_restart(self):
        self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):self.admit()
    def test_471_new_challenge_duplicate_highwater_refused(self):
        self.admit()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit(CH2)
    def test_472_exact_signed_original_readback_after_restart(self):
        result=self.admit();self.restart()
        got=self.ledger.recover(CH1,result["commitment"],result["highwater"],
                                self.fx.fx.fx.original())
        self.assertEqual(got["original"],self.fx.fx.fx.original())
    def test_473_forged_retained_admission_pin_denied(self):
        result=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"commitment mismatch"):
            self.ledger.recover(CH1,"f"*64,result["highwater"],self.fx.fx.fx.original())
    def test_474_competing_predecessor_refused(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(previous="f"*64)
        self.assertEqual(self.ledger.audit(),0)
    def test_475_other_valid_receipt_branch_refused(self):
        f=self.fx.fx
        path=f.path.parent/"fork669.db"
        j=Receipts667(path,f.fx.f.ledger)
        try:j.consume(C2,N1,f.admission["commitment"],
                      f.admission["highwater"],f.fx.original(),GENESIS)
        finally:j.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(paths=[path])
        self.assertEqual(self.ledger.audit(),0)
    def test_476_retained_original_bytes_tamper_denied(self):
        self.admit()
        self.ledger.db.execute("UPDATE admissions SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):
            self.ledger.audit()

if __name__=="__main__":
    unittest.main(verbosity=2)
