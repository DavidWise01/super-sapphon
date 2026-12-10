"""SAPPHON-673: eight one-use acknowledged recovery-branch controls."""
import unittest
from test_selection672 import Selection672Tests
from test_acknowledgments671 import A1,A2
from test_admission669 import CH1 as R1
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from acknowledgments671 import Acknowledgments671
from admission673 import Admission673

N1="custodian-673-pinned-ack-admission-001"
N2="custodian-673-pinned-ack-admission-002"

class Admission673Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Selection672Tests("test_493_exact_signed_original_after_restart")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.fx.path.parent/"admission673.db"
        self.ledger=Admission673(self.path,self.fx.fx.fx.fixture.ledger)
        self.addCleanup(lambda:self.ledger.close())
    def admit(self,nonce=N1,paths=None,previous=GENESIS,highwater=None,
              original=None,commitment=None):
        x=self.fx;f=x.fx
        return self.ledger.admit(nonce,paths if paths is not None else [f.path],
            1,highwater if highwater is not None else x.first["highwater"],
            previous,A1,R1,
            commitment if commitment is not None else f.first_admission["commitment"],
            f.first_admission["highwater"],
            original if original is not None else f.fx.original())
    def restart(self):
        self.ledger.close()
        self.ledger=Admission673(self.path,self.fx.fx.fx.fixture.ledger)
    def test_501_exact_first_acknowledgment_admission(self):
        result=self.admit()
        self.assertEqual(self.ledger.audit(),1)
        self.assertEqual(result["independent_finality"],"HOLD")
    def test_502_challenge_replay_after_restart_denied(self):
        self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):self.admit()
    def test_503_other_challenge_same_highwater_denied(self):
        self.admit()
        with self.assertRaisesRegex(Hold,"already admitted"):self.admit(N2)
    def test_504_exact_original_signed_bytes_after_restart(self):
        result=self.admit();self.restart()
        got=self.ledger.recover(N1,result["commitment"],result["highwater"],
                                self.fx.fx.fx.original())
        self.assertEqual(got["original"],self.fx.fx.fx.original())
    def test_505_forged_retained_admission_commitment_denied(self):
        result=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"signed admission mismatch"):
            self.ledger.recover(N1,"f"*64,result["highwater"],self.fx.fx.fx.original())
    def test_506_competing_predecessor_refused(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(previous="f"*64)
        self.assertEqual(self.ledger.audit(),0)
    def test_507_competing_valid_acknowledgment_history_refused(self):
        x=self.fx.fx
        path=x.path.parent/"fork673.db"
        other=Acknowledgments671(path,x.fx.fixture.ledger)
        try:other.consume(A2,R1,x.first_admission["commitment"],
                          x.first_admission["highwater"],x.fx.original(),GENESIS)
        finally:other.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(paths=[path])
        self.assertEqual(self.ledger.audit(),0)
    def test_508_signed_original_tampering_denied(self):
        self.admit()
        self.ledger.db.execute("UPDATE admissions SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.ledger.audit()

if __name__=="__main__":
    unittest.main(verbosity=2)
