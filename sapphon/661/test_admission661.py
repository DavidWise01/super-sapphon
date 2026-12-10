"""SAPPHON-661: eight distinct one-use branch-admission challenges."""
import unittest
from test_selection660 import Selection660Tests
from test_acknowledgments659 import A1,A2,T1
from acknowledgments659 import Acknowledgments659
from admission661 import Admission661
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw

TOKEN1="custodian-661-one-use-selection-001"
TOKEN2="custodian-661-one-use-selection-002"

class Admission661Tests(unittest.TestCase):
    def setUp(self):
        self.fixture=Selection660Tests("test_397_exact_checkpoint_after_restart")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.path=self.fixture.fixture.root/"selection661.db"
        self.ledger=Admission661(self.path,self.fixture.admissions)
        self.addCleanup(lambda:self.ledger.close())
    def admit(self,token=TOKEN1,candidates=None,checkpoint=None,
              previous=GENESIS,original=None,admission_commitment=None):
        f=self.fixture
        return self.ledger.admit(token,candidates if candidates is not None else [f.ack_path],
                1,checkpoint if checkpoint is not None else f.first_ack["highwater"],
                previous,A1,admission_commitment if admission_commitment is not None else f.first_admission["commitment"],
                f.fixture.tip1,original if original is not None else raw(f.fixture.record1))
    def restart(self):
        self.ledger.close()
        self.ledger=Admission661(self.path,self.fixture.admissions)

    def test_405_first_selection_commits_exact_bytes(self):
        result=self.admit()
        self.assertEqual(self.ledger.audit(),1)
        self.assertEqual(result["checkpoint"],self.fixture.first_ack["highwater"])

    def test_406_same_token_replay_cross_session_denied(self):
        self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"replay"):self.admit()

    def test_407_new_token_same_checkpoint_denied(self):
        self.admit()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit(token=TOKEN2)

    def test_408_exact_original_recovered_after_restart(self):
        result=self.admit();self.restart()
        got=self.ledger.recover(TOKEN1,result["commitment"],result["checkpoint"])
        self.assertEqual(got["original"],raw(self.fixture.fixture.record1))

    def test_409_forged_retained_selection_pin_denied(self):
        result=self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"commitment mismatch"):
            self.ledger.recover(TOKEN1,"f"*64,result["checkpoint"])

    def test_410_wrong_predecessor_refused(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(previous="f"*64)
        self.assertEqual(self.ledger.audit(),0)

    def test_411_competing_digest_branch_refused(self):
        f=self.fixture;forkpath=f.fixture.root/"fork661.db"
        fork=Acknowledgments659(forkpath,f.admissions)
        try:fork.consume(A2,T1,f.first_admission["commitment"],
              f.fixture.tip1,raw(f.fixture.record1),GENESIS)
        finally:fork.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit(candidates=[forkpath])
        self.assertEqual(self.ledger.audit(),0)

    def test_412_retained_original_byte_tampering_denied(self):
        self.admit()
        self.ledger.db.execute("UPDATE selections SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.ledger.audit()

if __name__=="__main__":
    unittest.main(verbosity=2)
