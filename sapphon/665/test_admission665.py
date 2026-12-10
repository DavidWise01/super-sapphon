"""SAPPHON-665 eight self-contained local one-use admission tests."""
import unittest
from test_selection664 import Checkpoint664Tests
from test_acknowledgments663 import CH1,CH2
from test_admission661 import TOKEN1
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from acknowledgments663 import Acknowledgments663
from admission665 import Admission665

N1="custodian-665-selection-nonce-001"
N2="custodian-665-selection-nonce-002"

class Admission665Tests(unittest.TestCase):
    def setUp(self):
        self.fixture=Checkpoint664Tests("test_429_exact_pinned_checkpoint_after_restart")
        self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.path=self.fixture.fx.path.parent/"selection665.db"
        self.ledger=Admission665(self.path,self.fixture.fx.f.fixture.ledger)
        self.addCleanup(lambda:self.ledger.close())
    def admit665(self,nonce=N1,paths=None,previous=GENESIS,
                 highwater=None,original=None,commitment=None):
        x=self.fixture;f=x.fx
        return self.ledger.admit(nonce,paths if paths is not None else [f.path],
            1,highwater if highwater is not None else x.first["highwater"],
            previous,CH1,TOKEN1,commitment if commitment is not None else f.committed["commitment"],
            f.committed["checkpoint"],original if original is not None else f.f.signed())
    def restart665(self):
        self.ledger.close()
        self.ledger=Admission665(self.path,self.fixture.fx.f.fixture.ledger)
    def test_437_exact_one_use_admission(self):
        result=self.admit665()
        self.assertEqual(self.ledger.audit(),1)
        self.assertEqual(result["independent_finality"],"HOLD")
    def test_438_nonce_replay_after_restart_denied(self):
        self.admit665();self.restart665()
        with self.assertRaisesRegex(Hold,"nonce replay"):self.admit665()
    def test_439_new_nonce_same_highwater_denied(self):
        self.admit665()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit665(N2)
    def test_440_original_signed_bytes_recovered_after_restart(self):
        result=self.admit665();self.restart665()
        got=self.ledger.recover(N1,result["commitment"],result["highwater"],self.fixture.fx.f.signed())
        self.assertEqual(got["original"],self.fixture.fx.f.signed())
    def test_441_wrong_retained_commitment_denied(self):
        result=self.admit665();self.restart665()
        with self.assertRaisesRegex(Hold,"commitment mismatch"):
            self.ledger.recover(N1,"f"*64,result["highwater"],self.fixture.fx.f.signed())
    def test_442_competing_predecessor_denied(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit665(previous="f"*64)
        self.assertEqual(self.ledger.audit(),0)
    def test_443_competing_valid_branch_denied(self):
        x=self.fixture.fx;forkpath=x.path.parent/"fork665.db"
        fork=Acknowledgments663(forkpath,x.f.fixture.ledger)
        try:fork.consume(CH2,TOKEN1,x.committed["commitment"],
                         x.committed["checkpoint"],x.f.signed(),GENESIS)
        finally:fork.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit665(paths=[forkpath])
        self.assertEqual(self.ledger.audit(),0)
    def test_444_retained_signed_bytes_tampered_denied(self):
        self.admit665()
        self.ledger.db.execute("UPDATE selected SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.ledger.audit()

if __name__=="__main__":unittest.main(verbosity=2)
