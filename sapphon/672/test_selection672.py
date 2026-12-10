"""SAPPHON-672 eight exact highwater, fork and signed-original controls."""
import unittest
from test_acknowledgments671 import Acknowledgments671Tests,A1,A2
from test_admission669 import CH1 as R1
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from acknowledgments671 import Acknowledgments671
from selection672 import select_acknowledgment672

class Selection672Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Acknowledgments671Tests("test_485_exact_signed_original_acknowledged")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.first=self.fx.first()
    def select(self,paths=None,n=1,tip=None,previous=GENESIS,
               challenge=A1,recovery_challenge=R1,commitment=None,
               receipt=None,original=None):
        f=self.fx
        return select_acknowledgment672(
            f.fx.fixture.ledger,paths if paths is not None else [f.path],n,
            tip if tip is not None else self.first["highwater"],
            previous,challenge,recovery_challenge,
            commitment if commitment is not None else f.first_admission["commitment"],
            receipt if receipt is not None else f.first_admission["highwater"],
            original if original is not None else f.fx.original())
    def test_493_exact_signed_original_after_restart(self):
        self.fx.restart()
        result=self.select()
        self.assertEqual(result["original"],self.fx.fx.original())
        self.assertEqual(result["independent_finality"],"HOLD")
    def test_494_empty_restored_journal_refused(self):
        path=self.fx.path.parent/"empty672.db"
        j=Acknowledgments671(path,self.fx.fx.fixture.ledger);j.close()
        self.assertEqual(self.select(paths=[path,self.fx.path])["refused"],1)
    def test_495_competing_valid_history_refused(self):
        path=self.fx.path.parent/"competing672.db"
        j=Acknowledgments671(path,self.fx.fx.fixture.ledger)
        try:
            j.consume(A2,R1,self.fx.first_admission["commitment"],
                      self.fx.first_admission["highwater"],self.fx.fx.original(),GENESIS)
        finally:j.close()
        self.assertEqual(self.select(paths=[path,self.fx.path])["refused"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select(paths=[path])
    def test_496_stale_checkpoint_after_second_successor_refused(self):
        second=self.fx.second(self.first["highwater"])
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select()
        row=self.fx.chain.db.execute("""SELECT challenge,recovery_challenge,
               admission_commitment,receipt_highwater,original,previous
               FROM acknowledgments WHERE sequence=2""").fetchone()
        result=self.select(n=2,tip=second["highwater"],
                           challenge=row[0],recovery_challenge=row[1],
                           commitment=row[2],receipt=row[3],original=row[4],
                           previous=row[5])
        self.assertEqual(result["sequence"],2)
    def test_497_conflicting_predecessor_refused(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select(previous="f"*64)
    def test_498_substituted_signed_original_denied(self):
        with self.assertRaises(Hold):
            self.select(original=b"{}")
    def test_499_forged_recovery_admission_commitment_denied(self):
        with self.assertRaises(Hold):
            self.select(commitment="f"*64)
    def test_500_duplicate_candidate_paths_denied(self):
        with self.assertRaisesRegex(Hold,"duplicate candidate"):
            self.select(paths=[self.fx.path,self.fx.path])

if __name__=="__main__":
    unittest.main(verbosity=2)
