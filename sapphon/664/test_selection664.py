"""SAPPHON-664: eight explicit retained recovery-acknowledgment controls."""
import unittest
from test_acknowledgments663 import Acknowledgments663Tests,CH1,CH2
from acknowledgments663 import Acknowledgments663
from selection664 import select_recovery_ack
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from test_admission661 import TOKEN1

class Checkpoint664Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Acknowledgments663Tests("test_421_exact_original_acknowledged")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.first=self.fx.first()
    def select(self,paths=None,n=1,tip=None,previous=GENESIS,
               challenge=CH1,token=TOKEN1,commitment=None,checkpoint=None,original=None):
        f=self.fx
        return select_recovery_ack(
            f.f.fixture.ledger,paths if paths is not None else [f.path],n,
            tip if tip is not None else self.first["highwater"],previous,
            challenge,token,commitment if commitment is not None else f.committed["commitment"],
            checkpoint if checkpoint is not None else f.committed["checkpoint"],
            original if original is not None else f.f.signed())
    def test_429_exact_pinned_checkpoint_after_restart(self):
        self.fx.restart()
        found=self.select()
        self.assertEqual(found["original"],self.fx.f.signed())
        self.assertEqual(found["independent_finality"],"HOLD")
    def test_430_empty_restored_journal_refused(self):
        empty=self.fx.path.parent/"empty-664.db"
        journal=Acknowledgments663(empty,self.fx.f.fixture.ledger)
        journal.close()
        self.assertEqual(self.select([empty,self.fx.path])["refused"],1)
    def test_431_competing_valid_digest_branch_refused(self):
        forkpath=self.fx.path.parent/"fork-664.db"
        journal=Acknowledgments663(forkpath,self.fx.f.fixture.ledger)
        try:journal.consume(CH2,TOKEN1,self.fx.committed["commitment"],
                    self.fx.committed["checkpoint"],self.fx.f.signed(),GENESIS)
        finally:journal.close()
        self.assertEqual(self.select([forkpath,self.fx.path])["refused"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select([forkpath])
    def test_432_old_retained_tip_after_second_successor_denied(self):
        second=self.fx.second(self.first["highwater"])
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select()
        row=self.fx.chain.db.execute("""SELECT challenge,admission_token,
            admission_commitment,acknowledgment_checkpoint,original,predecessor
            FROM records WHERE sequence=2""").fetchone()
        found=self.select(n=2,tip=second["highwater"],challenge=row[0],
                 token=row[1],commitment=row[2],checkpoint=row[3],
                 original=row[4],previous=row[5])
        self.assertEqual(found["sequence"],2)
    def test_433_conflicting_historical_predecessor_denied(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select(previous="f"*64)
    def test_434_substituted_original_signed_receipt_denied(self):
        with self.assertRaisesRegex(Hold,"conflict"):
            self.select(original=b"{}")
    def test_435_substituted_admission_commitment_denied(self):
        with self.assertRaises(Hold):
            self.select(commitment="f"*64)
    def test_436_duplicate_candidate_journals_denied(self):
        with self.assertRaisesRegex(Hold,"duplicate candidate"):
            self.select([self.fx.path,self.fx.path])

if __name__=="__main__":
    unittest.main(verbosity=2)
