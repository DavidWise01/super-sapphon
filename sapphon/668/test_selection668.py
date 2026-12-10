"""SAPPHON-668 eight bounded recovered-receipt history controls."""
import unittest
from test_receipts667 import Receipts667Tests,C1,C2
from receipts667 import Receipts667
from selection668 import select_receipt668
from test_admission665 import N1
from checkpoint619 import GENESIS
from dual_highwater614 import Hold

class Selection668Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Receipts667Tests("test_453_one_exact_signed_receipt")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.first=self.fx.first()
    def select668(self,paths=None,n=1,tip=None,previous=GENESIS,
                  challenge=C1,nonce=N1,commitment=None,ack=None,original=None):
        f=self.fx
        return select_receipt668(
             f.fx.f.ledger, paths if paths is not None else [f.path],n,
             tip if tip is not None else self.first["highwater"],
             previous,challenge,nonce,
             commitment if commitment is not None else f.admission["commitment"],
             ack if ack is not None else f.admission["highwater"],
             original if original is not None else f.fx.original())
    def test_461_exact_original_after_restart(self):
        self.fx.restart()
        got=self.select668()
        self.assertEqual(got["original"],self.fx.fx.original())
        self.assertEqual(got["independent_finality"],"HOLD")
    def test_462_restored_empty_candidate_refused(self):
        path=self.fx.path.parent/"restored-empty-668.db"
        j=Receipts667(path,self.fx.fx.f.ledger);j.close()
        self.assertEqual(self.select668([path,self.fx.path])["refused"],1)
    def test_463_competing_valid_digest_history_refused(self):
        path=self.fx.path.parent/"competing-668.db"
        j=Receipts667(path,self.fx.fx.f.ledger)
        try:
            j.consume(C2,N1,self.fx.admission["commitment"],
                      self.fx.admission["highwater"],self.fx.fx.original(),GENESIS)
        finally:j.close()
        self.assertEqual(self.select668([path,self.fx.path])["refused"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select668([path])
    def test_464_stale_first_tip_after_second_successor_refused(self):
        second=self.fx.second(self.first["highwater"])
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select668()
        row=self.fx.chain.db.execute("""SELECT challenge,admission_nonce,
                     admission_commitment,acknowledgment_highwater,original,previous
                     FROM receipts WHERE sequence=2""").fetchone()
        verified=self.select668(n=2,tip=second["highwater"],challenge=row[0],
                nonce=row[1],commitment=row[2],ack=row[3],
                original=row[4],previous=row[5])
        self.assertEqual(verified["sequence"],2)
    def test_465_wrong_historical_predecessor_refused(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select668(previous="f"*64)
    def test_466_signed_original_substitution_denied(self):
        with self.assertRaises(Hold):
            self.select668(original=b"{}")
    def test_467_wrong_retained_admission_commitment_denied(self):
        with self.assertRaises(Hold):
            self.select668(commitment="f"*64)
    def test_468_duplicate_candidate_denied(self):
        with self.assertRaisesRegex(Hold,"duplicate candidate"):
            self.select668([self.fx.path,self.fx.path])

if __name__=="__main__":
    unittest.main(verbosity=2)
