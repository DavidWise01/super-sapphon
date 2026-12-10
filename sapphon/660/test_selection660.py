"""SAPPHON-660: eight checkpoint and competing-history tests."""
import unittest
from pathlib import Path
from test_acknowledgments659 import Acknowledgment659Tests,A1,A2,T1,T2
from acknowledgments659 import Acknowledgments659
from selection660 import select_acknowledgment
from succession655 import sign_fixture
from test_selection656 import C2
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw

class Selection660Tests(Acknowledgment659Tests):
    def setUp(self):
        super().setUp()
        if int(self._testMethodName[5:8])<397:return
        self.first_ack=self.ack_first()
    def choose(self,candidates=None,seq=1,tip=None,previous=GENESIS,
               challenge=A1,commitment=None,witness_tip=None,original=None):
        return select_acknowledgment(
            self.admissions,candidates if candidates is not None else [self.ack_path],
            seq,tip if tip is not None else self.first_ack["highwater"],
            previous,challenge,commitment if commitment is not None else self.first_admission["commitment"],
            witness_tip if witness_tip is not None else self.fixture.tip1,
            original if original is not None else raw(self.fixture.record1))
    def test_397_exact_checkpoint_after_restart(self):
        self.restart()
        result=self.choose()
        self.assertEqual(result["original"],raw(self.fixture.record1))
    def test_398_stale_empty_history_refused(self):
        empty=self.fixture.root/"empty-ack-660.db"
        j=Acknowledgments659(empty,self.admissions);j.close()
        self.assertEqual(self.choose([empty,self.ack_path])["rejected_candidates"],1)
    def test_399_competing_valid_digest_branch_refused(self):
        forkpath=self.fixture.root/"fork-ack-660.db"
        j=Acknowledgments659(forkpath,self.admissions)
        try:j.consume(A2,T1,self.first_admission["commitment"],
                      self.fixture.tip1,raw(self.fixture.record1),GENESIS)
        finally:j.close()
        self.assertEqual(self.choose([forkpath,self.ack_path])["rejected_candidates"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.choose([forkpath])
    def test_400_older_tip_denied_after_second_ack(self):
        signed,admission=self.append_second()
        other=self.ack.consume(A2,T2,admission["commitment"],admission["tip"],
                               raw(signed),self.first_ack["highwater"])
        with self.assertRaisesRegex(Hold,"no unique"):self.choose()
        got=self.choose(seq=2,tip=other["highwater"],
                 previous=self.first_ack["highwater"],challenge=A2,
                 commitment=admission["commitment"],witness_tip=admission["tip"],
                 original=raw(signed))
        self.assertEqual(got["sequence"],2)
    def test_401_wrong_historical_predecessor_denied(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.choose(previous="f"*64)
    def test_402_original_signed_bytes_substitution_denied(self):
        with self.assertRaisesRegex(Hold,"original signed"):
            self.choose(original=b"{}")
    def test_403_retained_admission_commitment_conflict_denied(self):
        with self.assertRaises(Hold):self.choose(commitment="f"*64)
    def test_404_duplicate_candidate_denied(self):
        with self.assertRaisesRegex(Hold,"duplicate candidate"):
            self.choose([self.ack_path,self.ack_path])

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Selection660Tests)
if __name__=="__main__":
    unittest.main(verbosity=2)
