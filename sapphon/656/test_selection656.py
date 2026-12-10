"""SAPPHON-656 eight candidate audit tests, all local simulated witnesses."""
import tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_reconciliation653 import Reconciliation653Tests,TOKEN
from consumption654 import Consumption654
from succession655 import Succession655,sign_fixture
from selection656 import select_branch
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw

C1="custodian-656-challenge-first-001"
C2="custodian-656-challenge-second-002"
A="custodian-656-reconciliation-token-001"

class Branch656Tests(Reconciliation653Tests):
    def setUp(self):
        super().setUp()
        if not self._testMethodName.startswith('test_') or int(self._testMethodName[5:8])<365:
            return
        self.submit()
        self.registry=Consumption654(self.root/"reconciliation-654.db",self.journal)
        self.addCleanup(self.registry.close)
        self.admission_sha=self.expected_admission_sha()
        self.retained=self.registry.consume(A,TOKEN,self.admission_sha,1,self.source_tip,GENESIS)
        self.witness=Ed25519PrivateKey.generate()
        self.path655=self.root/"witness-main.db"
        self.first=Succession655(self.path655,self.registry,self.witness.public_key(),self.admission_sha)
        self.addCleanup(self.first.close)
        self.record1=sign_fixture(self.witness,1,C1,GENESIS,self.retained["highwater"],1,self.admission_sha)
        self.tip1=self.first.append(C1,self.record1,GENESIS,self.retained["highwater"],1)["tip"]
    def select(self,paths=None,n=1,tip=None,previous=GENESIS,rtip=None,public=None):
        return select_branch(self.registry,
          public if public is not None else self.witness.public_key(),
          self.admission_sha,paths if paths is not None else [self.path655],n,
          tip if tip is not None else self.tip1,previous,
          rtip if rtip is not None else self.retained["highwater"])

    def test_365_exact_original_signed_checkpoint_selected(self):
        item=self.select()
        self.assertEqual(item["original"],raw(self.record1))
        self.assertEqual(item["independent_finality"],"HOLD")

    def test_366_stale_empty_restored_branch_refused(self):
        empty=self.root/"old.db"
        j=Succession655(empty,self.registry,self.witness.public_key(),self.admission_sha);j.close()
        item=self.select([empty,self.path655])
        self.assertEqual(item["refused"],1)

    def test_367_valid_competing_signed_fork_refused(self):
        forkpath=self.root/"fork.db"
        fork=Succession655(forkpath,self.registry,self.witness.public_key(),self.admission_sha)
        try:
            forged=sign_fixture(self.witness,1,C2,GENESIS,self.retained["highwater"],1,self.admission_sha)
            fork.append(C2,forged,GENESIS,self.retained["highwater"],1)
        finally:fork.close()
        self.assertEqual(self.select([forkpath,self.path655])["refused"],1)
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select([forkpath])

    def test_368_retained_old_tip_rejected_after_second_successor(self):
        second=sign_fixture(self.witness,2,C2,self.tip1,self.retained["highwater"],1,self.admission_sha)
        t2=self.first.append(C2,second,self.tip1,self.retained["highwater"],1)["tip"]
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select()
        self.assertEqual(self.select(n=2,tip=t2,previous=self.tip1)["sequence"],2)

    def test_369_substituted_witness_public_key_denied(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select(public=Ed25519PrivateKey.generate().public_key())

    def test_370_conflicting_654_retained_highwater_denied(self):
        with self.assertRaisesRegex(Hold,"reconciliation highwater rollback"):
            self.select(rtip="f"*64)

    def test_371_wrong_retained_predecessor_denied(self):
        with self.assertRaisesRegex(Hold,"no unique"):
            self.select(previous="f"*64)

    def test_372_duplicate_candidates_denied(self):
        with self.assertRaisesRegex(Hold,"duplicate candidate"):
            self.select([self.path655,self.path655])

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Branch656Tests)

if __name__=="__main__":
    unittest.main(verbosity=2)
