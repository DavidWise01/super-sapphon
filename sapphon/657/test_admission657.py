"""SAPPHON-657: eight one-use witness branch admission qualifications."""
from pathlib import Path
from test_selection656 import Branch656Tests,C1,C2
from admission657 import Admission657
from succession655 import Succession655,sign_fixture
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOKEN="custodian-657-branch-admission-token-001"
TOKEN2="custodian-657-branch-admission-token-002"

class Admission657Tests(Branch656Tests):
    def setUp(self):
        super().setUp()
        if not self._testMethodName.startswith("test_") or int(self._testMethodName[5:8])<373:
            return
        self.journal_path=self.root/"witness-admission657.db"
        self.admission657=Admission657(self.journal_path,self.registry,
                                    self.witness.public_key(),self.admission_sha)
        self.addCleanup(lambda:self.admission657.close() if self.admission657 else None)
    def admit657(self,token=TOKEN,paths=None,tip=None,previous=GENESIS,source=None):
        return self.admission657.admit(token,
              paths if paths is not None else [self.path655],1,
              tip if tip is not None else self.tip1,previous,
              source if source is not None else self.retained["highwater"])
    def reopen657(self):
        self.admission657.close()
        self.admission657=Admission657(self.journal_path,self.registry,
                                    self.witness.public_key(),self.admission_sha)
    def test_373_one_signed_checkpoint_consumed(self):
        result=self.admit657()
        self.assertEqual(result["tip"],self.tip1)
        self.assertEqual(self.admission657.audit(),1)
    def test_374_same_token_replay_after_restart_denied(self):
        self.admit657();self.reopen657()
        with self.assertRaisesRegex(Hold,"replay"):self.admit657()
    def test_375_second_token_same_checkpoint_denied(self):
        self.admit657()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.admit657(TOKEN2)
    def test_376_exact_original_after_restart(self):
        receipt=self.admit657();self.reopen657()
        recovered=self.admission657.recover(TOKEN,receipt["commitment"],self.tip1)
        self.assertEqual(recovered["original"],raw(self.record1))
    def test_377_wrong_retained_admission_commitment_denied(self):
        self.admit657();self.reopen657()
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            self.admission657.recover(TOKEN,"f"*64,self.tip1)
    def test_378_competing_signed_branch_denied(self):
        forkpath=self.root/"fork657.db"
        fork=Succession655(forkpath,self.registry,self.witness.public_key(),self.admission_sha)
        try:
            other=sign_fixture(self.witness,1,C2,GENESIS,self.retained["highwater"],1,self.admission_sha)
            fork.append(C2,other,GENESIS,self.retained["highwater"],1)
        finally:fork.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.admit657(paths=[forkpath])
        self.assertEqual(self.admission657.audit(),0)
    def test_379_reconciliation_source_rollback_denied(self):
        with self.assertRaisesRegex(Hold,"reconciliation highwater rollback"):
            self.admit657(source="f"*64)
        self.assertEqual(self.admission657.audit(),0)
    def test_380_retained_original_bytes_tamper_denied(self):
        self.admit657()
        self.admission657.db.execute("UPDATE admitted SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):
            self.admission657.audit()

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Admission657Tests)
if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
