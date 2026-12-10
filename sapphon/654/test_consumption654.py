"""SAPPHON-654: 8 additional reconciliation consumption controls."""
from test_reconciliation653 import Reconciliation653Tests,TOKEN
from reconciliation653 import Reconciliation653
from consumption654 import Consumption654
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold

T1="custodian-654-reconciliation-once-001"
T2="custodian-654-reconciliation-twice-002"

class Consumption654Tests(Reconciliation653Tests):
    def setUp(self):
        super().setUp()
        self.regpath=self.root/"reconciliation-654.db"
        self.reg=Consumption654(self.regpath,self.journal)
        self.addCleanup(lambda:self.reg.close() if self.reg else None)
    def first(self,token=T1,admission_sha=None,source_highwater=None,previous=None):
        return self.reg.consume(token,TOKEN,
             admission_sha if admission_sha is not None else self.expected_admission_sha(),
             1,source_highwater if source_highwater is not None else self.source_tip,previous if previous is not None else self.reg.inspect()[1])
    def restart(self):
        self.reg.close();self.journal.close()
        self.journal=Reconciliation653(self.path,self.parent)
        self.reg=Consumption654(self.regpath,self.journal)
    def test_349_original_admission_consumed_once(self):
        self.submit();r=self.first()
        self.assertEqual(self.reg.inspect(),(1,r["highwater"]))
    def test_350_nonce_replay_after_restart_denied(self):
        self.submit();self.first();self.restart()
        with self.assertRaisesRegex(Hold,"token replay"):self.first()
    def test_351_new_nonce_same_admission_denied(self):
        self.submit();self.first()
        with self.assertRaisesRegex(Hold,"already reconciled"):self.first(token=T2)
    def test_352_readback_after_new_session(self):
        self.submit();r=self.first();self.restart()
        found=self.reg.recover(T1,r["highwater"],self.expected_admission_sha())
        self.assertEqual(H(found["original"]),self.source_tip)
    def test_353_stale_retained_highwater_denied(self):
        self.submit();self.first();self.restart()
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            self.reg.recover(T1,GENESIS,self.expected_admission_sha())
    def test_354_substituted_admission_digest_denied(self):
        self.submit()
        with self.assertRaisesRegex(Hold,"conflicts"):self.first(admission_sha="f"*64)
        self.assertEqual(self.reg.inspect()[0],0)
    def test_355_competing_predecessor_denied(self):
        self.submit()
        with self.assertRaisesRegex(Hold,"predecessor conflict"):self.first(previous="f"*64)
        self.assertEqual(self.reg.inspect()[0],0)
    def test_356_retained_signed_bytes_tampering_denied(self):
        self.submit();self.first()
        self.reg.db.execute("UPDATE records SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"history altered"):self.reg.inspect()
def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Consumption654Tests)
if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
