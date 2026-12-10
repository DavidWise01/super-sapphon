"""SAPPHON-652: eight durable one-use recovery admission checks."""
from pathlib import Path
from test_recovery650 import Recovery650Tests,NONCE1,NONCE2
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from recovery650 import Recovery650
from challenge_succession649 import fixture_sign649
from admission652 import Admission652

class Admission652Tests(Recovery650Tests):
    def setUp(self):
        super().setUp()
        self.admission_path=self.root/"admission-652.db"
        self.admission=Admission652(self.admission_path,self.parent)
        self.addCleanup(lambda:self.admission.close() if self.admission else None)

    def enroll(self,token="custodian-652-admission-token-001",
               candidates=None,seq=None,tip=None,prev=None,external=None):
        if candidates is None:candidates=[self.succession_path]
        n,actual_tip=self.store.latest()
        if seq is None:seq=n
        if tip is None:tip=actual_tip
        if prev is None:
            row=self.store.db.execute("SELECT previous FROM receipts WHERE seq=?",(seq,)).fetchone()
            prev=row[0] if row else GENESIS
        if external is None:external=tip
        return self.admission.admit(token,candidates,seq,tip,prev,external)

    def test_333_exact_once_admission(self):
        receipt=self.write()
        result=self.enroll()
        self.assertEqual(result["original_receipt_sha"],receipt["digest"])
        self.assertEqual(self.admission.audit(),1)

    def test_334_admission_replay_after_restart_denied(self):
        self.write();self.enroll()
        self.admission.close();self.admission=Admission652(self.admission_path,self.parent)
        with self.assertRaisesRegex(Hold,"replay"):self.enroll()

    def test_335_duplicate_receipt_new_token_denied(self):
        self.write();self.enroll()
        with self.assertRaisesRegex(Hold,"already admitted"):
            self.enroll("custodian-652-admission-token-002")

    def test_336_wrong_external_highwater_denied(self):
        self.write()
        with self.assertRaisesRegex(Hold,"externally retained"):
            self.enroll(external="f"*64)
        self.assertEqual(self.admission.audit(),0)

    def test_337_competing_valid_fork_refused(self):
        self.write()
        fork_path=self.root/"fork-652.db"
        fork=Recovery650(fork_path,self.parent)
        try:
            nonce="custodian-652-fork-challenge-001"
            record=fixture_sign649(self.key,self.parent,nonce,1,GENESIS,self.evidence)
            fork.consume_interruptible(nonce,self.evidence,record,self.external_tip,GENESIS)
        finally:fork.close()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.enroll(candidates=[fork_path],tip=self.store.latest()[1])
        self.assertEqual(self.admission.audit(),0)

    def test_338_original_bytes_tampering_denied(self):
        self.write();self.enroll()
        self.admission.db.execute("UPDATE admissions SET original=? WHERE id=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"tampered"):
            self.admission.audit()

    def test_339_retained_admission_pin_recovery(self):
        self.write();result=self.enroll()
        self.admission.close();self.admission=Admission652(self.admission_path,self.parent)
        recovered=self.admission.recover("custodian-652-admission-token-001",result["admission_sha"])
        self.assertEqual(H(recovered["exact_original"]),self.store.latest()[1])
        with self.assertRaisesRegex(Hold,"recovery mismatch"):
            self.admission.recover("custodian-652-admission-token-001","f"*64)

    def test_340_predecessor_substitution_denied(self):
        self.write()
        with self.assertRaisesRegex(Hold,"no unique"):
            self.enroll(prev="f"*64)
        self.assertEqual(self.admission.audit(),0)

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Admission652Tests)

if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
