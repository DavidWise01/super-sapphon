"""SAPPHON-649 eight signed succession and durable restart adversarial cases."""
import copy
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw
from checkpoint619 import GENESIS
from external_custodian646 import fixture_sign
from enrollment_freshness648 import Enrollment648,fixture_response
from challenge_succession649 import Succession649,fixture_sign649

ID="fixture-custodian-649"
OP="independence-not-verified"
URL="https://custodian.example.org/sapphon/647/evidence.json"
CP="a"*64
NONCE0="custodian-649-initial-nonce-001"
NONCE1="custodian-649-successor-nonce-001"
NONCE2="custodian-649-successor-nonce-002"

class Succession649Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key=Ed25519PrivateKey.generate()
        self.e=fixture_sign(self.key,ID,CP,OP)
        self.tip=H(raw(self.e))
        self.parent=Enrollment648(self.root/"enroll.db",ID,OP,URL,
                                   self.key.public_key(),CP,self.tip)
        self.addCleanup(lambda:self.parent.close())
        first=fixture_response(self.key,ID,OP,URL,NONCE0,self.e)
        self.parent.consume(NONCE0,self.e,first,self.tip)
        self.path=self.root/"succession.db"
        self.s=Succession649(self.path,self.parent)
        self.addCleanup(lambda:self.s.close() if self.s else None)

    def append(self,nonce,previous=None,sequence=None,record=None,retained=None,tip=None):
        seq,prior=self.s.latest()
        if previous is None:previous=prior
        if sequence is None:sequence=seq+1
        if record is None:record=fixture_sign649(self.key,self.parent,nonce,sequence,previous,self.e)
        return self.s.consume(nonce,self.e,record,tip or self.tip,
                              prior if retained is None else retained)

    def test_309_exact_first_and_second_successors(self):
        first=self.append(NONCE1)
        second=self.append(NONCE2)
        self.assertEqual((first["sequence"],second["sequence"]),(1,2))
        self.assertEqual(self.s.recover(second["digest"])["digest"],second["digest"])

    def test_310_replay_after_journal_restart_denied(self):
        self.append(NONCE1)
        self.s.close();self.s=Succession649(self.path,self.parent)
        with self.assertRaises(Hold):self.append(NONCE1)

    def test_311_gap_sequence_denied(self):
        with self.assertRaisesRegex(Hold,"ancestry"):
            self.append(NONCE1,sequence=2)

    def test_312_wrong_signed_predecessor_denied(self):
        self.append(NONCE1)
        with self.assertRaisesRegex(Hold,"ancestry"):
            self.append(NONCE2,previous=GENESIS)

    def test_313_external_highwater_rollback_denied(self):
        with self.assertRaisesRegex(Hold,"highwater rollback"):
            self.append(NONCE1,tip="f"*64)

    def test_314_retained_prior_conflict_denied(self):
        self.append(NONCE1)
        with self.assertRaisesRegex(Hold,"retained predecessor"):
            self.append(NONCE2,retained=GENESIS)

    def test_315_historical_receipt_tamper_refused(self):
        self.append(NONCE1);self.append(NONCE2)
        self.s.db.execute("UPDATE receipts SET record=? WHERE seq=1",(b"{}",))
        with self.assertRaises(Hold):self.s.latest()

    def test_316_interrupted_post_commit_recovery_and_stale_pin(self):
        proof=self.append(NONCE1)
        self.s.close();self.s=Succession649(self.path,self.parent)
        self.assertEqual(self.s.recover(proof["digest"])["sequence"],1)
        with self.assertRaisesRegex(Hold,"externally retained"):
            self.s.recover(GENESIS)

if __name__=="__main__":
    unittest.main(verbosity=2)
