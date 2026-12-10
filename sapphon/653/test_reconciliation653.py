"""SAPPHON-653: 8 subprocess kill-window and reconciliation tests."""
import base64,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from external_custodian646 import fixture_sign
from enrollment_freshness648 import Enrollment648,fixture_response
from recovery650 import Recovery650
from challenge_succession649 import fixture_sign649
from admission652 import DOMAIN
from reconciliation653 import Reconciliation653

IDENT="fixture-653-custodian"
OPER="synthetic-not-independent"
ENDPOINT="https://custodian.example.org/sapphon/647/evidence.json"
CP="a"*64
PARENT_NONCE="enrollment-653-first-challenge"
RECEIPT_NONCE="custodian-653-signed-receipt-001"
TOKEN="custodian-653-admission-token-001"

class Reconciliation653Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key=Ed25519PrivateKey.generate()
        self.e=fixture_sign(self.key,IDENT,CP,OPER)
        self.tip=H(raw(self.e))
        self.enroll_path=self.root/"enrollment.db"
        self.parent=Enrollment648(self.enroll_path,IDENT,OPER,ENDPOINT,
                                  self.key.public_key(),CP,self.tip)
        self.addCleanup(self.parent.close)
        self.parent.consume(PARENT_NONCE,self.e,
             fixture_response(self.key,IDENT,OPER,ENDPOINT,PARENT_NONCE,self.e),self.tip)
        self.receipt_path=self.root/"source.db"
        source=Recovery650(self.receipt_path,self.parent)
        try:
            signed=fixture_sign649(self.key,self.parent,RECEIPT_NONCE,1,GENESIS,self.e)
            self.source=source.consume_interruptible(RECEIPT_NONCE,self.e,signed,self.tip,GENESIS)
        finally:source.close()
        self.source_tip=self.source["digest"]
        self.path=self.root/"admission.db"
        self.journal=Reconciliation653(self.path,self.parent)
        self.addCleanup(lambda:self.journal.close() if self.journal else None)

    def expected_admission_sha(self):
        body={"domain":DOMAIN,"token":TOKEN,"path":str(self.receipt_path.resolve()),
              "sequence":1,"predecessor":GENESIS,"highwater":self.source_tip,
              "receipt_sha":self.source_tip,"enrollment_key":H(pub_bytes(self.key.public_key()))}
        return H(raw(body))

    def submit(self,token=TOKEN,tip=None,interrupt=None):
        return self.journal.interrupted_admit(token,[self.receipt_path],1,
                  tip or self.source_tip,GENESIS,tip or self.source_tip,interrupt)

    def reopen(self):
        self.journal.close()
        self.journal=Reconciliation653(self.path,self.parent)

    def child(self,interruption):
        x={"public":base64.b64encode(pub_bytes(self.key.public_key())).decode(),
           "enrollment_path":str(self.enroll_path),"identity":IDENT,
           "operator":OPER,"endpoint":ENDPOINT,"checkpoint":CP,
           "external_tip":self.tip,"admission_path":str(self.path),
           "token":TOKEN,"candidates":[str(self.receipt_path)],
           "sequence":1,"source_tip":self.source_tip,
           "predecessor":GENESIS,"interrupt":interruption}
        payload=self.root/"child.json";payload.write_bytes(raw(x))
        env=os.environ.copy();env["SAPPHON653_CI_HARD_EXIT"]="1"
        p=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker653.py"),
                          str(payload)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        if p.returncode not in (83,84):
            self.fail("653 child failed: "+p.stderr.decode()[-1000:])
        return p.returncode

    def test_341_precommit_hard_exit_rolls_back(self):
        self.assertEqual(self.child("before_commit"),83)
        self.reopen()
        self.assertEqual(self.journal.audit(),0)
        with self.assertRaisesRegex(Hold,"absent"):
            self.journal.reconcile(TOKEN,self.expected_admission_sha(),1,self.source_tip)

    def test_342_postcommit_hard_exit_preserves_admission(self):
        self.assertEqual(self.child("after_commit"),84)
        self.reopen()
        r=self.journal.reconcile(TOKEN,self.expected_admission_sha(),1,self.source_tip)
        self.assertEqual(r["status"],"PREVIOUS_COMMIT_RECONCILED")
        self.assertEqual(H(r["exact_original"]),self.source_tip)

    def test_343_replay_after_lost_ack_denied(self):
        self.child("after_commit")
        self.reopen()
        with self.assertRaisesRegex(Hold,"token replay"):
            self.submit()
        self.assertEqual(self.journal.audit(),1)

    def test_344_new_token_same_receipt_denied(self):
        self.child("after_commit");self.reopen()
        with self.assertRaisesRegex(Hold,"already consumed"):
            self.submit(token="custodian-653-admission-token-002")

    def test_345_recovery_refuses_forged_external_admission_tip(self):
        self.submit()
        with self.assertRaisesRegex(Hold,"conflicts"):
            self.journal.reconcile(TOKEN,"f"*64,1,self.source_tip)

    def test_346_recovery_refuses_stale_source_highwater(self):
        self.submit()
        with self.assertRaisesRegex(Hold,"conflicts"):
            self.journal.reconcile(TOKEN,self.expected_admission_sha(),1,"f"*64)

    def test_347_admission_bytes_tamper_detected(self):
        self.submit()
        self.journal.db.execute("UPDATE admissions SET original=? WHERE id=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"tampered"):
            self.journal.reconcile(TOKEN,self.expected_admission_sha(),1,self.source_tip)

    def test_348_reconciliation_does_not_reconsume(self):
        self.submit()
        for _ in range(3):
            self.journal.reconcile(TOKEN,self.expected_admission_sha(),1,self.source_tip)
        self.assertEqual(self.journal.audit(),1)

if __name__=="__main__":
    unittest.main(verbosity=2)
