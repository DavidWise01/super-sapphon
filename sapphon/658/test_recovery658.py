"""SAPPHON-658: real subprocess hard-exits and signed exact readback."""
import base64,os,subprocess,sys
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from admission657 import DOMAIN
from recovery658 import Recovery658
from test_admission657 import Admission657Tests,TOKEN,TOKEN2

class Recovery658Tests(Admission657Tests):
    def setUp(self):
        super().setUp()
        if not self._testMethodName.startswith("test_") or int(self._testMethodName[5:8])<381:
            return
        self.admission657.close()
        self.admission657=Recovery658(self.journal_path,self.registry,
                                      self.witness.public_key(),self.admission_sha)
    def expected_commitment(self):
        body={"domain":DOMAIN,"token":TOKEN,"path":str(self.path655.resolve()),
              "sequence":1,"tip":self.tip1,"predecessor":GENESIS,
              "source_654_tip":self.retained["highwater"],"original_sha":self.tip1,
              "witness_sha":H(pub_bytes(self.witness.public_key())),
              "admission_sha":self.admission_sha}
        return H(raw(body))
    def reopen658(self):
        self.admission657.close()
        self.admission657=Recovery658(self.journal_path,self.registry,
                                     self.witness.public_key(),self.admission_sha)
    def child658(self,phase):
        x={"custodian_pub":base64.b64encode(pub_bytes(self.key.public_key())).decode(),
           "witness_pub":base64.b64encode(pub_bytes(self.witness.public_key())).decode(),
           "enroll_path":str(self.enroll_path),"identity":self.parent.identity,
           "operator":self.parent.operator,"endpoint":self.parent.endpoint,
           "checkpoint":self.parent.checkpoint,"external_tip":self.tip,
           "admission653_path":str(self.path),
           "reconciliation654_path":str(self.registry.path),
           "admission658_path":str(self.journal_path),
           "admission_sha":self.admission_sha,
           "token":TOKEN,"candidates":[str(self.path655)],"sequence":1,
           "witness_tip":self.tip1,"predecessor":GENESIS,
           "retained_654_tip":self.retained["highwater"],"interrupt":phase}
        p=self.root/"crash658.json";p.write_bytes(raw(x))
        env=os.environ.copy();env["SAPPHON658_CI_EXIT"]="1"
        done=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker658.py"),str(p)],
             stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=20)
        if done.returncode not in (83,84):
            self.fail(f"658 subprocess unexpected exit {done.returncode}: {done.stderr.decode()[-1000:]}")
        return done.returncode
    def add658(self,token=TOKEN):
        return self.admission657.interruptible_admit(token,[self.path655],1,
                         self.tip1,GENESIS,self.retained["highwater"])
    def test_381_before_commit_hard_exit_rollback(self):
        self.assertEqual(self.child658("before_commit"),83)
        self.reopen658()
        self.assertEqual(self.admission657.audit(),0)
        with self.assertRaisesRegex(Hold,"absent"):
            self.admission657.reconcile(TOKEN,self.expected_commitment(),self.tip1,raw(self.record1))
    def test_382_after_commit_hard_exit_exact_original(self):
        self.assertEqual(self.child658("after_commit"),84)
        self.reopen658()
        got=self.admission657.reconcile(TOKEN,self.expected_commitment(),self.tip1,raw(self.record1))
        self.assertEqual(got["original"],raw(self.record1))
    def test_383_post_commit_lost_ack_token_replay_denied(self):
        self.child658("after_commit");self.reopen658()
        with self.assertRaisesRegex(Hold,"token replay"):self.add658()
        self.assertEqual(self.admission657.audit(),1)
    def test_384_new_token_same_committed_checkpoint_denied(self):
        self.child658("after_commit");self.reopen658()
        with self.assertRaisesRegex(Hold,"already consumed"):self.add658(TOKEN2)
    def test_385_wrong_retained_admission_commitment_denied(self):
        self.add658();self.reopen658()
        with self.assertRaisesRegex(Hold,"highwater or original conflict"):
            self.admission657.reconcile(TOKEN,"f"*64,self.tip1,raw(self.record1))
    def test_386_original_signed_checkpoint_substitution_denied(self):
        self.add658()
        with self.assertRaisesRegex(Hold,"externally pinned original"):
            self.admission657.reconcile(TOKEN,self.expected_commitment(),self.tip1,b"{}")
    def test_387_post_restart_reconciliation_never_reconsumes(self):
        self.add658();self.reopen658()
        for _ in range(3):
            self.admission657.reconcile(TOKEN,self.expected_commitment(),self.tip1,raw(self.record1))
        self.assertEqual(self.admission657.audit(),1)
    def test_388_tampered_committed_original_denied(self):
        self.add658()
        self.admission657.db.execute("UPDATE admitted SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):
            self.admission657.reconcile(TOKEN,self.expected_commitment(),self.tip1,raw(self.record1))

def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Recovery658Tests)
if __name__=="__main__":
    import unittest
    unittest.main(verbosity=2)
