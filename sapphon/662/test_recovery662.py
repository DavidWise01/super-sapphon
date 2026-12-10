"""SAPPHON-662: eight separate interruption / reconciliation controls."""
import base64,os,subprocess,sys,unittest
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from test_admission661 import Admission661Tests,TOKEN1,TOKEN2
from test_acknowledgments659 import A1
from admission661 import DOMAIN
from recovery662 import Recovery662

class Recovery662Tests(unittest.TestCase):
    def setUp(self):
        self.fixture=Admission661Tests("test_405_first_selection_commits_exact_bytes")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        f.ledger.close()
        f.ledger=Recovery662(f.path,f.fixture.admissions)
    def expected_commitment(self):
        f=self.fixture;g=f.fixture
        payload={"domain":DOMAIN,"token":TOKEN1,"branch":str(g.ack_path.resolve()),
                 "sequence":1,"checkpoint":g.first_ack["highwater"],
                 "predecessor":GENESIS,"ack_challenge":A1,
                 "admission_commitment":g.first_admission["commitment"],
                 "witness_tip":g.fixture.tip1,
                 "original_sha":g.fixture.tip1,
                 "witness_key":g.admissions.witness_sha}
        return H(raw(payload))
    def signed(self):return raw(self.fixture.fixture.fixture.record1)
    def resume(self):
        f=self.fixture;f.ledger.close()
        f.ledger=Recovery662(f.path,f.fixture.admissions)
    def admit(self,token=TOKEN1):
        f=self.fixture;g=f.fixture
        return f.ledger.interruptible_admit(
            token,[g.ack_path],1,g.first_ack["highwater"],GENESIS,A1,
            g.first_admission["commitment"],g.fixture.tip1,self.signed())
    def recover(self,commitment=None,original=None,checkpoint=None):
        g=self.fixture.fixture
        return self.fixture.ledger.reconcile(TOKEN1,
              commitment if commitment is not None else self.expected_commitment(),
              checkpoint if checkpoint is not None else g.first_ack["highwater"],
              original if original is not None else self.signed())
    def hard_exit(self,phase):
        f=self.fixture;g=f.fixture;h=g.fixture
        x={"custodian_pub":base64.b64encode(pub_bytes(h.key.public_key())).decode(),
           "witness_pub":base64.b64encode(pub_bytes(h.witness.public_key())).decode(),
           "enroll_path":str(h.enroll_path),"identity":h.parent.identity,
           "operator":h.parent.operator,"endpoint":h.parent.endpoint,
           "checkpoint":h.parent.checkpoint,"external_tip":h.tip,
           "admission653_path":str(h.path),"reconciliation654_path":str(h.registry.path),
           "admission658_path":str(g.adm_path),"admission_sha":h.admission_sha,
           "admission662_path":str(f.path),"token":TOKEN1,"ack_path":str(g.ack_path),
           "ack_highwater":g.first_ack["highwater"],"previous":GENESIS,
           "ack_challenge":A1,"admission_commitment":g.first_admission["commitment"],
           "witness_tip":h.tip1,"original":base64.b64encode(self.signed()).decode(),
           "interruption":phase}
        data=h.root/"worker662.json";data.write_bytes(raw(x))
        env=os.environ.copy();env["SAPPHON662_CI_EXIT"]="1"
        proc=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker662.py"),str(data)],
                   env=env,capture_output=True,timeout=20)
        if proc.returncode not in (83,84):
            self.fail(f"662 subprocess exit {proc.returncode}: "+proc.stderr.decode()[-1100:])
        return proc.returncode

    def test_413_before_commit_exit_rolls_back(self):
        self.assertEqual(self.hard_exit("before_commit"),83)
        self.resume();self.assertEqual(self.fixture.ledger.audit(),0)
        with self.assertRaisesRegex(Hold,"absent"):self.recover()
    def test_414_after_commit_exit_retains_exact_original(self):
        self.assertEqual(self.hard_exit("after_commit"),84)
        self.resume();self.assertEqual(self.recover()["original"],self.signed())
    def test_415_postcommit_token_replay_denied(self):
        self.hard_exit("after_commit");self.resume()
        with self.assertRaisesRegex(Hold,"token replay"):self.admit()
        self.assertEqual(self.fixture.ledger.audit(),1)
    def test_416_second_token_same_checkpoint_denied(self):
        self.hard_exit("after_commit");self.resume()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit(TOKEN2)
    def test_417_wrong_independently_retained_commitment_denied(self):
        self.admit();self.resume()
        with self.assertRaisesRegex(Hold,"commitment conflict"):
            self.recover(commitment="f"*64)
    def test_418_original_signed_bytes_substitution_denied(self):
        self.admit();self.resume()
        with self.assertRaisesRegex(Hold,"original or commitment conflict"):
            self.recover(original=b"{}")
    def test_419_repeated_readback_does_not_consume(self):
        self.admit();self.resume()
        for _ in range(3):self.recover()
        self.assertEqual(self.fixture.ledger.audit(),1)
    def test_420_retained_original_row_tamper_denied(self):
        self.admit()
        self.fixture.ledger.db.execute("UPDATE selections SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.recover()

if __name__=="__main__":unittest.main(verbosity=2)
