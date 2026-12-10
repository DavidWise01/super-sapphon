"""Eight SAPPHON-666 subprocess interruption and signed readback controls."""
import base64,os,subprocess,sys,unittest
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from test_admission665 import Admission665Tests,N1,N2
from test_acknowledgments663 import CH1
from test_admission661 import TOKEN1
from admission665 import DOMAIN
from checkpoint619 import GENESIS
from recovery666 import Recovery666

class Recovery666Tests(unittest.TestCase):
    def setUp(self):
        self.f=Admission665Tests("test_437_exact_one_use_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.ledger.close()
        self.f.ledger=Recovery666(self.f.path,self.f.fixture.fx.f.fixture.ledger)

    def original(self):
        return self.f.fixture.fx.f.signed()

    def expected_commitment(self):
        x=self.f.fixture
        y=x.fx
        body={"domain":DOMAIN,"nonce":N1,"branch":str(y.path.resolve()),
              "sequence":1,"highwater":x.first["highwater"],
              "predecessor":GENESIS,"challenge":CH1,
              "admission_token":TOKEN1,
              "admission_commitment":y.committed["commitment"],
              "acknowledgment_checkpoint":y.committed["checkpoint"],
              "original_sha":H(self.original()),
              "witness_sha":y.f.fixture.ledger.parent.parent.witness_sha}
        return H(raw(body))

    def admit666(self,nonce=N1):
        x=self.f.fixture
        y=x.fx
        return self.f.ledger.interruptible_admit(
             nonce,[y.path],1,x.first["highwater"],GENESIS,CH1,TOKEN1,
             y.committed["commitment"],y.committed["checkpoint"],self.original())

    def reopen666(self):
        self.f.ledger.close()
        self.f.ledger=Recovery666(self.f.path,self.f.fixture.fx.f.fixture.ledger)

    def reconcile666(self,commitment=None,highwater=None,original=None):
        x=self.f.fixture
        return self.f.ledger.reconcile(N1,
             commitment if commitment is not None else self.expected_commitment(),
             highwater if highwater is not None else x.first["highwater"],
             original if original is not None else self.original())

    def hard_exit666(self,interruption):
        x=self.f.fixture; y=x.fx; r=y.f
        a661=r.fixture
        s660=a661.fixture
        a659=s660.fixture
        base=a659.fixture
        p={"custodian_pub":base64.b64encode(pub_bytes(base.key.public_key())).decode(),
           "witness_pub":base64.b64encode(pub_bytes(base.witness.public_key())).decode(),
           "enroll_path":str(base.enroll_path),"identity":base.parent.identity,
           "operator":base.parent.operator,"endpoint":base.parent.endpoint,
           "checkpoint":base.parent.checkpoint,"external_tip":base.tip,
           "admission653_path":str(base.path),
           "reconciliation654_path":str(base.registry.path),
           "admission658_path":str(a659.adm_path),
           "admission662_path":str(a661.path),
           "admission666_path":str(self.f.path),
           "admission_sha":base.admission_sha,"nonce":N1,
           "candidate_path":str(y.path),"retained_highwater":x.first["highwater"],
           "predecessor":GENESIS,"challenge":CH1,"admission_token":TOKEN1,
           "admission_commitment":y.committed["commitment"],
           "acknowledgment_checkpoint":y.committed["checkpoint"],
           "original":base64.b64encode(self.original()).decode(),
           "interrupt":interruption}
        path=base.root/"worker666.json"
        path.write_bytes(raw(p))
        env=os.environ.copy();env["SAPPHON666_CI_EXIT"]="1"
        result=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker666.py"),str(path)],
                              capture_output=True,env=env,timeout=20)
        if result.returncode not in (83,84):
            self.fail(f"666 subprocess unexpected exit {result.returncode}: "+
                      result.stderr.decode()[-1600:])
        return result.returncode

    def test_445_precommit_hard_exit_rolls_back(self):
        self.assertEqual(self.hard_exit666("before_commit"),83)
        self.reopen666()
        self.assertEqual(self.f.ledger.audit(),0)
        with self.assertRaisesRegex(Hold,"absent"):
            self.reconcile666()

    def test_446_postcommit_hard_exit_preserves_exact_original(self):
        self.assertEqual(self.hard_exit666("after_commit"),84)
        self.reopen666()
        self.assertEqual(self.reconcile666()["original"],self.original())

    def test_447_replay_nonce_after_lost_acknowledgment_denied(self):
        self.hard_exit666("after_commit");self.reopen666()
        with self.assertRaisesRegex(Hold,"nonce replay"):self.admit666()
        self.assertEqual(self.f.ledger.audit(),1)

    def test_448_new_nonce_same_highwater_denied(self):
        self.hard_exit666("after_commit");self.reopen666()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit666(N2)

    def test_449_wrong_retained_commitment_denied(self):
        self.admit666();self.reopen666()
        with self.assertRaisesRegex(Hold,"highwater conflict"):
            self.reconcile666(commitment="f"*64)

    def test_450_substituted_original_signed_bytes_denied(self):
        self.admit666();self.reopen666()
        with self.assertRaisesRegex(Hold,"original or highwater conflict"):
            self.reconcile666(original=b"{}")

    def test_451_repeat_reconciliation_is_read_only(self):
        self.admit666();self.reopen666()
        for _ in range(3):
            self.reconcile666()
        self.assertEqual(self.f.ledger.audit(),1)

    def test_452_retained_original_row_corruption_denied(self):
        self.admit666()
        self.f.ledger.db.execute("UPDATE selected SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):
            self.reconcile666()

if __name__=="__main__":
    unittest.main(verbosity=2)
