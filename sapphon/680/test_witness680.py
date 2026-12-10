"""Eight SAPPHON-680 subprocess verification controls."""
import base64,json,subprocess,sys,unittest
from pathlib import Path
from dual_highwater614 import Hold,H
from test_recovery679 import Recovery679Tests,CH1,CH2
from checkpoint676 import GENESIS
from witness680 import verify

WORKER=Path(__file__).with_name("witness680.py")
class Witness680Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery679Tests("test_549_precommit_hard_exit_leaves_no_pin")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
    def request(self,tip=GENESIS,challenge=CH1):
        base=self.fx.fx
        return {"journal":str(self.fx.path),"source":str(base.fx.fx.path),
                "pin":base.pin,"checkpoint":str(base.path),
                "trusted_public_b64":base64.b64encode(base.public).decode(),
                "trusted_digest":base.digest,"expected_tip":tip,
                "expected_challenge":challenge,
                "expected_original_sha":self.fx.exact_original(),
                "expected_sequence":1}
    def run_worker(self,request,expected=0):
        out=subprocess.run([sys.executable,str(WORKER)],input=json.dumps(request),
            text=True,capture_output=True,timeout=25)
        self.assertEqual(out.returncode,expected,out.stdout+out.stderr)
        return json.loads(out.stdout) if expected==0 else out.stderr
    def test_557_postcommit_independent_interpreter_exact_original(self):
        self.fx.crash("after_commit")
        self.fx.restart()
        tip=self.fx.committed()
        self.assertEqual(self.run_worker(self.request(tip))["original_sha"],
                         self.fx.exact_original())
    def test_558_precommit_absent_admission_denied(self):
        self.fx.crash("before_commit");self.fx.restart()
        self.assertIn("absent",self.run_worker(self.request(),2))
    def test_559_wrong_retained_highwater_denied(self):
        self.fx.crash("after_commit");self.fx.restart()
        self.assertIn("mismatch",self.run_worker(self.request("f"*64),2))
    def test_560_substituted_original_pin_denied(self):
        self.fx.crash("after_commit");self.fx.restart()
        req=self.request(self.fx.committed())
        req["expected_original_sha"]="f"*64
        self.assertIn("signed-original mismatch",self.run_worker(req,2))
    def test_561_competing_checkpoint_digest_denied(self):
        self.fx.crash("after_commit");self.fx.restart()
        req=self.request(self.fx.committed());req["trusted_digest"]="f"*64
        self.assertIn("digest mismatch",self.run_worker(req,2))
    def test_562_wrong_consumed_challenge_denied(self):
        self.fx.crash("after_commit");self.fx.restart()
        self.assertIn("absent",self.run_worker(self.request(self.fx.committed(),CH2),2))
    def test_563_retained_consumption_tamper_denied(self):
        self.fx.crash("after_commit");self.fx.restart()
        self.fx.ledger.db.execute("UPDATE consumptions SET consumption_sha=? WHERE seq=1",("f"*64,))
        self.assertIn("altered consumption",self.run_worker(self.request(self.fx.committed()),2))
    def test_564_three_readbacks_do_not_consume_again(self):
        self.fx.crash("after_commit");self.fx.restart()
        tip=self.fx.committed();req=self.request(tip)
        for _ in range(3):self.run_worker(req)
        self.assertEqual(self.fx.ledger.audit(tip)["sequence"],1)
if __name__=="__main__":unittest.main(verbosity=2)
