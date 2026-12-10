"""Eight SAPPHON-687 separate-interpreter witness qualifications."""
import json,subprocess,sys,unittest
from pathlib import Path
from checkpoint676 import GENESIS
from test_recovery686 import Recovery686Tests
from test_registry685 import N1,N2

WORKER=Path(__file__).with_name("witness687.py")

class Witness687Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery686Tests("test_605_precommit_hard_exit_rollback")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
    def request(self,tip=None,nonce=N1,highwater=None,anchor=None):
        return {"registry":str(self.fx.path),
                "source_request":self.fx.fx.request,
                "expected_registry_tip":self.fx.tip() if tip is None else tip,
                "expected_nonce":nonce,
                "expected_highwater":self.fx.fx.tip if highwater is None else highwater,
                "expected_anchor_sha":self.fx.fx.request["anchor_request"]["trusted_anchor_sha"]
                    if anchor is None else anchor,
                "expected_sequence":1}
    def run_worker(self,req,status=0):
        proc=subprocess.run([sys.executable,str(WORKER)],input=json.dumps(req),
                            text=True,capture_output=True,timeout=30)
        self.assertEqual(proc.returncode,status,proc.stdout+proc.stderr)
        return json.loads(proc.stdout) if status==0 else proc.stderr
    def committed(self):
        self.fx.crash("after_commit");self.fx.restart()
        return self.fx.tip()
    def test_613_postcommit_exact_fresh_process_readback(self):
        tip=self.committed()
        self.assertEqual(self.run_worker(self.request(tip))["registry_tip"],tip)
    def test_614_precommit_absent_history_denied(self):
        self.fx.crash("before_commit");self.fx.restart()
        self.assertIn("absent",self.run_worker(self.request(GENESIS),2))
    def test_615_stale_trusted_registry_tip_denied(self):
        self.committed()
        self.assertIn("mismatch",self.run_worker(self.request("f"*64),2))
    def test_616_wrong_signed_ack_highwater_denied(self):
        self.committed()
        self.assertIn("signed original",self.run_worker(self.request(highwater="f"*64),2))
    def test_617_substituted_anchor_denied(self):
        self.committed()
        self.assertIn("signed original",self.run_worker(self.request(anchor="f"*64),2))
    def test_618_other_nonce_denied(self):
        self.committed()
        self.assertIn("absent",self.run_worker(self.request(nonce=N2),2))
    def test_619_retained_observation_tamper_denied(self):
        tip=self.committed()
        self.fx.ledger.db.execute("UPDATE observations SET anchor_sha=? WHERE ordinal=1",("f"*64,))
        self.assertIn("altered retained",self.run_worker(self.request(tip),2))
    def test_620_three_readbacks_preserve_one_consumption(self):
        tip=self.committed()
        for _ in range(3):self.run_worker(self.request(tip))
        self.assertEqual(self.fx.ledger.audit(tip)["count"],1)

if __name__=="__main__":unittest.main(verbosity=2)
