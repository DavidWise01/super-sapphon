"""Eight SAPPHON-684 fresh-interpreter read-only signed-ack controls."""
import base64,json,subprocess,sys,unittest
from pathlib import Path
from test_recovery683 import Recovery683Tests,NONCE,OTHER

WORKER=Path(__file__).with_name("witness684.py")

class Witness684Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery683Tests("test_581_precommit_exit_leaves_no_ack")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
    def request(self,tip=None,nonce=NONCE):
        return {"journal":str(self.fx.path),
                "anchor_request":self.fx.fx.request,
                "trusted_ack_public_b64":base64.b64encode(self.fx.fx.public).decode(),
                "expected_tip":tip if tip is not None else self.fx.tip(),
                "expected_nonce":nonce,
                "expected_signature_b64":self.fx.ack["signature"],
                "expected_sequence":1}
    def run_worker(self,request,expected=0):
        done=subprocess.run([sys.executable,str(WORKER)],input=json.dumps(request),
                text=True,capture_output=True,timeout=30)
        self.assertEqual(done.returncode,expected,done.stderr+done.stdout)
        return json.loads(done.stdout) if expected==0 else done.stderr
    def committed(self):
        self.fx.crash("after_commit");self.fx.restart()
        return self.fx.tip()
    def test_589_postcommit_restart_signed_ack_witness(self):
        tip=self.committed()
        self.assertEqual(self.run_worker(self.request(tip))["tip"],tip)
    def test_590_precommit_absent_ack_denied(self):
        self.fx.crash("before_commit");self.fx.restart()
        self.assertIn("absent",self.run_worker(self.request(),2))
    def test_591_substituted_ack_signature_denied(self):
        tip=self.committed();request=self.request(tip)
        request["expected_signature_b64"]=base64.b64encode(b"0"*64).decode()
        self.assertIn("mismatch",self.run_worker(request,2))
    def test_592_wrong_highwater_denied(self):
        self.committed();request=self.request("f"*64)
        self.assertIn("mismatch",self.run_worker(request,2))
    def test_593_wrong_ack_challenge_denied(self):
        tip=self.committed()
        self.assertIn("absent",self.run_worker(self.request(tip,OTHER),2))
    def test_594_substituted_ack_key_denied(self):
        tip=self.committed();request=self.request(tip)
        request["trusted_ack_public_b64"]=base64.b64encode(b"1"*32).decode()
        self.assertIn("retained signer changed",self.run_worker(request,2))
    def test_595_retained_signature_tamper_denied(self):
        tip=self.committed()
        self.fx.ledger.db.execute("UPDATE receipts SET signature=? WHERE sequence=1",(b"0"*64,))
        self.assertIn("invalid retained",self.run_worker(self.request(tip),2))
    def test_596_repeated_witness_readback_no_second_admission(self):
        tip=self.committed();request=self.request(tip)
        for _ in range(3):self.run_worker(request)
        self.assertEqual(self.fx.ledger.audit(tip)["count"],1)

if __name__=="__main__":unittest.main(verbosity=2)
