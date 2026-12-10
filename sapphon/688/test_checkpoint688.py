"""Eight SAPPHON-688 signed recovery-witness checkpoint controls."""
import base64,json,subprocess,sys,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,raw
from test_witness687 import Witness687Tests
from checkpoint688 import make_checkpoint

WORKER=Path(__file__).with_name("checkpoint688.py")

class Checkpoint688Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Witness687Tests("test_613_postcommit_exact_fresh_process_readback")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.tip=self.fx.committed()
        self.witness=self.fx.request(self.tip)
        self.key=Ed25519PrivateKey.generate()
        self.checkpoint=make_checkpoint(self.witness,self.key)
        self.path=self.fx.fx.path.parent/"signed_witness_checkpoint688.json"
        self.save()
    def save(self):
        self.path.write_bytes(raw(self.checkpoint))
        self.digest=H(self.path.read_bytes())
    def request(self):
        return {"witness_request":self.witness,"checkpoint_path":str(self.path),
                "trusted_checkpoint_sha":self.digest,
                "trusted_public_b64":base64.b64encode(
                    self.key.public_key().public_bytes_raw()).decode()}
    def run_worker(self,req=None,status=0):
        done=subprocess.run([sys.executable,str(WORKER)],
             input=json.dumps(self.request() if req is None else req),
             text=True,capture_output=True,timeout=30)
        self.assertEqual(done.returncode,status,done.stdout+done.stderr)
        return json.loads(done.stdout) if status==0 else done.stderr
    def test_621_separately_retained_signed_checkpoint_readback(self):
        self.assertEqual(self.run_worker()["registry_tip"],self.tip)
    def test_622_checkpoint_byte_substitution_denied(self):
        self.path.write_bytes(self.path.read_bytes()+b" ")
        self.assertIn("digest mismatch",self.run_worker(status=2))
    def test_623_trusted_signer_substitution_denied(self):
        req=self.request()
        other=Ed25519PrivateKey.generate()
        req["trusted_public_b64"]=base64.b64encode(
             other.public_key().public_bytes_raw()).decode()
        self.assertIn("signer mismatch",self.run_worker(req,2))
    def test_624_forged_signature_denied(self):
        self.checkpoint["signature"]=base64.b64encode(b"0"*64).decode()
        self.save()
        self.assertIn("invalid checkpoint signature",self.run_worker(status=2))
    def test_625_stale_trusted_digest_denied(self):
        req=self.request();req["trusted_checkpoint_sha"]="f"*64
        self.assertIn("digest mismatch",self.run_worker(req,2))
    def test_626_competing_expected_highwater_denied(self):
        req=self.request()
        req["witness_request"]=dict(self.witness,expected_registry_tip="f"*64)
        self.assertIn("highwater diverge",self.run_worker(req,2))
    def test_627_deleted_registry_history_denied(self):
        self.fx.fx.ledger.db.execute("DELETE FROM observations")
        self.assertIn("retained highwater rollback",self.run_worker(status=2))
    def test_628_repeated_readback_has_no_second_admission(self):
        for _ in range(3):self.run_worker()
        self.assertEqual(self.fx.fx.ledger.audit(self.tip)["count"],1)
if __name__=="__main__":unittest.main(verbosity=2)
