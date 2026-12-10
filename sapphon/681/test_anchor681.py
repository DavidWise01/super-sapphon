"""Eight SAPPHON-681 external-anchor simulation qualification controls."""
import base64,json,subprocess,sys,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,raw
from test_witness680 import Witness680Tests
from anchor681 import create_anchor

WORKER=Path(__file__).with_name("anchor681.py")

class Anchor681Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Witness680Tests("test_557_postcommit_independent_interpreter_exact_original")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.fx.fx.crash("after_commit");self.fx.fx.restart()
        self.tip=self.fx.fx.committed()
        self.recovery=self.fx.request(self.tip)
        self.key=Ed25519PrivateKey.generate()
        self.anchor_path=self.fx.fx.path.parent/"separate-anchor681.json"
        self.anchor=create_anchor(self.recovery,self.key)
        self.save()
    def save(self):
        self.anchor_path.write_bytes(raw(self.anchor))
        self.digest=H(self.anchor_path.read_bytes())
    def request(self):
        return {"recovery":self.recovery,"anchor_path":str(self.anchor_path),
                "trusted_anchor_sha":self.digest,
                "trusted_anchor_key_b64":base64.b64encode(
                    self.key.public_key().public_bytes_raw()).decode()}
    def check(self,request=None,status=0):
        output=subprocess.run([sys.executable,str(WORKER)],
            input=json.dumps(request or self.request()),text=True,
            capture_output=True,timeout=25)
        self.assertEqual(output.returncode,status,output.stdout+output.stderr)
        return json.loads(output.stdout) if status==0 else output.stderr
    def test_565_fresh_process_anchor_readback(self):
        self.assertEqual(self.check()["tip"],self.tip)
    def test_566_anchor_byte_substitution_denied(self):
        self.anchor_path.write_bytes(self.anchor_path.read_bytes()+b" ")
        self.assertIn("digest mismatch",self.check(status=2))
    def test_567_competing_public_key_denied(self):
        request=self.request()
        other=Ed25519PrivateKey.generate()
        request["trusted_anchor_key_b64"]=base64.b64encode(
            other.public_key().public_bytes_raw()).decode()
        self.assertIn("pinned key mismatch",self.check(request,2))
    def test_568_forged_signed_anchor_denied(self):
        self.anchor["signature"]=base64.b64encode(b"0"*64).decode()
        self.save()
        self.assertIn("invalid signed anchor",self.check(status=2))
    def test_569_stale_trusted_anchor_digest_denied(self):
        request=self.request();request["trusted_anchor_sha"]="f"*64
        self.assertIn("digest mismatch",self.check(request,2))
    def test_570_rollback_journal_denied(self):
        self.fx.fx.ledger.db.execute("DELETE FROM consumptions")
        self.fx.fx.ledger.db.execute("DELETE FROM pins")
        self.assertIn("rollback",self.check(status=2))
    def test_571_competing_highwater_denied(self):
        request=self.request()
        request["recovery"]=dict(self.recovery,expected_tip="f"*64)
        self.assertIn("highwater or original mismatch",self.check(request,2))
    def test_572_repeated_witness_checks_read_only(self):
        for _ in range(3):self.check()
        self.assertEqual(self.fx.fx.ledger.audit(self.tip)["sequence"],1)

if __name__=="__main__":unittest.main(verbosity=2)
