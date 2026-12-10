"""Eight SAPPHON-675 standalone-process local witness controls."""
import base64,json,subprocess,sys,unittest
from pathlib import Path
from test_recovery674 import Recovery674Tests
from test_admission673 import N1
from dual_highwater614 import H

WORKER=Path(__file__).with_name("witness675.py")
class Witness675Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery674Tests("test_509_precommit_termination_leaves_no_admission")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
    def pin(self,commitment,challenge=N1):
        a=self.fx.args()
        return {"challenge":challenge,"highwater":a[3],
                "commitment":commitment,
                "original_b64":base64.b64encode(a[-1]).decode(),
                "witness_sha":self.fx.ledger.parent.parent.parent.parent.witness_sha,
                "parent_path":str(self.fx.ledger.parent.path.resolve())}
    def invoke(self,pin,expect=0):
        request={"path":str(self.fx.path),"pin":pin}
        done=subprocess.run([sys.executable,str(WORKER)],input=json.dumps(request),
            text=True,capture_output=True,timeout=20)
        self.assertEqual(done.returncode,expect,done.stderr+done.stdout)
        return json.loads(done.stdout) if expect==0 else done.stderr
    def admitted(self):
        result=self.fx.admit()
        return self.pin(result["commitment"])
    def test_517_fresh_interpreter_exact_readback(self):
        pin=self.admitted()
        self.assertEqual(self.invoke(pin)["original_sha"],H(self.fx.args()[-1]))
    def test_518_precommit_absence_denied(self):
        self.assertIn("absent",self.invoke(self.pin("f"*64),2))
    def test_519_wrong_commitment_denied(self):
        pin=self.admitted();pin["commitment"]="f"*64
        self.assertIn("mismatch",self.invoke(pin,2))
    def test_520_wrong_highwater_denied(self):
        pin=self.admitted();pin["highwater"]="f"*64
        self.assertIn("mismatch",self.invoke(pin,2))
    def test_521_substituted_original_denied(self):
        pin=self.admitted();pin["original_b64"]=base64.b64encode(b"{}").decode()
        self.assertIn("mismatch",self.invoke(pin,2))
    def test_522_substituted_witness_enrollment_denied(self):
        pin=self.admitted();pin["witness_sha"]="f"*64
        self.assertIn("binding mismatch",self.invoke(pin,2))
    def test_523_mutated_retained_row_denied(self):
        pin=self.admitted()
        self.fx.ledger.db.execute("UPDATE admissions SET original=? WHERE ordinal=1",(b"{}",))
        self.assertIn("digest mismatch",self.invoke(pin,2))
    def test_524_repeated_observation_no_new_admission(self):
        pin=self.admitted()
        before=self.fx.ledger.audit()
        for _ in range(3):self.invoke(pin)
        self.assertEqual(self.fx.ledger.audit(),before)
if __name__=="__main__":unittest.main(verbosity=2)
