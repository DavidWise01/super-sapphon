"""SAPPHON-650: eight restart, rollback, commit, and replay controls.

Two tests run real child processes ending with os._exit(73/74).
They validate SQLite transaction boundaries on GitHub's CI filesystem,
NOT physical machine crashes or independent custody.
"""
import base64,copy,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from dual_highwater614 import H,Hold,raw,pub_bytes
from checkpoint619 import GENESIS
from external_custodian646 import fixture_sign
from enrollment_freshness648 import Enrollment648,fixture_response
from challenge_succession649 import fixture_sign649
from recovery650 import Recovery650

ID="fixture-custodian-650"
OP="not-externally-controlled"
URL="https://custodian.example.org/sapphon/647/evidence.json"
CP="a"*64
NONCE0="custodian-650-enrollment-nonce-001"
NONCE1="custodian-650-challenge-one-001"
NONCE2="custodian-650-challenge-two-002"

class Recovery650Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.key=Ed25519PrivateKey.generate()
        self.evidence=fixture_sign(self.key,ID,CP,OP)
        self.external_tip=H(raw(self.evidence))
        self.enroll_path=self.root/"enrollment.db"
        self.succession_path=self.root/"receipts.db"
        self.parent=Enrollment648(self.enroll_path,ID,OP,URL,self.key.public_key(),CP,self.external_tip)
        self.addCleanup(self.parent.close)
        self.parent.consume(NONCE0,self.evidence,
                  fixture_response(self.key,ID,OP,URL,NONCE0,self.evidence),self.external_tip)
        self.store=Recovery650(self.succession_path,self.parent)
        self.addCleanup(lambda:self.store.close() if self.store else None)

    def signed(self,nonce=NONCE1,seq=None,prior=None):
        current,tip=self.store.latest()
        return fixture_sign649(self.key,self.parent,nonce,
                  seq if seq is not None else current+1,
                  prior if prior is not None else tip,self.evidence)

    def write(self,nonce=NONCE1,record=None,prior=None,tip=None):
        return self.store.consume_interruptible(nonce,self.evidence,
              record if record is not None else self.signed(nonce),
              tip if tip is not None else self.external_tip,
              prior if prior is not None else self.store.latest()[1])

    def hard_exit(self,nonce,interrupt,record,prior):
        payload={"public":base64.b64encode(pub_bytes(self.key.public_key())).decode(),
                 "identity":ID,"operator":OP,"endpoint":URL,
                 "checkpoint":CP,"external_tip":self.external_tip,
                 "enrollment_path":str(self.enroll_path),
                 "succession_path":str(self.succession_path),
                 "nonce":nonce,"evidence":self.evidence,"response":record,
                 "predecessor":prior,"interrupt":interrupt}
        path=self.root/"subprocess.json";path.write_bytes(raw(payload))
        env=os.environ.copy();env["SAPPHON650_CI_HARD_EXIT"]="1"
        proc=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker650.py"),
                             str(path)],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        if proc.returncode not in (73,74):
            self.fail(f"unexpected worker code={proc.returncode}: {proc.stderr.decode()[:600]}")
        return proc.returncode

    def restart(self):
        self.store.close();self.store=Recovery650(self.succession_path,self.parent)

    def test_317_hard_exit_before_commit_is_rolled_back(self):
        record=self.signed()
        self.assertEqual(self.hard_exit(NONCE1,"before_commit",record,GENESIS),73)
        self.restart()
        self.assertEqual(self.store.latest(),(0,GENESIS))
        self.assertEqual(self.write(record=record)["sequence"],1)

    def test_318_hard_exit_after_commit_retains_exact_bytes(self):
        record=self.signed();expected=H(raw(record))
        self.assertEqual(self.hard_exit(NONCE1,"after_commit",record,GENESIS),74)
        self.restart()
        self.assertEqual(self.store.exact_readback(1,expected)["original_bytes"],raw(record))

    def test_319_restart_rejects_lost_ack_replay(self):
        record=self.signed()
        self.hard_exit(NONCE1,"after_commit",record,GENESIS)
        self.restart()
        with self.assertRaises(Hold):self.write(record=record)

    def test_320_recovery_refuses_stale_externally_retained_tip(self):
        record=self.signed();self.write(record=record)
        self.restart()
        with self.assertRaisesRegex(Hold,"retained highwater"):
            self.store.exact_readback(1,GENESIS)

    def test_321_two_exact_successors_after_recovery(self):
        self.write()
        self.restart()
        self.write(NONCE2)
        self.assertEqual(self.store.latest()[0],2)

    def test_322_uncommitted_tampering_detected(self):
        self.write()
        self.store.db.execute("UPDATE receipts SET record=? WHERE seq=1",(b"{}",))
        with self.assertRaises(Hold):self.store.latest()

    def test_323_stale_predecessor_denied_without_write(self):
        self.write()
        with self.assertRaisesRegex(Hold,"stale externally"):
            self.write(NONCE2,prior=GENESIS)
        self.assertEqual(self.store.latest()[0],1)

    def test_324_remote_external_highwater_conflict(self):
        with self.assertRaisesRegex(Hold,"externally trusted"):
            self.write(tip="f"*64)
        self.assertEqual(self.store.latest()[0],0)

if __name__=="__main__":unittest.main(verbosity=2)
