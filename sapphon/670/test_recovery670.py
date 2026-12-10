"""SAPPHON-670: eight hard-exit and exact original custody controls."""
import base64,os,subprocess,sys,unittest
from pathlib import Path
from dual_highwater614 import H,Hold,raw,pub_bytes
from test_admission669 import Admission669Tests,CH1,CH2
from test_receipts667 import C1
from test_admission665 import N1
from checkpoint619 import GENESIS
from admission669 import DOMAIN
from recovery670 import Recovery670

class Recovery670Tests(unittest.TestCase):
    def setUp(self):
        self.fixture=Admission669Tests("test_469_exact_first_receipt_admission")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.ledger.close()
        self.fixture.ledger=Recovery670(self.fixture.path,self.fixture.fx.fx.fx.f.ledger)

    def original(self):return self.fixture.fx.fx.fx.original()
    def highwater(self):return self.fixture.fx.first["highwater"]
    def expected_commitment(self):
        f=self.fixture;receipt=f.fx.fx;parent=f.ledger.parent
        body={"domain":DOMAIN,"challenge":CH1,
              "selected_path":str(receipt.path.resolve()),"receipt_sequence":1,
              "receipt_highwater":self.highwater(),"receipt_predecessor":GENESIS,
              "receipt_challenge":C1,"admission_nonce":N1,
              "admission_commitment":receipt.admission["commitment"],
              "acknowledgment_highwater":receipt.admission["highwater"],
              "original_sha":H(self.original()),
              "witness_sha":parent.parent.parent.witness_sha}
        return H(raw(body))
    def admit(self,challenge=CH1):
        receipt=self.fixture.fx.fx
        return self.fixture.ledger.interruptible_consume(
            challenge,[receipt.path],1,self.highwater(),GENESIS,C1,N1,
            receipt.admission["commitment"],receipt.admission["highwater"],
            self.original())
    def restart(self):
        self.fixture.ledger.close()
        self.fixture.ledger=Recovery670(self.fixture.path,self.fixture.fx.fx.fx.f.ledger)
    def recover(self,commitment=None,highwater=None,original=None):
        return self.fixture.ledger.reconcile(
            CH1,commitment if commitment is not None else self.expected_commitment(),
            highwater if highwater is not None else self.highwater(),
            original if original is not None else self.original())
    def hard_exit(self,interrupt):
        f=self.fixture; r=f.fx.fx.fx   # Recovery666Tests
        x=r.f.fixture                  # Checkpoint664Tests
        y=x.fx                         # Acknowledgments663Tests
        a661=y.f.fixture               # Admission661Tests
        s660=a661.fixture              # Selection660Tests
        base=s660.fixture              # Acknowledgment659Tests
        receipt=f.fx.fx
        p={"custodian_pub":base64.b64encode(pub_bytes(base.key.public_key())).decode(),
           "witness_pub":base64.b64encode(pub_bytes(base.witness.public_key())).decode(),
           "enroll_path":str(base.enroll_path),"identity":base.parent.identity,
           "operator":base.parent.operator,"endpoint":base.parent.endpoint,
           "checkpoint":base.parent.checkpoint,"external_tip":base.tip,
           "admission653_path":str(base.path),
           "reconciliation654_path":str(base.registry.path),
           "admission658_path":str(s660.adm_path),
           "admission662_path":str(a661.path),
           "admission666_path":str(r.f.path),
           "admission670_path":str(f.path),
           "admission_sha":base.admission_sha,
           "challenge":CH1,"candidate_path":str(receipt.path),
           "sequence":1,"retained_highwater":self.highwater(),
           "predecessor":GENESIS,"receipt_challenge":C1,
           "admission_nonce":N1,
           "admission_commitment":receipt.admission["commitment"],
           "acknowledgment_highwater":receipt.admission["highwater"],
           "original":base64.b64encode(self.original()).decode(),
           "interrupt":interrupt}
        source=base.root/"worker670.json"
        source.write_bytes(raw(p))
        env=os.environ.copy();env["SAPPHON670_CI_EXIT"]="1"
        result=subprocess.run([sys.executable,str(Path(__file__).parent/"crash_worker670.py"),
                  str(source)],capture_output=True,env=env,timeout=20)
        if result.returncode not in (83,84):
            self.fail(f"670 unexpected exit {result.returncode}: "+
                      result.stderr.decode()[-1800:])
        return result.returncode

    def test_477_precommit_exit_rollback(self):
        self.assertEqual(self.hard_exit("before_commit"),83)
        self.restart()
        self.assertEqual(self.fixture.ledger.audit(),0)
        with self.assertRaisesRegex(Hold,"absent"):self.recover()
    def test_478_postcommit_exit_exact_signed_original(self):
        self.assertEqual(self.hard_exit("after_commit"),84)
        self.restart()
        self.assertEqual(self.recover()["original"],self.original())
    def test_479_replayed_challenge_after_lost_acknowledgment_denied(self):
        self.hard_exit("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):self.admit()
        self.assertEqual(self.fixture.ledger.audit(),1)
    def test_480_new_challenge_same_receipt_highwater_denied(self):
        self.hard_exit("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"already consumed"):self.admit(CH2)
    def test_481_wrong_retained_commitment_denied(self):
        self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"original conflict"):
            self.recover(commitment="f"*64)
    def test_482_substituted_original_bytes_denied(self):
        self.admit();self.restart()
        with self.assertRaisesRegex(Hold,"original conflict"):
            self.recover(original=b"{}")
    def test_483_repeated_recovery_is_read_only(self):
        self.admit();self.restart()
        for _ in range(3):self.recover()
        self.assertEqual(self.fixture.ledger.audit(),1)
    def test_484_original_row_tamper_refused(self):
        self.admit()
        self.fixture.ledger.db.execute("UPDATE admissions SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.recover()

if __name__=="__main__":
    unittest.main(verbosity=2)
