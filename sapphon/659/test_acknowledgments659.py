"""SAPPHON-659: eight durable acknowledgment-succession controls.

Self-contained 659 fixtures, no inherited unittest methods or helper
override. Original witness is a local Ed25519 test key, never external.
"""
import unittest
from test_selection656 import Branch656Tests,C2
from succession655 import sign_fixture
from recovery658 import Recovery658
from acknowledgments659 import Acknowledgments659
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw

A1="custodian-659-witness-acknowledgment-001"
A2="custodian-659-witness-acknowledgment-002"
T1="custodian-659-admission-001"
T2="custodian-659-admission-002"

class Acknowledgment659Tests(unittest.TestCase):
    def setUp(self):
        # Reuse 656 fixture initialization without inheriting its test methods.
        self.fixture=Branch656Tests("test_365_exact_original_signed_checkpoint_selected")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        self.adm_path=f.root/"admissions-658.db"
        self.admissions=Recovery658(self.adm_path,f.registry,f.witness.public_key(),f.admission_sha)
        self.addCleanup(lambda:self.admissions.close())
        self.ack_path=f.root/"acknowledgments-659.db"
        self.ack=Acknowledgments659(self.ack_path,self.admissions)
        self.addCleanup(lambda:self.ack.close())
        self.first_admission=self.admissions.interruptible_admit(
            T1,[f.path655],1,f.tip1,GENESIS,f.retained["highwater"])

    def append_second(self):
        f=self.fixture
        signed=sign_fixture(f.witness,2,C2,f.tip1,f.retained["highwater"],1,f.admission_sha)
        tip2=f.first.append(C2,signed,f.tip1,f.retained["highwater"],1)["tip"]
        second=self.admissions.interruptible_admit(
            T2,[f.path655],2,tip2,f.tip1,f.retained["highwater"])
        return signed,second

    def ack_first(self,challenge=A1,token=T1,commitment=None,tip=None,original=None,previous=GENESIS):
        f=self.fixture
        return self.ack.consume(challenge,token,
             commitment if commitment is not None else self.first_admission["commitment"],
             tip if tip is not None else f.tip1,
             original if original is not None else raw(f.record1),previous)

    def restart(self):
        self.ack.close();self.admissions.close()
        f=self.fixture
        self.admissions=Recovery658(self.adm_path,f.registry,f.witness.public_key(),f.admission_sha)
        self.ack=Acknowledgments659(self.ack_path,self.admissions)

    def test_389_first_exact_acknowledgment(self):
        result=self.ack_first()
        self.assertEqual(self.ack.latest(),(1,result["highwater"]))

    def test_390_two_successive_witness_acknowledgments(self):
        first=self.ack_first()
        signed,admission=self.append_second()
        second=self.ack.consume(A2,T2,admission["commitment"],admission["tip"],
                                raw(signed),first["highwater"])
        self.assertEqual(self.ack.latest(),(2,second["highwater"]))

    def test_391_nonce_replay_after_restart_refused(self):
        first=self.ack_first();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.ack_first(previous=first["highwater"])

    def test_392_new_challenge_same_admission_refused(self):
        first=self.ack_first()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.ack_first(challenge=A2,previous=first["highwater"])

    def test_393_exact_original_readback_after_restart(self):
        first=self.ack_first();self.restart()
        result=self.ack.recover(1,first["highwater"],A1,self.first_admission["commitment"])
        self.assertEqual(result["original"],raw(self.fixture.record1))

    def test_394_stale_retained_highwater_denied(self):
        self.ack_first();self.restart()
        with self.assertRaisesRegex(Hold,"highwater mismatch"):
            self.ack.recover(1,GENESIS,A1,self.first_admission["commitment"])

    def test_395_competing_predecessor_denied(self):
        first=self.ack_first()
        signed,admission=self.append_second()
        with self.assertRaisesRegex(Hold,"predecessor mismatch"):
            self.ack.consume(A2,T2,admission["commitment"],admission["tip"],
                             raw(signed),GENESIS)
        self.assertEqual(self.ack.latest()[0],1)

    def test_396_original_bytes_tamper_denied(self):
        self.ack_first()
        self.ack.db.execute("UPDATE acknowledgments SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"alteration"):
            self.ack.latest()

if __name__=="__main__":
    unittest.main(verbosity=2)
