"""SAPPHON-663 eight focused recovery-acknowledgment controls."""
import unittest
from test_recovery662 import Recovery662Tests
from acknowledgments663 import Acknowledgments663
from succession655 import sign_fixture
from test_selection656 import C2
from test_acknowledgments659 import A2,T2
from checkpoint619 import GENESIS
from dual_highwater614 import H,Hold,raw
from test_admission661 import TOKEN1,TOKEN2
from test_acknowledgments659 import A1

CH1="custodian-663-recovery-ack-001"
CH2="custodian-663-recovery-ack-002"

class Acknowledgments663Tests(unittest.TestCase):
    def setUp(self):
        self.f=Recovery662Tests("test_413_before_commit_exit_rolls_back")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.committed=self.f.admit()
        self.path=self.f.fixture.fixture.fixture.fixture.root/"recovery-ack663.db"
        self.chain=Acknowledgments663(self.path,self.f.fixture.ledger)
        self.addCleanup(lambda:self.chain.close())
    def first(self,challenge=CH1,token=TOKEN1,commitment=None,checkpoint=None,
              original=None,previous=GENESIS):
        return self.chain.consume(challenge,token,
            commitment if commitment is not None else self.committed["commitment"],
            checkpoint if checkpoint is not None else self.committed["checkpoint"],
            original if original is not None else self.f.signed(),previous)
    def restart(self):
        self.chain.close()
        self.f.resume()
        self.chain=Acknowledgments663(self.path,self.f.fixture.ledger)
    def second(self,previous):
        selection=self.f.fixture.fixture
        f=selection.fixture
        g=f.fixture
        signed=sign_fixture(g.witness,2,C2,g.tip1,g.retained["highwater"],1,g.admission_sha)
        tip2=g.first.append(C2,signed,g.tip1,g.retained["highwater"],1)["tip"]
        admission=f.admissions.interruptible_admit(T2,[g.path655],2,tip2,g.tip1,g.retained["highwater"])
        ack=f.ack.consume(A2,T2,admission["commitment"],tip2,raw(signed),selection.first_ack["highwater"])
        receipt=self.f.fixture.ledger.interruptible_admit(
             TOKEN2,[f.ack_path],2,ack["highwater"],selection.first_ack["highwater"],
             A2,admission["commitment"],tip2,raw(signed))
        return self.chain.consume(CH2,TOKEN2,receipt["commitment"],
                                  ack["highwater"],raw(signed),previous)
    def test_421_exact_original_acknowledged(self):
        result=self.first()
        self.assertEqual(self.chain.latest(),(1,result["highwater"]))
    def test_422_two_successive_recovered_admissions(self):
        result=self.first()
        second=self.second(result["highwater"])
        self.assertEqual(self.chain.latest(),(2,second["highwater"]))
    def test_423_challenge_replay_after_restart_denied(self):
        result=self.first();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.first(previous=result["highwater"])
    def test_424_new_challenge_same_admission_denied(self):
        result=self.first()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.first(challenge=CH2,previous=result["highwater"])
    def test_425_exact_original_recovery_after_restart(self):
        result=self.first();self.restart()
        got=self.chain.recover(1,result["highwater"],CH1,self.committed["commitment"])
        self.assertEqual(got["original"],self.f.signed())
    def test_426_stale_external_highwater_denied(self):
        self.first();self.restart()
        with self.assertRaisesRegex(Hold,"highwater rollback"):
            self.chain.recover(1,GENESIS,CH1,self.committed["commitment"])
    def test_427_competing_predecessor_denied(self):
        result=self.first()
        with self.assertRaisesRegex(Hold,"historical highwater mismatch"):
            self.second(GENESIS)
        self.assertEqual(self.chain.latest(),(1,result["highwater"]))
    def test_428_tampered_exact_original_refused(self):
        self.first()
        self.chain.db.execute("UPDATE records SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaises(Hold):self.chain.latest()

if __name__=="__main__":unittest.main(verbosity=2)
