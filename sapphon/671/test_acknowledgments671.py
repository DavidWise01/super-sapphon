"""SAPPHON-671: eight distinct one-use recovery receipt succession controls."""
import unittest
from test_recovery670 import Recovery670Tests
from test_admission669 import CH1 as R1,CH2 as R2
from test_receipts667 import C2
from test_admission665 import N2
from checkpoint619 import GENESIS
from dual_highwater614 import Hold
from acknowledgments671 import Acknowledgments671

A1="custodian-671-recovery-ack-001"
A2="custodian-671-recovery-ack-002"

class Acknowledgments671Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Recovery670Tests("test_477_precommit_exit_rollback")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.first_admission=self.fx.admit()
        self.path=self.fx.fixture.path.parent/"acknowledgments671.db"
        self.chain=Acknowledgments671(self.path,self.fx.fixture.ledger)
        self.addCleanup(lambda:self.chain.close())
    def first(self,challenge=A1,previous=GENESIS):
        return self.chain.consume(challenge,R1,self.first_admission["commitment"],
                self.first_admission["highwater"],self.fx.original(),previous)
    def restart(self):
        self.chain.close()
        self.fx.restart()
        self.chain=Acknowledgments671(self.path,self.fx.fixture.ledger)
    def second(self,previous):
        receipt667=self.fx.fixture.fx.fx
        receipt1=self.fx.fixture.fx.first["highwater"]
        receipt2=receipt667.second(receipt1)
        recovered666=receipt667.fx.f.ledger
        row=recovered666.db.execute("""SELECT commitment,highwater,original
                             FROM selected WHERE ordinal=2""").fetchone()
        recovered670=self.fx.fixture.ledger.interruptible_consume(
            R2,[receipt667.path],2,receipt2["highwater"],receipt1,
            C2,N2,row[0],row[1],row[2])
        return self.chain.consume(A2,R2,recovered670["commitment"],
                                  receipt2["highwater"],row[2],previous)
    def test_485_exact_signed_original_acknowledged(self):
        result=self.first()
        self.assertEqual(self.chain.latest(),(1,result["highwater"]))
    def test_486_two_original_recovery_acknowledgments(self):
        first=self.first()
        second=self.second(first["highwater"])
        self.assertEqual(self.chain.latest(),(2,second["highwater"]))
    def test_487_challenge_replay_across_restart_denied(self):
        first=self.first();self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.first(previous=first["highwater"])
    def test_488_new_challenge_same_recovery_admission_denied(self):
        first=self.first()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.first(challenge=A2,previous=first["highwater"])
    def test_489_exact_original_recovery_after_restart(self):
        first=self.first();self.restart()
        got=self.chain.recover(1,first["highwater"],A1,
                               self.first_admission["commitment"])
        self.assertEqual(got["original"],self.fx.original())
    def test_490_old_retained_highwater_denied(self):
        self.first();self.restart()
        with self.assertRaisesRegex(Hold,"rollback"):
            self.chain.recover(1,GENESIS,A1,self.first_admission["commitment"])
    def test_491_competing_predecessor_denied(self):
        first=self.first()
        with self.assertRaisesRegex(Hold,"predecessor mismatch"):
            self.second(GENESIS)
        self.assertEqual(self.chain.latest(),(1,first["highwater"]))
    def test_492_signed_original_byte_tampering_denied(self):
        self.first()
        self.chain.db.execute("UPDATE acknowledgments SET original=? WHERE sequence=1",(b"{}",))
        with self.assertRaises(Hold):self.chain.latest()

if __name__=="__main__":
    unittest.main(verbosity=2)
