"""SAPPHON-679: eight forced-termination recovery qualification controls."""
import os,unittest
from dual_highwater614 import Hold
from checkpoint676 import GENESIS
from test_checkpoint676 import Checkpoint676Tests
from recovery679 import Consumption679

CH1="sapphon679-recovery-challenge-001"
CH2="sapphon679-recovery-challenge-002"

class Recovery679Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Checkpoint676Tests("test_525_signed_checkpoint_exact_original")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.path=self.fx.path.parent/"recovery679.db"
        self.ledger=Consumption679(self.path)
        self.addCleanup(self.ledger.close)
    def inputs(self,challenge=CH1):
        return (challenge,self.fx.fx.fx.path,self.fx.pin,self.fx.path,
                self.fx.public,self.fx.digest,GENESIS,1,GENESIS)
    def restart(self):
        self.ledger.close()
        self.ledger=Consumption679(self.path)
    def crash(self,where):
        if not hasattr(os,"fork"):self.skipTest("POSIX only")
        pid=os.fork()
        if pid==0:
            try:
                self.ledger.close()
                child=Consumption679(self.path)
                os.environ["SAPPHON679_CI_EXIT"]="1"
                child.admit_once(*self.inputs(),interrupt=where)
                os._exit(90)
            except BaseException:
                os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),83 if where=="before_commit" else 84)
    def committed(self):
        tip=self.ledger.db.execute("SELECT tip FROM pins WHERE seq=1").fetchone()
        return tip[0]
    def exact_original(self):
        from dual_highwater614 import H
        import base64
        return H(base64.b64decode(self.fx.pin["original_b64"]))
    def readback(self,tip,challenge=CH1,original=None):
        return self.ledger.recover(challenge,tip,self.fx.digest,
             self.exact_original() if original is None else original)
    def test_549_precommit_hard_exit_leaves_no_pin(self):
        self.crash("before_commit");self.restart()
        self.assertEqual(self.ledger.audit(GENESIS)["sequence"],0)
    def test_550_precommit_leaves_no_consumption(self):
        self.crash("before_commit");self.restart()
        self.assertEqual(self.ledger.db.execute("SELECT COUNT(*) FROM consumptions").fetchone()[0],0)
        with self.assertRaisesRegex(Hold,"absent"):
            self.readback(GENESIS)
    def test_551_postcommit_exit_recovers_exact_original(self):
        self.crash("after_commit");self.restart()
        self.assertEqual(self.readback(self.committed())["original_sha"],self.exact_original())
    def test_552_postcommit_same_challenge_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):
            self.ledger.admit_once(*self.inputs()[:6],self.committed(),1,GENESIS)
    def test_553_postcommit_new_challenge_same_pin_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"stale"):
            self.ledger.admit_once(*self.inputs(CH2)[:6],self.committed(),1,GENESIS)
    def test_554_wrong_retained_original_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"mismatch"):
            self.readback(self.committed(),original="f"*64)
    def test_555_repeated_readback_does_not_consume(self):
        self.crash("after_commit");self.restart()
        tip=self.committed()
        for _ in range(3):self.readback(tip)
        self.assertEqual(self.ledger.audit(tip)["sequence"],1)
    def test_556_postcommit_tampering_denied(self):
        self.crash("after_commit");self.restart()
        self.ledger.db.execute("UPDATE consumptions SET consumption_sha=? WHERE seq=1",("f"*64,))
        with self.assertRaisesRegex(Hold,"commitment altered"):
            self.readback(self.committed())

if __name__=="__main__":unittest.main(verbosity=2)
