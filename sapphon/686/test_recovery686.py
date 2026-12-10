"""SAPPHON-686: eight interrupted observation recovery controls."""
import os,unittest
from dual_highwater614 import Hold
from checkpoint676 import GENESIS
from test_registry685 import Registry685Tests,N1,N2
from recovery686 import WitnessRecovery686

class Recovery686Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Registry685Tests("test_597_first_exact_signed_witness_observation")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.fx.ledger.close()
        self.path=self.fx.path.parent/"recovery686.db"
        self.ledger=WitnessRecovery686(self.path)
        self.addCleanup(self.ledger.close)
    def restart(self):
        self.ledger.close();self.ledger=WitnessRecovery686(self.path)
    def crash(self,mode):
        if not hasattr(os,"fork"):self.skipTest("POSIX fork required")
        pid=os.fork()
        if pid==0:
            try:
                self.ledger.close()
                child=WitnessRecovery686(self.path)
                os.environ["SAPPHON686_CI_EXIT"]="1"
                child.observe(self.fx.request,N1,GENESIS,interrupt=mode)
                os._exit(90)
            except BaseException:os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),83 if mode=="before_commit" else 84)
    def tip(self):
        row=self.ledger.db.execute("SELECT commitment FROM observations WHERE ordinal=1").fetchone()
        return row[0] if row else GENESIS
    def readback(self,nonce=N1,tip=None,highwater=None,anchor=None):
        return self.ledger.recover(nonce,self.tip() if tip is None else tip,
            self.fx.tip if highwater is None else highwater,
            self.fx.request["anchor_request"]["trusted_anchor_sha"] if anchor is None else anchor,1)
    def test_605_precommit_hard_exit_rollback(self):
        self.crash("before_commit");self.restart()
        self.assertEqual(self.ledger.audit(GENESIS)["count"],0)
    def test_606_precommit_exact_recovery_absent(self):
        self.crash("before_commit");self.restart()
        with self.assertRaisesRegex(Hold,"absent"):self.readback(tip=GENESIS)
    def test_607_postcommit_exact_readback(self):
        self.crash("after_commit");self.restart()
        self.assertEqual(self.readback()["observed_highwater"],self.fx.tip)
    def test_608_postcommit_replay_after_restart_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"nonce replay"):
            self.ledger.observe(self.fx.request,N1,self.tip())
    def test_609_second_nonce_same_witness_highwater_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"already observed"):
            self.ledger.observe(self.fx.request,N2,self.tip())
    def test_610_wrong_original_anchor_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"mismatch"):
            self.readback(anchor="f"*64)
    def test_611_repeated_readback_does_not_consume_again(self):
        self.crash("after_commit");self.restart()
        for _ in range(3):self.readback()
        self.assertEqual(self.ledger.audit(self.tip())["count"],1)
    def test_612_retained_observation_tampering_denied(self):
        self.crash("after_commit");self.restart()
        self.ledger.db.execute("UPDATE observations SET anchor_sha=? WHERE ordinal=1",("f"*64,))
        with self.assertRaisesRegex(Hold,"commitment altered"):self.readback()

if __name__=="__main__":unittest.main(verbosity=2)
