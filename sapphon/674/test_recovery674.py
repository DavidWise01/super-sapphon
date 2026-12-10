"""SAPPHON-674: interrupted recovered-acknowledgment admission controls (Linux CI)."""
import os,unittest
from test_admission673 import Admission673Tests,N1,N2
from dual_highwater614 import Hold
from recovery674 import Admission674

class Recovery674Tests(unittest.TestCase):
    def setUp(self):
        self.base=Admission673Tests("test_501_exact_first_acknowledgment_admission")
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.base.ledger.close()
        self.path=self.base.fx.fx.path.parent/"recovery674.db"
        self.ledger=Admission674(self.path,self.base.fx.fx.fx.fixture.ledger)
        self.addCleanup(self.ledger.close)
    def args(self,challenge=N1):
        x=self.base.fx;f=x.fx
        return (challenge,[f.path],1,x.first["highwater"],
                __import__("checkpoint619").GENESIS,
                __import__("test_acknowledgments671").A1,
                __import__("test_admission669").CH1,
                f.first_admission["commitment"],
                f.first_admission["highwater"],f.fx.original())
    def admit(self,challenge=N1,interrupt=None):
        return self.ledger.interruptible_admit(*self.args(challenge),interrupt=interrupt)
    def restart(self):
        self.ledger.close()
        self.ledger=Admission674(self.path,self.base.fx.fx.fx.fixture.ledger)
    def crash(self,where):
        if not hasattr(os,"fork"):self.skipTest("requires POSIX fork")
        # Parent holds no transaction; child opens its own SQLite handle.
        pid=os.fork()
        if pid==0:
            try:
                self.ledger.close()
                worker=Admission674(self.path,self.base.fx.fx.fx.fixture.ledger)
                os.environ["SAPPHON674_CI_EXIT"]="1"
                worker.interruptible_admit(*self.args(),interrupt=where)
                os._exit(90)
            except BaseException:
                os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),83 if where=="before_commit" else 84)
    def recover(self,commitment,highwater=None,original=None):
        a=self.args()
        return self.ledger.recover(N1,commitment,highwater or a[3],
                                   a[-1] if original is None else original)
    def test_509_precommit_termination_leaves_no_admission(self):
        self.crash("before_commit");self.restart()
        self.assertEqual(self.ledger.audit(),0)
    def test_510_precommit_absent_recovery_denied(self):
        self.crash("before_commit");self.restart()
        with self.assertRaisesRegex(Hold,"mismatch"):
            self.recover("f"*64)
    def test_511_postcommit_lost_response_exact_original(self):
        self.crash("after_commit");self.restart()
        row=self.ledger.db.execute("SELECT commitment FROM admissions").fetchone()
        self.assertEqual(self.recover(row[0])["original"],self.args()[-1])
    def test_512_postcommit_challenge_replay_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"challenge replay"):self.admit()
    def test_513_postcommit_new_nonce_same_highwater_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"already admitted"):self.admit(N2)
    def test_514_postcommit_wrong_signed_original_denied(self):
        self.crash("after_commit");self.restart()
        row=self.ledger.db.execute("SELECT commitment FROM admissions").fetchone()
        with self.assertRaisesRegex(Hold,"mismatch"):self.recover(row[0],original=b"{}")
    def test_515_postcommit_repeated_recovery_is_readonly(self):
        self.crash("after_commit");self.restart()
        row=self.ledger.db.execute("SELECT commitment FROM admissions").fetchone()
        for _ in range(3):self.recover(row[0])
        self.assertEqual(self.ledger.audit(),1)
    def test_516_committed_original_tampering_denied(self):
        self.admit()
        self.ledger.db.execute("UPDATE admissions SET original=? WHERE ordinal=1",(b"{}",))
        with self.assertRaisesRegex(Hold,"altered"):self.ledger.audit()

if __name__=="__main__":unittest.main(verbosity=2)
