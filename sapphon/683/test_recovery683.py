"""SAPPHON-683: eight interrupted signed-anchor acknowledgment controls."""
import os,base64,unittest
from dual_highwater614 import Hold
from checkpoint676 import GENESIS
from test_succession682 import Succession682Tests,NONCE,OTHER
from recovery683 import AnchorRecovery683

class Recovery683Tests(unittest.TestCase):
    def setUp(self):
        self.fx=Succession682Tests("test_573_first_signed_anchor_ack")
        self.fx.setUp();self.addCleanup(self.fx.doCleanups)
        self.fx.ledger.close()
        self.path=self.fx.path.parent/"recovery683.db"
        self.ledger=AnchorRecovery683(self.path)
        self.addCleanup(self.ledger.close)
        self.ack=self.fx.ack()
    def restart(self):
        self.ledger.close();self.ledger=AnchorRecovery683(self.path)
    def admit(self,ack=None,tip=GENESIS,interrupt=None):
        return self.ledger.admit(self.fx.request,ack or self.ack,
            self.fx.public,tip,interrupt=interrupt)
    def crash(self,mode):
        if not hasattr(os,"fork"):self.skipTest("POSIX fork required")
        pid=os.fork()
        if pid==0:
            try:
                self.ledger.close()
                child=AnchorRecovery683(self.path)
                os.environ["SAPPHON683_CI_EXIT"]="1"
                child.admit(self.fx.request,self.ack,self.fx.public,GENESIS,
                            interrupt=mode)
                os._exit(90)
            except BaseException:
                os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),83 if mode=="before_commit" else 84)
    def tip(self):
        row=self.ledger.db.execute("SELECT tip FROM receipts WHERE sequence=1").fetchone()
        return row[0] if row else GENESIS
    def recover(self,tip=None,signature=None,nonce=NONCE):
        return self.ledger.recover(nonce,self.tip() if tip is None else tip,
            self.fx.request["trusted_anchor_sha"],self.fx.request["recovery"]["expected_tip"],
            base64.b64decode(self.ack["signature"]) if signature is None else signature,
            self.fx.public)
    def test_581_precommit_exit_leaves_no_ack(self):
        self.crash("before_commit");self.restart()
        self.assertEqual(self.ledger.audit(GENESIS)["count"],0)
    def test_582_precommit_exact_recovery_absent(self):
        self.crash("before_commit");self.restart()
        with self.assertRaisesRegex(Hold,"absent"):self.recover(tip=GENESIS)
    def test_583_postcommit_exit_exact_signed_ack(self):
        self.crash("after_commit");self.restart()
        self.assertEqual(self.recover()["signature"],base64.b64decode(self.ack["signature"]))
    def test_584_postcommit_challenge_replay_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"replay"):self.admit(tip=self.tip())
    def test_585_new_nonce_same_anchor_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"already acknowledged"):
            self.admit(self.fx.ack(OTHER),tip=self.tip())
    def test_586_wrong_signed_bytes_recovery_denied(self):
        self.crash("after_commit");self.restart()
        with self.assertRaisesRegex(Hold,"mismatch"):self.recover(signature=b"0"*64)
    def test_587_repeated_recovery_does_not_admit(self):
        self.crash("after_commit");self.restart()
        for _ in range(3):self.recover()
        self.assertEqual(self.ledger.audit(self.tip())["count"],1)
    def test_588_retained_ack_tampering_denied(self):
        self.crash("after_commit");self.restart()
        self.ledger.db.execute("UPDATE receipts SET signature=? WHERE sequence=1",(b"0"*64,))
        with self.assertRaisesRegex(Hold,"signature altered"):self.recover()

if __name__=="__main__":unittest.main(verbosity=2)
