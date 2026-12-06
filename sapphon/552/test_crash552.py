"""Actual os._exit crash test for post-TLS-commit, pre-context-activation window."""
import json, os, sqlite3, unittest
import test_intent551 as intent_test
from crash552 import Crash552
from succession492 import Hold

@unittest.skipUnless(hasattr(os,'fork'),'requires POSIX fork')
class Crash552Tests(unittest.TestCase):
    setUp=intent_test.Intent551Tests.setUp
    stop=intent_test.Intent551Tests.stop
    client_new=intent_test.Intent551Tests.client_new
    proof=intent_test.Intent551Tests.proof
    def prepare(self):
        obj=Crash552(self.ledger,self.p/'intent.sqlite',self.p/'floor.sqlite')
        proof=self.proof()
        from tls550 import enrollment,fingerprint
        from succession492 import ZERO
        en=enrollment(self.operator,self.ledger.audit(),fingerprint(self.p/'successor.crt'),proof,ZERO)
        obj.prepare(self.p/'successor.crt',self.p/'successor.key',en,proof,self.server)
        self.responder.rotate_service_key(self.new,self.operator,'a'*64)
        return obj,proof,en
    def crash(self,obj,proof,en):
        pid=os.fork()
        if pid==0:
            try:
                obj.crash_commit(self.p/'successor.crt',self.p/'successor.key',en,proof,self.server)
            except BaseException:
                os._exit(99)
        ended,status=os.waitpid(pid,0)
        self.assertEqual(ended,pid)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status),76)
    def test_01_real_death_before_context_activation(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        self.assertEqual(self.ledger.audit()['epoch'],1)
        self.assertEqual(obj._get()[0][0][2],'PREPARED')
        # Parent's context was not changed by child; new TLS pin still rejected.
        with self.assertRaises(Hold):self.client_new().read()
    def test_02_recovery_exact_receipt(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        recovered=obj
        state=recovered.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
        self.assertEqual(state['epoch'],1)
        self.assertEqual(obj._get()[0][0][2],'ACTIVE')
    def test_03_repeated_recovery_idempotent(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        a=obj.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
        b=Crash552(self.ledger,self.p/'intent.sqlite',self.p/'floor.sqlite').reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
        self.assertEqual(a,b)
    def test_04_missing_committed_tls_row_hold(self):
        obj,proof,en=self.prepare()
        with self.assertRaises(Hold):obj.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
    def test_05_deleted_committed_row_hold(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        with sqlite3.connect(self.p/'tls.sqlite') as db:db.execute('DELETE FROM changes')
        with self.assertRaises(Hold):obj.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
    def test_06_replaced_intent_hold(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        with sqlite3.connect(self.p/'intent.sqlite') as db:db.execute("UPDATE intent SET body='{}'")
        with self.assertRaises(Hold):obj.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
    def test_07_wrong_successor_certificate_hold(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        with self.assertRaises(Hold):obj.reconcile_after_crash(self.p/'server.crt',self.p/'server.key',self.server)
    def test_08_mismatched_retained_tip_hold(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        with sqlite3.connect(self.p/'floor.sqlite') as db:db.execute('INSERT INTO floor VALUES(?,?)',(1,'f'*64))
        with self.assertRaises(Hold):obj.reconcile_after_crash(self.p/'successor.crt',self.p/'successor.key',self.server)
    def test_09_local_joint_rollback_counterexample(self):
        obj,proof,en=self.prepare();self.crash(obj,proof,en)
        for name,table in [('tls.sqlite','changes'),('intent.sqlite','intent')]:
            with sqlite3.connect(self.p/name) as db:db.execute('DELETE FROM '+table)
        self.assertEqual(Crash552(self.ledger,self.p/'intent.sqlite',self.p/'floor.sqlite').audit()['epoch'],0)

if __name__=='__main__':unittest.main(verbosity=2)
