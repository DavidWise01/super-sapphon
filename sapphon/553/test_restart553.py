"""SAPPHON-553 actual child-server terminate / restart / preserved tip test."""
import os, sqlite3, unittest
from test_crash552 import Crash552Tests
from restart553 import Supervisor553
from succession492 import Hold,public,ZERO
from tls550 import PinnedTLSClient550

@unittest.skipUnless(hasattr(os,'fork'),'POSIX fork required')
class Restart553Tests(unittest.TestCase):
    setUp=Crash552Tests.setUp
    stop=Crash552Tests.stop
    client_new=Crash552Tests.client_new
    proof=Crash552Tests.proof
    prepare=Crash552Tests.prepare
    crash=Crash552Tests.crash

    def provision(self):
        obj,proof,en=self.prepare()
        self.crash(obj,proof,en)
        self.stop() # Full parent server/socket termination before child creation.
        self.sv=Supervisor553(self.p,self.responder,public(self.operator),public(self.old))
        self.addCleanup(self.sv.stop)
        self.proof_signed=proof;self.en=en
        return obj

    def adopted(self,address):
        client=PinnedTLSClient550(address,public(self.witness),public(self.operator),public(self.old),self.p/'ca.pem',self.p/'client.crt',self.p/'client.key',tls_fp=self.ledger.genesis['tls_fp'])
        client.adopt_pair(self.proof_signed,self.en,ZERO)
        return client

    def test_01_fresh_service_recovers_exact_original(self):
        obj=self.provision();address,tip=self.sv.start()
        self.assertEqual(tip,self.ledger.audit()['tip'])
        self.assertEqual(self.adopted(address).read()['epoch'],0)
        self.assertEqual(obj._get()[0][0][2],'ACTIVE')

    def test_02_hard_kill_and_second_process_restart(self):
        self.provision();address,tip=self.sv.start();self.adopted(address).read()
        self.sv.kill();address2,tip2=self.sv.start()
        self.assertEqual(tip,tip2)
        self.assertEqual(self.adopted(address2).read()['epoch'],0)
        with sqlite3.connect(self.p/'tls.sqlite') as db:self.assertEqual(db.execute('select count(*) from changes').fetchone()[0],1)

    def test_03_old_pinned_client_must_hold(self):
        self.provision();address,_=self.sv.start()
        stale=PinnedTLSClient550(address,public(self.witness),public(self.operator),public(self.old),self.p/'ca.pem',self.p/'client.crt',self.p/'client.key',tls_fp=self.ledger.genesis['tls_fp'])
        with self.assertRaises(Hold):stale.read()

    def test_04_wrong_certificate_fails_closed(self):
        self.provision()
        with self.assertRaises(Hold):self.sv.start('server')

    def test_05_missing_original_commit_fails_closed(self):
        self.provision()
        with sqlite3.connect(self.p/'tls.sqlite') as db:db.execute('delete from changes')
        with self.assertRaises(Hold):self.sv.start()

    def test_06_retained_tip_conflict_fails_closed(self):
        self.provision()
        with sqlite3.connect(self.p/'floor.sqlite') as db:db.execute('insert into floor values(?,?)',(1,'f'*64))
        with self.assertRaises(Hold):self.sv.start()

    def test_07_missing_intent_fails_closed(self):
        self.provision()
        with sqlite3.connect(self.p/'intent.sqlite') as db:db.execute('delete from intent')
        with self.assertRaises(Hold):self.sv.start()

    def test_08_unpinned_joint_rollback_counterexample(self):
        self.provision()
        for name,table in [('tls.sqlite','changes'),('intent.sqlite','intent')]:
            with sqlite3.connect(self.p/name) as db:db.execute('delete from '+table)
        # A surviving floor is mandatory; deleting it as well permits genesis reconstruction.
        with sqlite3.connect(self.p/'floor.sqlite') as db:db.execute('delete from floor')
        self.assertEqual(self.ledger.audit()['epoch'],0)

if __name__=='__main__':unittest.main(verbosity=2)
