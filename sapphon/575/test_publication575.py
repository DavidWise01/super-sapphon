"""Focused SAPPHON-575 publication nonce and reconciliation tests."""
import copy, os, sqlite3, tempfile, unittest, multiprocessing
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ack573 import PROTOCOL as ACK_PROTOCOL
from remote_ack574 import PROTO
from succession492 import Hold, certified, digest, public
from inventory571 import ZERO
from publication575 import PublicationCustodian575,OriginReconciliation575

class Publication575Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.op=Ed25519PrivateKey.generate();self.origin=Ed25519PrivateKey.generate()
        self.pin='a'*64;self.floor='b'*64;self.pk=public(self.op)
        self.remote_db=self.root/'remote.db';self.local_db=self.root/'origin.db'
        self.remote=PublicationCustodian575(self.remote_db,self.op,self.pin,self.floor,public(self.origin))
        self.local=OriginReconciliation575(self.remote,self.local_db)
        self.certificates=[]
    def make(self,nonce=None):
        index=len(self.certificates)+1;prior=digest(self.certificates[-1]) if self.certificates else ZERO
        p_inv=self.certificates[-1]['body']['inventory_tip'] if self.certificates else ZERO
        cert=certified(self.op,{'protocol':ACK_PROTOCOL,'sequence':index,'predecessor':prior,
            'operator_public':self.pk,'enrollment_pin':self.pin,'floor_tip':self.floor,'ordinal':index,
            'inventory_tip':format(index,'064x'),'previous_inventory_tip':p_inv})
        authorization=certified(self.origin,{'protocol':PROTO,'operation':'publish',
            'nonce':nonce or format(index+900,'064x'),'certificate_digest':digest(cert)})
        return cert,authorization
    def publish(self):
        cert,auth=self.make();nonce=self.local.reserve(cert,auth)
        receipt=self.remote.publish(cert,auth);self.certificates.append(cert)
        return nonce,cert,auth,receipt
    def head(self):
        s=self.remote.audit_publications();return s['tip'],s['count']
    def test_01_signed_atomic_publication(self):
        n,c,a,r=self.publish();self.assertEqual(self.remote.audit_publications()['count'],1)
        self.assertEqual(r,self.remote.historical_receipt(n,authorization_digest=digest(a),expected_tip=self.head()[0],expected_count=1))
    def test_02_origin_pending_reconcile_original(self):
        n,c,a,r=self.publish();self.assertEqual(self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1),'RECOVERABLE_ORIGINAL')
        self.local.commit(n,r);self.assertEqual(self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1),'VERIFIED')
    def test_03_duplicate_remote_nonce_denied(self):
        n,c,a,r=self.publish()
        with self.assertRaises(Hold):self.remote.publish(c,a)
    def test_04_duplicate_origin_nonce_denied(self):
        n,c,a,r=self.publish()
        with self.assertRaises(Hold):self.local.reserve(c,a)
    def test_05_unauthorized_publish_denied(self):
        c,a=self.make();a=certified(Ed25519PrivateKey.generate(),a['body'])
        with self.assertRaises(Hold):self.remote.publish(c,a)
    def test_06_remote_sql_rollback_on_interruption(self):
        c,a=self.make();self.local.reserve(c,a)
        def boom():raise RuntimeError('interrupt before commit')
        with self.assertRaises(RuntimeError):self.remote.publish(c,a,before_commit=boom)
        self.assertEqual(self.remote.audit_publications()['count'],0)
    def test_07_remote_restart_retains_original(self):
        n,c,a,r=self.publish();tip,count=self.head()
        self.remote=PublicationCustodian575(self.remote_db,self.op,self.pin,self.floor,public(self.origin))
        self.local=OriginReconciliation575(self.remote,self.local_db)
        self.assertEqual(self.remote.historical_receipt(n,authorization_digest=digest(a),expected_tip=tip,expected_count=count),r)
    def test_08_remote_history_deleted_detected(self):
        n,c,a,r=self.publish()
        with closing(sqlite3.connect(self.remote_db)) as db:db.execute('DELETE FROM ack');db.commit()
        with self.assertRaises(Hold):self.remote.audit_publications()
    def test_09_nonce_journal_deleted_detected(self):
        self.publish()
        with closing(sqlite3.connect(self.remote_db)) as db:db.execute('DELETE FROM publication_nonces');db.commit()
        with self.assertRaises(Hold):self.remote.audit_publications()
    def test_10_tampered_remote_receipt_detected(self):
        self.publish()
        with closing(sqlite3.connect(self.remote_db)) as db:db.execute('UPDATE publication_nonces SET signed_receipt=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.remote.audit_publications()
    def test_11_stale_pinned_floor_denied(self):
        n,c,a,r=self.publish()
        with self.assertRaises(Hold):self.local.reconcile(n,pinned_remote_tip=ZERO,pinned_remote_count=0)
    def test_12_missing_origin_intent_denied(self):
        n,c,a,r=self.publish()
        with closing(sqlite3.connect(self.local_db)) as db:db.execute('DELETE FROM publication_intents');db.commit()
        with self.assertRaises(Hold):self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1)
    def test_13_origin_signature_substituted_denied(self):
        n,c,a,r=self.publish();wrong=certified(Ed25519PrivateKey.generate(),a['body'])
        with closing(sqlite3.connect(self.local_db)) as db:db.execute('UPDATE publication_intents SET authorization=?',( __import__('succession492').canonical(wrong),));db.commit()
        with self.assertRaises(Hold):self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1)
    def test_14_wrong_remote_reply_denied(self):
        n,c,a,r=self.publish();wrong=copy.deepcopy(r);wrong['body']['ack_tip']=ZERO
        with self.assertRaises(Hold):self.local.commit(n,wrong)
    def test_15_multiple_sequential_pins(self):
        n,c,a,r=self.publish();self.local.commit(n,r)
        n2,c2,a2,r2=self.publish();self.assertNotEqual(n,n2)
        self.assertEqual(self.local.reconcile(n2,pinned_remote_tip=self.head()[0],pinned_remote_count=2),'RECOVERABLE_ORIGINAL')
    def test_16_conflicting_remote_nonce_across_successor(self):
        n,c,a,r=self.publish();c2,a2=self.make(nonce=n)
        with self.assertRaises(Hold):self.remote.publish(c2,a2)
    def test_17_joint_reset_counterexample(self):
        self.publish()
        with closing(sqlite3.connect(self.remote_db)) as db:
            db.execute('DELETE FROM publication_nonces');db.execute('DELETE FROM ack');db.commit()
        self.assertEqual(self.remote.audit_publications()['count'],0)
        # Stored external pin is needed to detect this complete local replacement.
        with self.assertRaises(Hold):self.remote.audit_publications(pinned_count=1)
    def test_18_committed_origin_tamper_denied(self):
        n,c,a,r=self.publish();self.local.commit(n,r)
        with closing(sqlite3.connect(self.local_db)) as db:db.execute('UPDATE publication_intents SET remote_receipt=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1)
    def test_19_missing_remote_receipt_not_recreated(self):
        n,c,a,r=self.publish()
        with closing(sqlite3.connect(self.remote_db)) as db:db.execute('DELETE FROM publication_nonces');db.commit()
        with self.assertRaises(Hold):self.local.reconcile(n,pinned_remote_tip=self.head()[0],pinned_remote_count=1)
        with closing(sqlite3.connect(self.local_db)) as db:
            self.assertEqual(db.execute('SELECT status FROM publication_intents').fetchone()[0],'PENDING')
    def test_20_real_process_exit_before_commit(self):
        c,a=self.make();self.local.reserve(c,a)
        def child(dbpath,op,pin,floor,opub,cert,auth):
            x=PublicationCustodian575(dbpath,op,pin,floor,opub)
            x.publish(cert,auth,before_commit=lambda:os._exit(75))
        # Linux fork inherits unpicklable key safely only for a controlled local fixture.
        ctx=multiprocessing.get_context('fork');p=ctx.Process(target=child,args=(self.remote_db,self.op,self.pin,self.floor,public(self.origin),c,a))
        p.start();p.join(5)
        if p.is_alive():p.kill();p.join(2);self.fail('child did not terminate')
        self.assertEqual(p.exitcode,75)
        self.assertEqual(self.remote.audit_publications()['count'],0)
        with self.assertRaises(Hold):self.local.reconcile(a['body']['nonce'],pinned_remote_tip=ZERO,pinned_remote_count=0)

if __name__=='__main__':
    suite=unittest.TestSuite(Publication575Tests(n) for n in sorted(n for n in vars(Publication575Tests) if n.startswith('test_')))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
