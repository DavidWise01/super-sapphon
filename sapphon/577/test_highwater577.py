"""SAPPHON-577 real mTLS recovery checkpoint tests; no independent custody claim."""
import json, os, sqlite3, unittest, hashlib, threading
from contextlib import closing
from succession492 import Hold, digest, canonical
from inventory571 import ZERO
from test_live576 import Live576Tests
from highwater577 import Custodian577, PublicationServer577, PublicationClient577

class Highwater577Tests(Live576Tests):
    def setUp(self):
        # Reuse inherited fixture, swapping the remote authority/server to the new protocol.
        super().setUp()
        self._stop()
        self.auth=Custodian577(self.db,self.operator,self.pin,self.floor,self.origin_pk)
        self.local.remote=self.auth
        self._start()
    def _start(self):
        self.server=PublicationServer577(('127.0.0.1',0),self.auth,
             self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start();self.addCleanup(self._stop)
        self.client=PublicationClient577(self.server.server_address,self.origin,self.pk,self.pin,self.floor,self.fp,
             self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
    def _restart(self):
        self._stop();self.auth=Custodian577(self.db,self.operator,self.pin,self.floor,self.origin_pk)
        self.local.remote=self.auth;self._start()
    def _one(self):
        nonce,cert,authorization,receipt=self.publish_pending()
        self.local.recover_remote(self.client,nonce,digest(cert),1)
        state=self.auth.audit_highwater()
        self.assertEqual(state['count'],1)
        return nonce,cert,authorization,receipt,state
    def check_01_atomic_and_exact(self):
        nonce,cert,auth,receipt,state=self._one()
        self.assertEqual(state['checkpoints'][0]['body']['original_digest'],digest(receipt))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM recovery_challenges').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM recovery_highwater').fetchone()[0],1)
    def check_02_live_read(self):
        *_,state=self._one()
        x=self.client.read_highwater(state['tip'],1)
        self.assertEqual(x['body']['tip'],state['tip'])
    def check_03_restart(self):
        *_,state=self._one();self._restart()
        self.client.read_highwater(state['tip'],1)
    def check_04_reused_read_challenge(self):
        *_,state=self._one();ch='e'*64
        self.client.read_highwater(state['tip'],1,challenge=ch)
        with self.assertRaises(Hold):self.client.read_highwater(state['tip'],1,challenge=ch)
    def check_05_reused_recovery_challenge(self):
        n,c,a,r=self.publish_pending();ch='f'*64
        self.client.recover(n,digest(a),digest(c),1,challenge=ch)
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1,challenge=ch)
    def check_06_missing_checkpoint(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM recovery_highwater');db.commit()
        with self.assertRaises(Hold):self.auth.audit_highwater()
    def check_07_missing_consumption(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM recovery_challenges');db.commit()
        with self.assertRaises(Hold):self.auth.audit_highwater()
    def check_08_modified_certificate(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute("UPDATE recovery_highwater SET checkpoint=?",(b'{}',));db.commit()
        with self.assertRaises(Hold):self.auth.audit_highwater()
    def check_09_modified_original(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('UPDATE publication_nonces SET signed_receipt=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.auth.audit_highwater()
    def check_10_stale_pin(self):
        *_,state=self._one()
        with self.assertRaises(Hold):self.client.read_highwater(ZERO,0)
    def check_11_wrong_operator(self):
        *_,state=self._one();self.client.operator_public='f'*64
        with self.assertRaises(Hold):self.client.read_highwater(state['tip'],1)
    def check_12_wrong_peer(self):
        *_,state=self._one();self.client.server_fp='a'*64
        with self.assertRaises(Hold):self.client.read_highwater(state['tip'],1)
    def check_13_two_recoveries(self):
        n,c,a,r=self.publish_pending()
        self.client.recover(n,digest(a),digest(c),1)
        self.client.recover(n,digest(a),digest(c),1)
        s=self.auth.audit_highwater();self.assertEqual(s['count'],2)
        self.client.read_highwater(s['tip'],2)
    def check_14_rollback_with_surviving_tip(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM recovery_highwater');db.execute('DELETE FROM recovery_challenges');db.commit()
        self.assertNotEqual(self.auth.audit_highwater()['tip'],state['tip'])
        with self.assertRaises(Hold):self.auth.audit_highwater(pinned_tip=state['tip'])
    def check_15_joint_reset_counterexample(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM recovery_highwater');db.execute('DELETE FROM recovery_challenges');db.commit()
        self.assertEqual(self.auth.audit_highwater()['tip'],ZERO)
    def check_16_unauthorized_read_nonce(self):
        *_,state=self._one()
        from succession492 import certified
        from highwater577 import READ_PROTO
        forged=certified(self.operator,{'protocol':READ_PROTO,'challenge':'b'*64,
           'enrollment_pin':self.pin,'expected_tip':state['tip'],'expected_count':1})
        with self.assertRaises(Hold):self.auth.highwater_read(forged)
    def check_17_corrupt_predecessor(self):
        *_,state=self._one()
        with closing(sqlite3.connect(self.db)) as db:db.execute('UPDATE recovery_highwater SET predecessor=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.auth.audit_highwater()
    def check_18_after_second_publication(self):
        n,c,a,r=self.publish_pending();self.client.recover(n,digest(a),digest(c),1)
        c2,a2=self.make();self.client.publish(c2,a2);self.certificates.append(c2)
        self.assertEqual(self.auth.audit_highwater()['count'],1)

if __name__=='__main__':
    names=sorted(n for n in vars(Highwater577Tests) if n.startswith('check_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Highwater577Tests(n) for n in names))
    raise SystemExit(not outcome.wasSuccessful())
