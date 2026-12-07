"""SAPPHON-578 detached custody reference adversarial qualification."""
import hashlib, os, sqlite3, threading, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from highwater577 import Custodian577, PublicationClient577, PublicationServer577, ZERO
from test_highwater577 import Highwater577Tests
from succession492 import Hold, canonical, certified, digest, public
from escrow578 import RetainedCustodian578, CustodyServer578, CustodyClient578, RETAIN, READ

class Escrow578Tests(Highwater577Tests):
    def setUp(self):
        super().setUp()
        self.custody_key=Ed25519PrivateKey.generate()
        self.custody_path=self.root/'custody.db'
        self.custody=RetainedCustodian578(self.custody_path,self.custody_key,self.origin_pk,self.pk,self.pin)
        self.custody_server=None
        self._custody_start()
        self.addCleanup(self._custody_stop)

    def _custody_stop(self):
        if self.custody_server is not None:
            server=self.custody_server;self.custody_server=None
            server.shutdown();server.server_close();self.custody_thread.join(4)

    def _custody_start(self):
        self.custody_server=CustodyServer578(('127.0.0.1',0),self.custody,
            self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.custody_thread=threading.Thread(target=self.custody_server.serve_forever,daemon=True)
        self.custody_thread.start()
        self.escrow_client=CustodyClient578(self.custody_server.server_address,
            self.origin,public(self.custody_key),self.pin,self.fp,self.root/'ca.pem',
            self.root/'client.crt',self.root/'client.key',self.pk)

    def _retain_one(self):
        _,_,_,_,state=self._one()
        evidence=self.client.read_highwater(state['tip'],state['count'])
        cert=self.escrow_client.retain(evidence,ZERO)
        self.assertEqual(self.custody.audit()['tip'],digest(cert))
        return cert,state

    def check_01_mtls_retain_read(self):
        cert,state=self._retain_one()
        reply=self.escrow_client.read(digest(cert),1)
        self.assertEqual(reply['body']['certificates'],[cert])
    def check_02_server_restart(self):
        cert,state=self._retain_one()
        self._custody_stop()
        self.custody=RetainedCustodian578(self.custody_path,self.custody_key,self.origin_pk,self.pk,self.pin)
        self._custody_start();self.escrow_client.read(digest(cert),1)
    def check_03_origin_highwater_deleted(self):
        cert,state=self._retain_one()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM recovery_highwater');db.execute('DELETE FROM recovery_challenges');db.commit()
        self.escrow_client.read(digest(cert),1)
        with self.assertRaises(Hold):self.auth.audit_highwater(pinned_tip=state['tip'])
    def check_04_custody_deleted_pin_survives(self):
        cert,state=self._retain_one()
        with closing(sqlite3.connect(self.custody_path)) as db:db.execute('DELETE FROM custody');db.commit()
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1)
    def check_05_custody_replayed_nonce(self):
        cert,state=self._retain_one()
        ch='f'*64;self.escrow_client.read(digest(cert),1,nonce=ch)
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1,nonce=ch)
    def check_06_duplicate_retention(self):
        cert,state=self._retain_one()
        evidence=self.client.read_highwater(state['tip'],1)
        with self.assertRaises(Hold):self.escrow_client.retain(evidence,digest(cert))
    def check_07_stale_predecessor(self):
        cert,state=self._retain_one()
        evidence=self.client.read_highwater(state['tip'],1)
        with self.assertRaises(Hold):self.escrow_client.retain(evidence,ZERO)
    def check_08_wrong_witness_key(self):
        cert,state=self._retain_one(); self.custody.witness_public='f'*64
        evidence=self.client.read_highwater(state['tip'],1)
        with self.assertRaises(Hold):self.escrow_client.retain(evidence,digest(cert))
    def check_09_wrong_origin_key(self):
        cert,state=self._retain_one();self.custody.origin_public='f'*64
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1)
    def check_10_wrong_transport_certificate(self):
        cert,state=self._retain_one();self.escrow_client.server_fp='f'*64
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1)
    def check_11_wrong_custodian_key(self):
        cert,state=self._retain_one();self.escrow_client.operator_public='e'*64
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1)
    def check_12_modified_custody_row(self):
        cert,state=self._retain_one()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('UPDATE custody SET evidence=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.custody.audit()
    def check_13_read_different_tip(self):
        cert,state=self._retain_one()
        with self.assertRaises(Hold):self.escrow_client.read(ZERO,0)
    def check_14_unsigned_witness_evidence(self):
        cert,state=self._retain_one()
        evidence=self.client.read_highwater(state['tip'],1)
        evidence['signature']='0'*128
        with self.assertRaises(Hold):self.escrow_client.retain(evidence,digest(cert))
    def check_15_joint_pin_reset_counterexample(self):
        cert,state=self._retain_one()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('DELETE FROM custody');db.execute('DELETE FROM custody_nonces');db.commit()
        self.assertEqual(self.custody.audit()['tip'],ZERO)
        # A compromised verifier that loses the original pin cannot detect this reset.
        self.escrow_client.read(ZERO,0)
    def check_16_two_sequential_snapshots(self):
        cert,state=self._retain_one()
        n,c,a,r=self.publish_pending()
        self.local.recover_remote(self.client,n,digest(c),2)
        new=self.auth.audit_highwater()
        ev=self.client.read_highwater(new['tip'],new['count'])
        second=self.escrow_client.retain(ev,digest(cert))
        self.escrow_client.read(digest(second),2)
    def check_17_nonce_persists_restart(self):
        cert,state=self._retain_one();ch='c'*64
        self.escrow_client.read(digest(cert),1,nonce=ch)
        self._custody_stop();self.custody=RetainedCustodian578(self.custody_path,self.custody_key,self.origin_pk,self.pk,self.pin)
        self._custody_start()
        with self.assertRaises(Hold):self.escrow_client.read(digest(cert),1,nonce=ch)
    def check_18_custody_cert_mutation(self):
        cert,state=self._retain_one()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('UPDATE custody SET certificate=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.custody.audit()

if __name__=='__main__':
    methods=sorted(x for x in vars(Escrow578Tests) if x.startswith('check_'))
    suite=unittest.TestSuite(Escrow578Tests(x) for x in methods)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
