"""SAPPHON-584 selected tests; inherit fixture only, run explicit test names."""
import hashlib, sqlite3, threading, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_atomic583 import Atomic583Tests
from recovery584 import Recovery584,RecoveryClient584
from remote580 import RemoteEnrollmentServer580
from succession492 import Hold, public, certified, ZERO
from provision581 import PROTO as READ_PROTO

class Recovery584Tests(Atomic583Tests):
    def setUp(self):
        super().setUp();self._provision_stop();self._start584()
    def _start584(self):
        self.prov=Recovery584(self.pdb,self.fkey,self.ak,self.origin_pk,public(self.external_key),self.enrollment_tip,self.ftip,self.pin)
        self.s=RemoteEnrollmentServer580(('127.0.0.1',0),self.prov,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.worker=threading.Thread(target=self.s.serve_forever,daemon=True);self.worker.start()
        self.client=RecoveryClient584(self.s.server_address,self.origin,public(self.fkey),public(self.external_key),self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key',anchor_public=public(self.ak))
    def test_01_exact_recovery(self):
        first=self._read('a'*64);original=self.client.recover('a'*64,self.pin,'b'*64)
        self.assertEqual(first,original);self.assertEqual(self.prov.audit()['count'],1)
    def test_02_restart(self):
        self._read('a'*64);self._provision_stop();self._start584()
        self.assertEqual(self.client.recover('a'*64,self.pin,'b'*64)['body']['nonce'],'a'*64)
    def test_03_no_original_reconsume(self):
        self._read('a'*64);self.client.recover('a'*64,self.pin,'b'*64)
        with closing(sqlite3.connect(self.pdb)) as db:self.assertEqual(db.execute('SELECT count(*) FROM reads').fetchone()[0],1)
    def test_04_recovery_replay(self):
        self._read('a'*64);self.client.recover('a'*64,self.pin,'b'*64)
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_05_unknown_original(self):
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_06_wrong_floor(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.client.recover('a'*64,ZERO,'b'*64)
    def test_07_corrupted_original(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE reads SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_08_deleted_anchor(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM atomic_anchors');db.commit()
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_09_deleted_original(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_10_wrong_tls_pin(self):
        self._read('a'*64);self.client.fp='f'*64
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_11_wrong_signing_key(self):
        self._read('a'*64);self.client.ppk='f'*64
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_12_wrong_anchor_key(self):
        self._read('a'*64);self.client.anchor_pk='f'*64
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_13_tamper_recovery_record(self):
        self._read('a'*64);self.client.recover('a'*64,self.pin,'b'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE recovery584 SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_14_recovery_same_nonce_as_original(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'a'*64)
    def test_15_untrusted_origin(self):
        self._read('a'*64);self.client.origin=Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_16_recovery_nonce_matches_prior_read(self):
        self._read('a'*64);self._read('b'*64)
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_17_audit_restart_recovery(self):
        self._read('a'*64);self.client.recover('a'*64,self.pin,'b'*64)
        self._provision_stop();self._start584();self.assertEqual(self.prov.audit()['count'],1)

if __name__=='__main__':
    suite=unittest.TestSuite(Recovery584Tests(name) for name in sorted(vars(Recovery584Tests)) if name.startswith('test_'))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
