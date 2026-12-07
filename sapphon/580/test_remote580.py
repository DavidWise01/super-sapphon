"""SAPPHON-580 live authenticated readback and origin replacement tests."""
import hashlib, sqlite3, threading, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from independent579 import HistoricalEnrollment579
from test_independent579 import Independent579Tests
from remote580 import ExternalReadback580, RemoteEnrollmentServer580, EnrollmentClient580
from succession492 import Hold, digest, public

class Remote580Tests(Independent579Tests):
    def setUp(self):
        super().setUp()
        self.cert,self.floor=self._pin()
        self.floor_tip=digest(self.floor)
        self.service_key=Ed25519PrivateKey.generate()
        self.service_db=self.root/'remote580.db'
        self._external_start()
        self.addCleanup(self._stop)
    def _external_start(self):
        self.service=ExternalReadback580(self.service_db,self.external,self.service_key,
            self.origin_pk,self.enrollment_tip,self.floor_tip)
        self.server=RemoteEnrollmentServer580(('127.0.0.1',0),self.service,
            self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.verifier=EnrollmentClient580(self.server.server_address,self.origin,public(self.service_key),
            public(self.external_key),self.enrollment_tip,self.floor_tip,self.fp,
            self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
    def _external_stop(self):
        if getattr(self,'server',None):
            s=self.server;self.server=None;s.shutdown();s.server_close();self.thread.join(4)
    def check_01_remote_historical_readback(self):
        self.assertEqual(self.verifier.read()['body']['floor_tip'],self.floor_tip)
    def check_02_remote_nonce_replay(self):
        self.verifier.read('a'*64)
        with self.assertRaises(Hold):self.verifier.read('a'*64)
    def check_03_restart_nonce_survives(self):
        self.verifier.read('b'*64);self._external_stop();self._external_start()
        with self.assertRaises(Hold):self.verifier.read('b'*64)
    def check_04_origin_custody_replaced(self):
        self.verifier.read()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('DELETE FROM custody');db.commit()
        self.assertEqual(self.verifier.read()['body']['floor_tip'],self.floor_tip)
        with self.assertRaises(Hold):self.external.verify_custody(self.enrollment_tip,self.floor_tip,self.custody)
    def check_05_enrollment_missing(self):
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM enrollment');db.commit()
        with self.assertRaises(Hold):self.verifier.read()
    def check_06_floor_missing(self):
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM floors');db.commit()
        with self.assertRaises(Hold):self.verifier.read()
    def check_07_wrong_remote_signer_pin(self):
        self.verifier.external_public='f'*64
        with self.assertRaises(Hold):self.verifier.read()
    def check_08_wrong_enrollment_signer_pin(self):
        self.verifier.enrollment_public='f'*64
        with self.assertRaises(Hold):self.verifier.read()
    def check_09_wrong_transport_fingerprint(self):
        self.verifier.server_fp='f'*64
        with self.assertRaises(Hold):self.verifier.read()
    def check_10_wrong_origin_key(self):
        self.verifier.origin=Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.verifier.read()
    def check_11_wrong_tip(self):
        self.verifier.ftip='f'*64
        with self.assertRaises(Hold):self.verifier.read()
    def check_12_corrupted_enrollment_history(self):
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('UPDATE floors SET tip=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.verifier.read()
    def check_13_corrupted_nonce_db(self):
        with closing(sqlite3.connect(self.service_db)) as db:
            db.execute('DROP TABLE read_nonces');db.commit()
        with self.assertRaises(Hold):self.verifier.read()
    def check_14_joint_pin_reset_counterexample(self):
        # This model documents the trust-anchor limit, not a release qualification.
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM enrollment');db.execute('DELETE FROM floors');db.commit()
        self.assertEqual(self.external.install(),self.enrollment_tip)
        self.assertEqual(self.external.audit(self.enrollment_tip)['count'],0)
        with self.assertRaises(Hold):self.verifier.read()

if __name__=='__main__':
    names=sorted(n for n in vars(Remote580Tests) if n.startswith('check_'))
    suite=unittest.TestSuite(Remote580Tests(n) for n in names)
    res=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not res.wasSuccessful())
