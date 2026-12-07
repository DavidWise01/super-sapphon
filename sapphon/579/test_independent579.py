"""SAPPHON-579 enrollment/floor survival tests; local two-service fixture only."""
import sqlite3, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_escrow578 import Escrow578Tests
from independent579 import HistoricalEnrollment579
from succession492 import Hold, public, digest, ZERO

class Independent579Tests(Escrow578Tests):
    def setUp(self):
        super().setUp()
        self.external_key=Ed25519PrivateKey.generate()
        self.enrollment_path=self.root/'separately-retained-enrollment.db'
        self.external=HistoricalEnrollment579(self.enrollment_path,self.external_key,
            self.origin_pk,public(self.custody_key),self.pk,self.pin)
        self.enrollment_tip=self.external.install()

    def _pin(self):
        cert,_=self._retain_one()
        floor=self.external.preserve(self.enrollment_tip,ZERO,self.custody,digest(cert))
        return cert,floor

    def check_01_install_once(self):
        self.assertEqual(self.external.install(),self.enrollment_tip)
    def check_02_empty_floor(self):
        self.assertEqual(self.external.audit(self.enrollment_tip,ZERO)['count'],0)
    def check_03_first_floor(self):
        cert,floor=self._pin()
        state=self.external.verify_custody(self.enrollment_tip,digest(floor),self.custody)
        self.assertEqual(state['count'],1)
    def check_04_custody_origin_deleted(self):
        cert,floor=self._pin()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('DELETE FROM custody');db.commit()
        with self.assertRaises(Hold):self.external.verify_custody(self.enrollment_tip,digest(floor),self.custody)
    def check_05_enrollment_rollback(self):
        cert,floor=self._pin()
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM floors');db.commit()
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,digest(floor))
    def check_06_enrollment_removed(self):
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM enrollment');db.commit()
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,ZERO)
    def check_07_wrong_pin(self):
        with self.assertRaises(Hold):self.external.audit('f'*64)
    def check_08_wrong_identity(self):
        other=HistoricalEnrollment579(self.enrollment_path,self.external_key,'a'*64,
            public(self.custody_key),self.pk,self.pin)
        with self.assertRaises(Hold):other.install()
    def check_09_floor_signing_key_replaced(self):
        cert,floor=self._pin()
        other=HistoricalEnrollment579(self.enrollment_path,Ed25519PrivateKey.generate(),
            self.origin_pk,public(self.custody_key),self.pk,self.pin)
        with self.assertRaises(Hold):other.audit(self.enrollment_tip,digest(floor))
    def check_10_floor_corrupt(self):
        cert,floor=self._pin()
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('UPDATE floors SET document=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,digest(floor))
    def check_11_stale_custody_write(self):
        cert,floor=self._pin()
        with self.assertRaises(Hold):self.external.preserve(self.enrollment_tip,digest(floor),self.custody,digest(cert))
    def check_12_wrong_predecessor(self):
        cert,floor=self._pin()
        with self.assertRaises(Hold):self.external.preserve(self.enrollment_tip,ZERO,self.custody,digest(cert))
    def check_13_wrong_custody_tip(self):
        self._retain_one()
        with self.assertRaises(Hold):self.external.preserve(self.enrollment_tip,ZERO,self.custody,'e'*64)
    def check_14_restart_readback(self):
        cert,floor=self._pin()
        restarted=HistoricalEnrollment579(self.enrollment_path,self.external_key,
            self.origin_pk,public(self.custody_key),self.pk,self.pin)
        self.assertEqual(restarted.verify_custody(self.enrollment_tip,digest(floor),self.custody)['count'],1)
    def check_15_second_floor(self):
        cert,floor=self._pin()
        n,c,a,r=self.publish_pending();self.local.recover_remote(self.client,n,digest(c),2)
        state=self.auth.audit_highwater();evidence=self.client.read_highwater(state['tip'],state['count'])
        second=self.escrow_client.retain(evidence,digest(cert))
        two=self.external.preserve(self.enrollment_tip,digest(floor),self.custody,digest(second))
        self.assertEqual(self.external.verify_custody(self.enrollment_tip,digest(two),self.custody)['count'],2)
    def check_16_joint_reset_counterexample(self):
        cert,floor=self._pin()
        with closing(sqlite3.connect(self.custody_path)) as db:
            db.execute('DELETE FROM custody');db.execute('DELETE FROM custody_nonces');db.commit()
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('DELETE FROM floors');db.execute('DELETE FROM enrollment');db.commit()
        # If the externally remembered pins are also lost, this empty replacement passes bootstrap.
        self.assertEqual(self.external.install(),self.enrollment_tip)
        self.assertEqual(self.external.audit(self.enrollment_tip,ZERO)['count'],0)
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,digest(floor))
    def check_17_floor_tip_mutated(self):
        cert,floor=self._pin()
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('UPDATE floors SET tip=?',('a'*64,));db.commit()
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,digest(floor))
    def check_18_enrollment_document_mutated(self):
        with closing(sqlite3.connect(self.enrollment_path)) as db:
            db.execute('UPDATE enrollment SET document=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.external.audit(self.enrollment_tip,ZERO)

if __name__=='__main__':
    suite=unittest.TestSuite(Independent579Tests(n) for n in sorted(vars(Independent579Tests)) if n.startswith('check_'))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
