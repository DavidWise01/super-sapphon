import json
import os
import sqlite3
import tempfile
from contextlib import closing
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import Hold, certified, digest, public, canonical
from detached557 import DetachedOperator557
from custody558 import FrozenEnrollment558, provision_record

class Custody558Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.op=Ed25519PrivateKey.generate();self.origin=Ed25519PrivateKey.generate()
        self.original=certified(self.op,{'ordinal':1,'origin':'original'})
        self.record=provision_record(self.op,public(self.origin),self.original,'custodian.alpha')
        self.pin=digest(self.record)
        self.file=self.root/'external'/'enrollment.json';self.db=self.root/'external'/'operator.sqlite'
        self.bundle=FrozenEnrollment558(self.file,self.pin,'custodian.alpha')
        self.bundle.install(self.record)
        self.authority=DetachedOperator557(self.db,self.op,public(self.op),digest(self.original),public(self.origin))
        self.authority.enroll(self.original)
    def nonce(self, c='a'):return 'nonce-'+c*32
    def test_01_original_verified(self):
        self.assertEqual(self.bundle.read(),self.record)
    def test_02_install_once(self):
        self.assertFalse(self.bundle.install(self.record))
    def test_03_mismatched_enrollment_rejected(self):
        with self.assertRaises(Hold):self.bundle.install(provision_record(self.op,public(self.origin),self.original,'custodian.beta'))
    def test_04_wrong_domain_rejected(self):
        with self.assertRaises(Hold):FrozenEnrollment558(self.file,self.pin,'custodian.beta').read()
    def test_05_wrong_external_pin(self):
        with self.assertRaises(Hold):FrozenEnrollment558(self.file,'0'*64,'custodian.alpha').read()
    def test_06_signed_challenge(self):
        self.assertTrue(self.bundle.challenge(self.db,self.op,self.origin,self.nonce()))
    def test_07_replayed_challenge(self):
        self.bundle.challenge(self.db,self.op,self.origin,self.nonce())
        with self.assertRaises(Hold):self.bundle.challenge(self.db,self.op,self.origin,self.nonce())
    def test_08_replaced_origin_history_rejected(self):
        substitute=certified(Ed25519PrivateKey.generate(),{'ordinal':1,'origin':'replacement'})
        with self.assertRaises(Hold):self.bundle.challenge(self.db,self.op,self.origin,self.nonce(),substitute)
    def test_09_original_history_accepted(self):
        self.assertTrue(self.bundle.challenge(self.db,self.op,self.origin,self.nonce(),self.original))
    def test_10_origin_key_substitution_rejected(self):
        with self.assertRaises(Hold):self.bundle.challenge(self.db,self.op,Ed25519PrivateKey.generate(),self.nonce())
    def test_11_operator_key_substitution_rejected(self):
        with self.assertRaises(Hold):self.bundle.challenge(self.db,Ed25519PrivateKey.generate(),self.origin,self.nonce())
    def test_12_local_operator_db_reset_detected(self):
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM floor');db.commit()
        with self.assertRaises(Hold):self.bundle.challenge(self.db,self.op,self.origin,self.nonce())
    def test_13_tampered_enrollment_detected(self):
        self.file.write_text('{}')
        with self.assertRaises(Hold):self.bundle.read()
    def test_14_missing_enrollment_hold(self):
        self.file.unlink()
        with self.assertRaises(Hold):self.bundle.read()
    def test_15_external_pins_preserved_across_restart(self):
        restarted=FrozenEnrollment558(self.file,self.pin,'custodian.alpha')
        self.assertTrue(restarted.challenge(self.db,self.op,self.origin,self.nonce('b')))
    def test_16_joint_replacement_counterexample(self):
        # A shared admin can replace every pin, key and historical record.
        replacement=Ed25519PrivateKey.generate();fake=certified(replacement,{'ordinal':1,'origin':'replacement'})
        new_record=provision_record(replacement,public(self.origin),fake,'custodian.alpha')
        self.file.unlink()
        new=FrozenEnrollment558(self.file,digest(new_record),'custodian.alpha')
        new.install(new_record)
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('DELETE FROM consumed');db.execute('DELETE FROM floor');db.commit()
        new_db=DetachedOperator557(self.db,replacement,public(replacement),digest(fake),public(self.origin))
        new_db.enroll(fake)
        self.assertTrue(new.challenge(self.db,replacement,self.origin,self.nonce('z'),fake))
        with self.assertRaises(Hold):self.bundle.read()
    def test_17_tampered_enrollment_signature_hold(self):
        altered=json.loads(self.file.read_text());altered['signature']='00'
        self.file.write_bytes(canonical(altered))
        with self.assertRaises(Hold):self.bundle.read()

if __name__=='__main__':unittest.main(verbosity=2)