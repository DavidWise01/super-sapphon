"""Focused SAPPHON-582 adversarial tests. Run -W error::ResourceWarning."""
import sqlite3, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_provision581 import Provision581Tests
from provision581 import ProvisionClient581
from nonce582 import ReadNonceHighwater582, PinnedClient582
from remote580 import RemoteEnrollmentServer580
from succession492 import Hold, ZERO, public
import threading

class Nonce582Tests(Provision581Tests):
    def setUp(self):
        super().setUp()
        self._provision_stop()
        self.ak=Ed25519PrivateKey.generate()
        self.anchor_path=self.root/'read-anchor582.db'
        self.pin=ZERO
        self._start_582()

    def _start_582(self):
        self.prov=ReadNonceHighwater582(self.pdb,self.anchor_path,self.fkey,self.ak,
            self.origin_pk,public(self.external_key),self.enrollment_tip,self.ftip,self.pin)
        self.s=RemoteEnrollmentServer580(('127.0.0.1',0),self.prov,
            self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.worker=threading.Thread(target=self.s.serve_forever,daemon=True)
        self.worker.start()
        self.client=ProvisionClient581(self.s.server_address,self.origin,public(self.fkey),
            public(self.external_key),self.enrollment_tip,self.ftip,self.hpin,self.fp,
            self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
        self.audit_client=PinnedClient582(self.client,public(self.ak))

    def _read(self,nonce):
        value=self.client.read(nonce)
        self.pin=self.prov.pinned_tip
        return value

    def test_01_first_read_and_pin(self):
        r=self._read('a'*64)
        self.assertEqual(r['body']['history_hash'],self.hpin)
        self.assertEqual(self.prov.audit()['count'],1)
        self.assertNotEqual(self.pin,ZERO)

    def test_02_remote_audit(self):
        self._read('a'*64)
        self.audit_client.read_highwater(self.pin,1,'b'*64)

    def test_03_audit_replay(self):
        self._read('a'*64)
        self.audit_client.read_highwater(self.pin,1,'b'*64)
        with self.assertRaises(Hold):self.audit_client.read_highwater(self.pin,1,'b'*64)

    def test_04_restart(self):
        self._read('a'*64)
        self._provision_stop();self._start_582()
        with self.assertRaises(Hold):self.client.read('a'*64)
        self.audit_client.read_highwater(self.pin,1,'c'*64)

    def test_05_replay_after_read_journal_deleted(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        with self.assertRaises(Hold):self.client.read('a'*64)
        with self.assertRaises(Hold):self.prov.audit()

    def test_06_journal_truncation(self):
        self._read('a'*64);self._read('b'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads WHERE nonce=?',('a'*64,));db.commit()
        with self.assertRaises(Hold):self.client.read('c'*64)

    def test_07_anchor_deleted(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.anchor_path)) as db:db.execute('DELETE FROM anchors');db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)

    def test_08_joint_delete_retained_pin(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        with closing(sqlite3.connect(self.anchor_path)) as db:db.execute('DELETE FROM anchors');db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)
        self._provision_stop()
        with self.assertRaises(Hold):self._start_582()

    def test_09_joint_delete_pin_loss_counterexample(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        with closing(sqlite3.connect(self.anchor_path)) as db:db.execute('DELETE FROM anchors');db.commit()
        self._provision_stop();self.pin=ZERO;self._start_582()
        self.assertEqual(self.prov.audit()['count'],0)  # lost historical evidence

    def test_10_anchor_tamper(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.anchor_path)) as db:db.execute('UPDATE anchors SET response_hash=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)

    def test_11_original_response_tamper(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE reads SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)

    def test_12_changed_signer(self):
        self._read('a'*64)
        self.prov.anchor_pk='a'*64
        with self.assertRaises(Hold):self.client.read('b'*64)

    def test_13_changed_client_signer(self):
        self._read('a'*64)
        self.audit_client.anchor_public='f'*64
        with self.assertRaises(Hold):self.audit_client.read_highwater(self.pin,1,'b'*64)

    def test_14_changed_tls_identity(self):
        self._read('a'*64)
        self.client.fp='f'*64
        with self.assertRaises(Hold):self.audit_client.read_highwater(self.pin,1,'b'*64)

    def test_15_stale_pin(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.audit_client.read_highwater(ZERO,1,'b'*64)

    def test_16_wrong_count(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.audit_client.read_highwater(self.pin,0,'b'*64)

    def test_17_second_read_chain(self):
        self._read('a'*64);old=self.pin;self._read('b'*64)
        self.assertNotEqual(old,self.pin)
        self.audit_client.read_highwater(self.pin,2,'c'*64)

    def test_18_wrong_read_nonce_replayed(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.client.read('a'*64)

    def test_19_missing_frozen(self):
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM frozen');db.commit()
        with self.assertRaises(Hold):self.client.read('a'*64)

    def test_20_preexisting_recovery_gap(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.anchor_path)) as db:db.execute('DELETE FROM anchors');db.commit()
        with self.assertRaises(Hold):self.prov.audit()

if __name__=='__main__':unittest.main()
