"""SAPPHON-583 selected adversarial cases; run with run583.py."""
import os, sqlite3, subprocess, sys, unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_provision581 import Provision581Tests
from atomic583 import AtomicRead583
from remote580 import RemoteEnrollmentServer580
from provision581 import ProvisionClient581
from succession492 import Hold,ZERO,public
import threading

class Atomic583Tests(Provision581Tests):
    def setUp(self):
        super().setUp();self._provision_stop()
        self.ak=Ed25519PrivateKey.generate();self.pin=ZERO;self._start583()
    def _start583(self):
        self.prov=AtomicRead583(self.pdb,self.fkey,self.ak,self.origin_pk,public(self.external_key),self.enrollment_tip,self.ftip,self.pin)
        self.s=RemoteEnrollmentServer580(('127.0.0.1',0),self.prov,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.worker=threading.Thread(target=self.s.serve_forever,daemon=True);self.worker.start()
        self.client=ProvisionClient581(self.s.server_address,self.origin,public(self.fkey),public(self.external_key),self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
    def _read(self,nonce):
        r=self.client.read(nonce);self.pin=self.prov.pin;return r
    def test_01_atomic_read(self):
        self._read('a'*64);self.assertEqual(self.prov.audit()['count'],1)
    def test_02_restart(self):
        self._read('a'*64);self._provision_stop();self._start583();self.assertEqual(self.prov.audit()['count'],1)
    def test_03_replay(self):
        self._read('a'*64)
        with self.assertRaises(Hold):self.client.read('a'*64)
    def test_04_chain(self):
        self._read('a'*64);prior=self.pin;self._read('b'*64)
        self.assertNotEqual(prior,self.pin);self.assertEqual(self.prov.audit()['count'],2)
    def test_05_deleted_original(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)
    def test_06_deleted_anchor(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM atomic_anchors');db.commit()
        with self.assertRaises(Hold):self.client.read('b'*64)
    def test_07_deleted_both_pin_survives(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.execute('DELETE FROM atomic_anchors');db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_08_deleted_both_pin_lost_counterexample(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.execute('DELETE FROM atomic_anchors');db.commit()
        self._provision_stop();self.pin=ZERO;self._start583();self.assertEqual(self.prov.audit()['count'],0)
    def test_09_wrong_anchor_key(self):
        self._read('a'*64);self.prov.anchor_pk='f'*64
        with self.assertRaises(Hold):self.client.read('b'*64)
    def test_10_corrupt_original_response(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE reads SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_11_corrupt_anchor(self):
        self._read('a'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE atomic_anchors SET tip=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_12_wrong_origin(self):
        self.client.origin=Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.client.read('a'*64)
    def test_13_missing_frozen(self):
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM frozen');db.commit()
        with self.assertRaises(Hold):self.client.read('a'*64)
    def test_14_real_exit_after_read_insert(self):
        self._crash('after_read_insert')
    def test_15_real_exit_after_anchor_insert(self):
        self._crash('after_anchor_insert')
    def _crash(self,where):
        self._provision_stop()
        # Child opens exact same inherited SQLite file and terminates mid-transaction.
        # Its private signing key is generated for this child; no committed history exists yet.
        script='''import os,sys\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nfrom atomic583 import AtomicRead583\nfrom succession492 import certified,public\nfrom cryptography.hazmat.primitives import serialization\nfrom cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nkey=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sys.argv[2]));anchor=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sys.argv[3]));origin=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sys.argv[4]))\na=AtomicRead583(sys.argv[1],key,anchor,public(origin),sys.argv[5],sys.argv[6],sys.argv[7])\na._interrupt=lambda point: os._exit(83) if point==sys.argv[8] else None\na.respond(certified(origin,{'protocol':'SAPPHON-581-frozen-provision-v1','operation':'read','nonce':'a'*64,'enrollment_tip':sys.argv[6],'floor_tip':sys.argv[7]}))\n'''
        def raw(k):return k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()).hex()
        from cryptography.hazmat.primitives import serialization
        result=subprocess.run([sys.executable,'-c',script,str(self.pdb),raw(self.fkey),raw(self.ak),raw(self.origin),public(self.external_key),self.enrollment_tip,self.ftip,where],cwd=os.path.dirname(__file__),capture_output=True,timeout=15)
        self.assertEqual(result.returncode,83,result.stderr.decode()[-1000:])
        with closing(sqlite3.connect(self.pdb)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM reads').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM atomic_anchors').fetchone()[0],0)
        self._start583();self._read('a'*64);self.assertEqual(self.prov.audit()['count'],1)
