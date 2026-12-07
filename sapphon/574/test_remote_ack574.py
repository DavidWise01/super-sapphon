"""Selected SAPPHON-574 mTLS remote acknowledgment tests."""
import copy, hashlib, json, sqlite3, tempfile, threading, unittest
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from ack573 import PROTOCOL as ACK_PROTOCOL
from inventory571 import ZERO
from succession492 import Hold, certified, digest, public
from cert_fixture555 import certs
from remote_ack574 import (PROTO,RemoteAcknowledgment574,AcknowledgmentServer574,AcknowledgmentClient574)

class Remote574Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);certs(self.root)
        self.operator=Ed25519PrivateKey.generate();self.origin=Ed25519PrivateKey.generate()
        self.pk=public(self.operator);self.pin='a'*64;self.floor='b'*64
        self.db=self.root/'remote574.db'
        self.auth=RemoteAcknowledgment574(self.db,self.operator,self.pin,self.floor,public(self.origin))
        cert=x509.load_pem_x509_certificate((self.root/'server.crt').read_bytes())
        self.fp=hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        self.server=None;self._start()
        self.certs=[];self.tip=ZERO

    def _start(self):
        self.server=AcknowledgmentServer574(('127.0.0.1',0),self.auth,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start();self.addCleanup(self._stop)
        self.client=AcknowledgmentClient574(self.server.server_address,self.origin,self.pk,self.pin,self.floor,self.fp,
            self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')

    def _stop(self):
        if self.server is not None:
            s=self.server;self.server=None;s.shutdown();s.server_close();self.thread.join(4)

    def publish(self,tip=None,*,nonce=None):
        index=len(self.certs)+1; prior=self.certs[-1]['body']['inventory_tip'] if self.certs else ZERO
        cert=certified(self.operator,{'protocol':ACK_PROTOCOL,'sequence':index,'predecessor':self.tip,
            'operator_public':self.pk,'enrollment_pin':self.pin,'floor_tip':self.floor,
            'ordinal':index,'inventory_tip':tip or format(index,'064x'),
            'previous_inventory_tip':prior})
        auth=certified(self.origin,{'protocol':PROTO,'operation':'publish',
            'nonce':nonce or format(10000+index,'064x'),'certificate_digest':digest(cert)})
        new_tip=self.auth.publish(cert,auth)
        self.tip=new_tip;self.certs.append(cert)
        return cert

    def test_574_01_mtls_signed_readback(self):
        self.publish();rec=self.client.read(self.tip)
        self.assertEqual(rec['body']['tip'],self.tip)
        self.assertEqual(rec['body']['certificates'],self.certs)
    def test_574_02_remote_restart(self):
        self.publish();self._stop()
        self.auth=RemoteAcknowledgment574(self.db,self.operator,self.pin,self.floor,public(self.origin));self._start()
        self.assertEqual(self.client.read(self.tip)['body']['count'],1)
    def test_574_03_history_after_successor(self):
        self.publish();old=self.tip;self.publish()
        r=self.client.read(self.tip);self.assertEqual(r['body']['count'],2)
        self.assertEqual(r['body']['certificates'][0],self.certs[0]);self.assertNotEqual(old,self.tip)
    def test_574_04_stale_pin_denied(self):
        self.publish();old=self.tip;self.publish()
        with self.assertRaises(Hold):self.client.read(old)
    def test_574_05_nonce_replay_denied(self):
        self.publish();nonce='f'*64;self.client.read(self.tip,nonce)
        with self.assertRaises(Hold):self.client.read(self.tip,nonce)
    def test_574_06_replay_persists_restart(self):
        self.publish();nonce='e'*64;self.client.read(self.tip,nonce);self._stop()
        self.auth=RemoteAcknowledgment574(self.db,self.operator,self.pin,self.floor,public(self.origin));self._start()
        with self.assertRaises(Hold):self.client.read(self.tip,nonce)
    def test_574_07_delete_history_detected(self):
        self.publish()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM ack');db.commit()
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_08_tamper_history_detected(self):
        self.publish()
        with closing(sqlite3.connect(self.db)) as db:db.execute('UPDATE ack SET tip=?',('f'*64,));db.commit()
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_09_wrong_tls_pin(self):
        self.publish();self.client.server_fp='0'*64
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_10_wrong_operator_pin(self):
        self.publish();self.client.operator_public='0'*64
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_11_wrong_enrollment_pin(self):
        self.publish();self.client.pin='c'*64
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_12_unapproved_publication(self):
        cert=self.publish()
        auth=certified(Ed25519PrivateKey.generate(),{'protocol':PROTO,'operation':'publish',
            'nonce':'d'*64,'certificate_digest':digest(cert)})
        with self.assertRaises(Hold):self.auth.publish(cert,auth)
    def test_574_13_duplicate_certificate_denied(self):
        cert=self.publish();authorization=certified(self.origin,{'protocol':PROTO,'operation':'publish',
            'nonce':'d'*64,'certificate_digest':digest(cert)})
        with self.assertRaises(Hold):self.auth.publish(cert,authorization)
    def test_574_14_wrong_predecessor(self):
        self.publish();cert=certified(self.operator,{'protocol':ACK_PROTOCOL,'sequence':2,'predecessor':ZERO,
            'operator_public':self.pk,'enrollment_pin':self.pin,'floor_tip':self.floor,
            'ordinal':2,'inventory_tip':'2'*64,'previous_inventory_tip':self.certs[0]['body']['inventory_tip']})
        sig=certified(self.origin,{'protocol':PROTO,'operation':'publish','nonce':'c'*64,'certificate_digest':digest(cert)})
        with self.assertRaises(Hold):self.auth.publish(cert,sig)
    def test_574_15_origin_key_substitution(self):
        self.publish()
        foreign=AcknowledgmentClient574(self.server.server_address,Ed25519PrivateKey.generate(),self.pk,
             self.pin,self.floor,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
        with self.assertRaises(Hold):foreign.read(self.tip)
    def test_574_16_outage_hold(self):
        self.publish();self._stop()
        with self.assertRaises(Hold):self.client.read(self.tip)
    def test_574_17_joint_reset_counterexample(self):
        self.publish();self._stop()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM ack');db.commit()
        # A verifier that loses its original pin cannot distinguish a new genesis.
        reset=RemoteAcknowledgment574(self.db,self.operator,self.pin,self.floor,public(self.origin))
        self.assertEqual(reset.audit()['count'],0)
    def test_574_18_no_automatic_historical_repair(self):
        self.publish();self._stop()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM ack');db.commit()
        self.auth=RemoteAcknowledgment574(self.db,self.operator,self.pin,self.floor,public(self.origin));self._start()
        with self.assertRaises(Hold):self.client.read(self.tip)
        self.assertEqual(self.auth.audit()['count'],0)

if __name__=='__main__':
    names=sorted(n for n in vars(Remote574Tests) if n.startswith('test_574_'))
    r=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Remote574Tests(n) for n in names))
    raise SystemExit(not r.wasSuccessful())
