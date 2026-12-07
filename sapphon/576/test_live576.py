"""SAPPHON-576 live mTLS publication and exact original recovery tests."""
import hashlib, json, multiprocessing, os, sqlite3, tempfile, threading, unittest
from contextlib import closing
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cert_fixture555 import certs
from remote_ack574 import PROTO
from ack573 import PROTOCOL as ACK_PROTOCOL
from succession492 import Hold, canonical, certified, digest, public
from inventory571 import ZERO
from live576 import Custodian576, PublicationServer576, PublicationClient576,LiveOrigin576

class Live576Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);certs(self.root)
        self.operator=Ed25519PrivateKey.generate();self.origin=Ed25519PrivateKey.generate()
        self.pk=public(self.operator);self.origin_pk=public(self.origin)
        self.pin='a'*64;self.floor='b'*64
        self.db=self.root/'remote.db';self.origin_db=self.root/'origin.db'
        self.auth=Custodian576(self.db,self.operator,self.pin,self.floor,self.origin_pk)
        certificate=x509.load_pem_x509_certificate((self.root/'server.crt').read_bytes())
        self.fp=hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()
        self.server=None;self._start();self.local=LiveOrigin576(self.auth,self.origin_db)
        self.certificates=[]
    def _start(self):
        self.server=PublicationServer576(('127.0.0.1',0),self.auth,
             self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.addCleanup(self._stop)
        self.client=PublicationClient576(self.server.server_address,self.origin,self.pk,self.pin,self.floor,self.fp,
             self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
    def _stop(self):
        if self.server is not None:
            server=self.server;self.server=None;server.shutdown();server.server_close();self.thread.join(4)
    def _restart(self):
        self._stop();self.auth=Custodian576(self.db,self.operator,self.pin,self.floor,self.origin_pk)
        self.local=LiveOrigin576(self.auth,self.origin_db);self._start()
    def make(self,nonce=None):
        index=len(self.certificates)+1
        previous=digest(self.certificates[-1]) if self.certificates else ZERO
        inventory=self.certificates[-1]['body']['inventory_tip'] if self.certificates else ZERO
        cert=certified(self.operator,{'protocol':ACK_PROTOCOL,'sequence':index,'predecessor':previous,
            'operator_public':self.pk,'enrollment_pin':self.pin,'floor_tip':self.floor,'ordinal':index,
            'inventory_tip':format(index,'064x'),'previous_inventory_tip':inventory})
        authorization=certified(self.origin,{'protocol':PROTO,'operation':'publish','nonce':nonce or format(index+100,'064x'),
            'certificate_digest':digest(cert)})
        return cert,authorization
    def publish_pending(self):
        cert,authorization=self.make();nonce=self.local.reserve(cert,authorization)
        receipt=self.client.publish(cert,authorization)
        self.certificates.append(cert)
        return nonce,cert,authorization,receipt
    def test_01_live_publish_original(self):
        n,c,a,r=self.publish_pending()
        self.assertEqual(r,self.auth.historical_receipt(n,authorization_digest=digest(a),expected_tip=digest(c),expected_count=1))
    def test_02_exact_remote_recovery(self):
        n,c,a,r=self.publish_pending();raw=self.local.recover_remote(self.client,n,digest(c),1)
        self.assertEqual(raw,canonical(r))
        self.assertEqual(self.local.reconcile(n,pinned_remote_tip=digest(c),pinned_remote_count=1),'VERIFIED')
    def test_03_restart_recovery(self):
        n,c,a,r=self.publish_pending();self._restart()
        self.assertEqual(self.local.recover_remote(self.client,n,digest(c),1),canonical(r))
    def test_04_duplicate_publish_denied(self):
        n,c,a,r=self.publish_pending()
        with self.assertRaises(Hold):self.client.publish(c,a)
    def test_05_duplicate_recovery_challenge_denied(self):
        n,c,a,r=self.publish_pending();challenge='e'*64
        self.client.recover(n,digest(a),digest(c),1,challenge=challenge)
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1,challenge=challenge)
    def test_06_recovery_challenge_persists_restart(self):
        n,c,a,r=self.publish_pending();challenge='f'*64
        self.client.recover(n,digest(a),digest(c),1,challenge=challenge);self._restart()
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1,challenge=challenge)
    def test_07_stale_tip_denied(self):
        n,c,a,r=self.publish_pending()
        with self.assertRaises(Hold):self.client.recover(n,digest(a),ZERO,0)
    def test_08_wrong_authorization_denied(self):
        n,c,a,r=self.publish_pending()
        with self.assertRaises(Hold):self.client.recover(n,'f'*64,digest(c),1)
    def test_09_server_fingerprint_denied(self):
        n,c,a,r=self.publish_pending();self.client.server_fp='0'*64
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1)
    def test_10_operator_key_substitution_denied(self):
        n,c,a,r=self.publish_pending();self.client.operator_public='0'*64
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1)
    def test_11_missing_remote_original_denied(self):
        n,c,a,r=self.publish_pending()
        with closing(sqlite3.connect(self.db)) as db:db.execute('DELETE FROM publication_nonces');db.commit()
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1)
    def test_12_mutated_remote_original_denied(self):
        n,c,a,r=self.publish_pending()
        with closing(sqlite3.connect(self.db)) as db:
            db.execute('UPDATE publication_nonces SET signed_receipt=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.client.recover(n,digest(a),digest(c),1)
    def test_13_remote_no_second_consumption(self):
        n,c,a,r=self.publish_pending();self.client.recover(n,digest(a),digest(c),1)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM publication_nonces').fetchone()[0],1)
    def test_14_origin_committed_replay_denied(self):
        n,c,a,r=self.publish_pending();self.local.recover_remote(self.client,n,digest(c),1)
        with self.assertRaises(Hold):self.local.recover_remote(self.client,n,digest(c),1)
    def test_15_wrong_origin_key_denied(self):
        c,a=self.make();self.local.reserve(c,a)
        other=PublicationClient576(self.client.address,Ed25519PrivateKey.generate(),self.pk,self.pin,self.floor,self.fp,
            self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
        with self.assertRaises(Hold):other.publish(c,a)
    def test_16_real_child_exit_after_remote_commit(self):
        # Remote server lives in parent; only the originating client process terminates.
        c,a=self.make();n=self.local.reserve(c,a)
        def child(client,cert,auth):
            client.publish(cert,auth)
            os._exit(76)
        ctx=multiprocessing.get_context('fork');process=ctx.Process(target=child,args=(self.client,c,a))
        process.start();process.join(7)
        if process.is_alive():process.kill();process.join(3);self.fail('client child hung')
        self.assertEqual(process.exitcode,76)
        self.certificates.append(c)
        self._restart()
        original=self.auth.historical_receipt(n,authorization_digest=digest(a),expected_tip=digest(c),expected_count=1)
        self.assertEqual(self.local.recover_remote(self.client,n,digest(c),1),canonical(original))
        self.assertEqual(self.auth.audit_publications()['count'],1)

if __name__=='__main__':
    cases=sorted(k for k in vars(Live576Tests) if k.startswith('test_'))
    outcome=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Live576Tests(k) for k in cases))
    raise SystemExit(not outcome.wasSuccessful())
