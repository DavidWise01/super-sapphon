"""SAPPHON-581 focused adversarial qualification. Run with -W error::ResourceWarning."""
import hashlib,sqlite3,threading,unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_independent579 import Independent579Tests
from succession492 import Hold,digest,public
from provision581 import Provisioning581,ProvisionClient581
from remote580 import RemoteEnrollmentServer580

class Provision581Tests(Independent579Tests):
    def setUp(self):
        super().setUp()
        _,floor=self._pin();self.ftip=digest(floor)
        self.frozen=self.external.audit(self.enrollment_tip,self.ftip)
        self.fkey=Ed25519PrivateKey.generate();self.pdb=self.root/'provision581.db'
        self.prov=Provisioning581(self.pdb,self.fkey,self.origin_pk,public(self.external_key),self.enrollment_tip,self.ftip)
        self.hpin=self.prov.install(self.frozen)
        self._provision_start();self.addCleanup(self._provision_stop)
    def _provision_start(self):
        self.prov=Provisioning581(self.pdb,self.fkey,self.origin_pk,public(self.external_key),self.enrollment_tip,self.ftip)
        self.s=RemoteEnrollmentServer580(('127.0.0.1',0),self.prov,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.worker=threading.Thread(target=self.s.serve_forever,daemon=True);self.worker.start()
        self.client=ProvisionClient581(self.s.server_address,self.origin,public(self.fkey),public(self.external_key),self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key')
    def _provision_stop(self):
        if getattr(self,'s',None):
            s=self.s;self.s=None;s.shutdown();s.server_close();self.worker.join(4)
    def check_01_live_readback(self):self.assertEqual(self.client.read()['body']['history_hash'],self.hpin)
    def check_02_restart(self):
        self.client.read('a'*64);self._provision_stop();self._provision_start()
        with self.assertRaises(Hold):self.client.read('a'*64)
        self.assertEqual(self.client.read()['body']['history_hash'],self.hpin)
    def check_03_complete_origin_and_custody_deletion(self):
        with closing(sqlite3.connect(self.custody_path)) as db:db.execute('DELETE FROM custody');db.commit()
        with closing(sqlite3.connect(self.enrollment_path)) as db:db.execute('DELETE FROM floors');db.execute('DELETE FROM enrollment');db.commit()
        self.assertEqual(self.client.read()['body']['history_hash'],self.hpin)
    def check_04_immutable_provision(self):self.assertEqual(self.prov.install(self.frozen),self.hpin)
    def check_05_replaced_history_refused(self):
        other=dict(self.frozen);other['documents']=[]
        with self.assertRaises(Hold):self.prov.install(other)
    def check_06_changed_signer(self):
        self.client.ppk='a'*64
        with self.assertRaises(Hold):self.client.read()
    def check_07_changed_origin(self):
        self.client.origin=Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.client.read()
    def check_08_changed_transport(self):
        self.client.fp='f'*64
        with self.assertRaises(Hold):self.client.read()
    def check_09_changed_floor_pin(self):
        self.client.ftip='f'*64
        with self.assertRaises(Hold):self.client.read()
    def check_10_changed_history_pin(self):
        self.client.history_hash='f'*64
        with self.assertRaises(Hold):self.client.read()
    def check_11_deleted_provision(self):
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM frozen');db.commit()
        with self.assertRaises(Hold):self.client.read()
    def check_12_corrupted_provision(self):
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE frozen SET bytes=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.client.read()
    def check_13_deleted_read_journal(self):
        self.client.read('e'*64)
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.commit()
        # The original signed response is not reconstructed; the nonce replay barrier can be erased locally.
        self.assertEqual(self.client.read('e'*64)['body']['history_hash'],self.hpin)
    def check_14_wrong_enrollment_key(self):
        self.client.epk='f'*64
        with self.assertRaises(Hold):self.client.read()
    def check_15_removed_all_trust_counterexample(self):
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM reads');db.execute('DELETE FROM frozen');db.commit()
        # Resetting every trust anchor would allow fresh bootstrap; surviving original pin blocks readback.
        with self.assertRaises(Hold):self.client.read()

if __name__=='__main__':
    suite=unittest.TestSuite(Provision581Tests(n) for n in sorted(vars(Provision581Tests)) if n.startswith('check_'))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
