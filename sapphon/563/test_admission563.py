"""SAPPHON-563 adversarial mTLS persistent-challenge qualification."""
import sqlite3, unittest, threading, copy
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_live562 import Live562Tests
from remote559 import CustodianServer559
from admission563 import AdmissionCustodian563,AdmissionClient563,ChallengeLedger563
from succession492 import Hold, certified, digest, public

class Admission563Tests(unittest.TestCase):
    setUp=Live562Tests.setUp
    stop=Live562Tests.stop
    nonce=Live562Tests.nonce
    def start(self):
        self.challenge_path=self.root/'operator'/'challenges.sqlite'
        self.auth=AdmissionCustodian563(self.enroll_path,self.pin,'remote.highwater',self.db,self.operator,self.high_path,self.pin,self.deploy_pin,challenge_path=self.challenge_path)
        self.server=CustodianServer559(('127.0.0.1',0),self.auth,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start();self.addCleanup(self.stop)
    def client(self,**kwargs):
        options=dict(address=self.server.server_address,origin_private=self.origin,enrollment_certificate=self.enrollment,pin=self.pin,domain='remote.highwater',ca=self.root/'ca.pem',cert=self.root/'client.crt',key=self.root/'client.key',deployment=self.deployment,deployment_pin=self.deploy_pin,expected_highwater_tip=self.state['tip'],expected_highwater_ordinal=self.state['ordinal']);options.update(kwargs)
        return AdmissionClient563(**options)
    def test_01_signed_mtls_receipt(self):
        b=self.client().read_admission(self.nonce(1),self.original)
        self.assertEqual(b['highwater_tip'],self.state['tip'])
        self.assertEqual(len(self.auth.admissions.audit()),1)
    def test_02_nonce_replay_refused(self):
        self.client().read_admission(self.nonce(2))
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(2))
    def test_03_restart_preserves_replay(self):
        self.client().read_admission(self.nonce(3))
        self.stop();self.start()
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(3))
        self.client().read_admission(self.nonce(4))
    def test_04_pending_nonretryable(self):
        self.auth.admissions.reserve(self.nonce(5),'f'*64,self.state['tip'],1)
        self.stop();self.start()
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(5))
    def test_05_surviving_highwater_rejects_truncation(self):
        with closing(sqlite3.connect(self.high_path)) as db:db.execute('DELETE FROM entries');db.commit()
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(6))
    def test_06_wrong_external_tip(self):
        with self.assertRaises(Hold):self.client(expected_highwater_tip='f'*64).read_admission(self.nonce(7))
    def test_07_origin_replacement(self):
        fake=certified(self.operator,{'changed':'origin'})
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(8),fake)
    def test_08_wrong_TLS_peer(self):
        fake=copy.deepcopy(self.deployment)
        fake['body']['server_fingerprint']='f'*64
        fake=certified(self.operator,fake['body'])
        with self.assertRaises(Hold):self.client(deployment=fake,deployment_pin=digest(fake)).read_admission(self.nonce(9))
    def test_09_corrupt_challenge_record_holds(self):
        self.client().read_admission(self.nonce(10))
        with closing(sqlite3.connect(self.challenge_path)) as db:db.execute('UPDATE challenges SET highwater_tip=?',('0'*64,));db.commit()
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(11))
    def test_10_deleted_challenge_journal_counterexample(self):
        self.client().read_admission(self.nonce(12))
        self.stop();self.challenge_path.unlink();self.start()
        # The underlying detached operator ledger independently prevents old nonce replay.
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(12))
        # A fresh journal has lost the original COMMITTED receipt; the attempted
        # replay leaves a durable PENDING reservation rather than restoring it.
        rows=self.auth.admissions.audit()
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['status'],'PENDING')
    def test_11_advance_highwater_stale_custodian(self):
        self.high.append(self.operator,'b'*64)
        with self.assertRaises(Hold):self.client().read_admission(self.nonce(13))
    def test_12_wrong_client_identity(self):
        with self.assertRaises(Hold):self.client(cert=self.root/'server.crt',key=self.root/'server.key').read_admission(self.nonce(14))
    def test_13_persistent_journal_rows(self):
        for n in range(20,23):self.client().read_admission(self.nonce(n))
        self.stop();self.start()
        self.assertEqual(len(self.auth.admissions.audit()),3)
    def test_14_joint_replacement_counterexample(self):
        # Replacing the entire trust graph can authenticate a different history.
        from highwater561 import CustodianHighwater561,PinnedHighwaterVerifier561
        alt=Ed25519PrivateKey.generate();path=self.root/'alternate.sqlite'
        db=CustodianHighwater561(path,public(alt),'f'*64,'e'*64)
        db.append(alt,'c'*64);report=db.audit()
        self.assertTrue(PinnedHighwaterVerifier561(public(alt),'f'*64,'e'*64,report['tip'],1).check(report))
        with self.assertRaises(Hold):self.client().checker.check(report)

if __name__=='__main__':unittest.main(verbosity=2)
