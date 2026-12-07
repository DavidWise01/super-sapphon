"""SAPPHON-585 targeted tests; inherited methods intentionally NOT collected."""
import hashlib,json,os,sqlite3,subprocess,sys,threading,unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from test_recovery584 import Recovery584Tests
from recovery585 import RecoveryHighwater585
from recovery584 import RecoveryClient584, PROTO as RP
from remote580 import RemoteEnrollmentServer580
from succession492 import Hold, ZERO, public, certified

class Recovery585Tests(Recovery584Tests):
    def setUp(self):
        self.rpin=ZERO;self.rkey=Ed25519PrivateKey.generate()
        super().setUp()
    def _start584(self):
        self.prov=RecoveryHighwater585(self.pdb,self.fkey,self.ak,self.origin_pk,
           public(self.external_key),self.enrollment_tip,self.ftip,self.pin,
           recovery_anchor_key=self.rkey,recovery_pin=self.rpin)
        self.s=RemoteEnrollmentServer580(('127.0.0.1',0),self.prov,self.root/'server.crt',self.root/'server.key',self.root/'ca.pem')
        self.worker=threading.Thread(target=self.s.serve_forever,daemon=True);self.worker.start()
        self.client=RecoveryClient584(self.s.server_address,self.origin,public(self.fkey),public(self.external_key),
           self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',self.root/'client.crt',self.root/'client.key',anchor_public=public(self.ak))
    def _recover(self,nonce='b'*64,original='a'*64):
        result=self.client.recover(original,self.pin,nonce)
        self.rpin=self.prov.recovery_pin
        return result
    def test_01_atomic_recovery(self):
        self._read('a'*64);r=self._recover()
        self.assertEqual(r['body']['nonce'],'a'*64)
        self.assertEqual(self.prov.audit()['recovery_count'],1)
    def test_02_restart_survival(self):
        self._read('a'*64);self._recover();self._provision_stop();self._start584()
        self.assertEqual(self.prov.audit()['recovery_tip'],self.rpin)
    def test_03_replay(self):
        self._read('a'*64);self._recover()
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'b'*64)
    def test_04_delete_recovery_rows_pin_survives(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM recovery584');db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_05_delete_anchors_pin_survives(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_06_delete_both_pin_survives(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_07_joint_pin_loss_counterexample(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.execute('DELETE FROM recovery_anchors585');db.commit()
        self._provision_stop();self.rpin=ZERO;self._start584()
        self.assertEqual(self.prov.audit()['recovery_count'],0)
    def test_08_bad_anchor_signature(self):
        self._read('a'*64);self._recover()
        self.prov.recovery_public='f'*64
        with self.assertRaises(Hold):self.prov.audit()
    def test_09_corrupt_anchor_bytes(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE recovery_anchors585 SET certificate=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_10_corrupt_response(self):
        self._read('a'*64);self._recover()
        with closing(sqlite3.connect(self.pdb)) as db:db.execute('UPDATE recovery584 SET response=?',(b'{}',));db.commit()
        with self.assertRaises(Hold):self.prov.audit()
    def test_11_crash_inside_transaction(self):
        self._read('a'*64)
        self.prov._interrupt585=lambda point: (_ for _ in ()).throw(RuntimeError('injected process stop')) if point=='after_recovery_insert' else None
        req=certified(self.origin,{'protocol':RP,'operation':'recover','nonce':'b'*64,'original_nonce':'a'*64,'expected_tip':self.pin,'enrollment_tip':self.enrollment_tip,'floor_tip':self.ftip})
        with self.assertRaises(RuntimeError):self.prov.recover(req)
        self.prov._interrupt585=lambda point:None
        with closing(sqlite3.connect(self.pdb)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM recovery584').fetchone()[0],0)
            self.assertEqual(db.execute('SELECT count(*) FROM recovery_anchors585').fetchone()[0],0)
        self._recover();self.assertEqual(self.prov.audit()['recovery_count'],1)
    def test_12_multiple_recoveries_and_pin(self):
        self._read('a'*64);self._recover();prior=self.rpin
        self._recover('c'*64);self.assertNotEqual(prior,self.rpin)
        self.assertEqual(self.prov.audit()['recovery_count'],2)
    def test_13_old_pin_rejected_after_restart(self):
        self._read('a'*64);self._recover();self._provision_stop();self.rpin=ZERO
        with self.assertRaises(Hold):self._start584()
    def test_14_exact_response_no_read_reconsumption(self):
        original=self._read('a'*64);recovered=self._recover()
        self.assertEqual(original,recovered)
        with closing(sqlite3.connect(self.pdb)) as db:self.assertEqual(db.execute('SELECT count(*) FROM reads').fetchone()[0],1)
    def test_15_conflicting_next_recovery_nonce(self):
        self._read('a'*64);self._recover();self._read('c'*64)
        with self.assertRaises(Hold):self.client.recover('a'*64,self.pin,'c'*64)

if __name__=='__main__':
    names=sorted(k for k in vars(Recovery585Tests) if k.startswith('test_'))
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--from-test',type=int,default=1);p.add_argument('--to-test',type=int,default=15)
    args=p.parse_args()
    names=[k for k in names if args.from_test<=int(k.split('_')[1])<=args.to_test]
    suite=unittest.TestSuite(Recovery585Tests(n) for n in names)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
