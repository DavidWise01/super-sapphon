"""SAPPHON-586 real subprocess crash tests, selected names only."""
import os,sys,subprocess,sqlite3,unittest
from contextlib import closing
from cryptography.hazmat.primitives import serialization
from test_recovery585 import Recovery585Tests
from succession492 import public,Hold

CHILD='''import os,sys,json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from succession492 import certified,public
from recovery585 import RecoveryHighwater585
raw=lambda h:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(h))
args=json.loads(sys.argv[1]);key=raw(args['key']);anchor=raw(args['anchor']);origin=raw(args['origin']);rkey=raw(args['rkey']);ext=raw(args['external'])
service=RecoveryHighwater585(args['db'],key,anchor,public(origin),public(ext),args['enrollment'],args['floor'],args['read_pin'],recovery_anchor_key=rkey,recovery_pin=args['recovery_pin'])
service._interrupt585=lambda point: os._exit(86) if point==args['point'] else None
service.recover(certified(origin,{'protocol':'SAPPHON-584-original-read-recovery-v1','operation':'recover','nonce':args['nonce'],'original_nonce':'a'*64,'expected_tip':args['read_pin'],'enrollment_tip':args['enrollment'],'floor_tip':args['floor']}))
os._exit(87)
'''
class Crash586Tests(Recovery585Tests):
    def _run_exit(self,where,nonce='b'*64):
        import json
        raw=lambda k:k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()).hex()
        args={'db':str(self.pdb),'key':raw(self.fkey),'anchor':raw(self.ak),'origin':raw(self.origin),'rkey':raw(self.rkey),'external':raw(self.external_key), 'enrollment':self.enrollment_tip,'floor':self.ftip,'read_pin':self.pin,'recovery_pin':self.rpin,'point':where,'nonce':nonce}
        result=subprocess.run([sys.executable,'-c',CHILD,json.dumps(args)],cwd=os.path.dirname(__file__),capture_output=True,timeout=18)
        self.assertEqual(result.returncode,86,(result.stderr or b'').decode()[-1600:])
    def _count(self):
        with closing(sqlite3.connect(self.pdb)) as db:
            return (db.execute('SELECT COUNT(*) FROM recovery584').fetchone()[0],db.execute('SELECT COUNT(*) FROM recovery_anchors585').fetchone()[0])
    def test_01_hard_exit_after_receipt_insert(self):
        self._read('a'*64);self._provision_stop();self._run_exit('after_recovery_insert')
        self.assertEqual(self._count(),(0,0));self._start584();self._recover()
        self.assertEqual(self._count(),(1,1))
    def test_02_hard_exit_after_anchor_insert(self):
        self._read('a'*64);self._provision_stop();self._run_exit('after_recovery_anchor')
        self.assertEqual(self._count(),(0,0));self._start584();self._recover()
        self.assertEqual(self._count(),(1,1))
    def test_03_hard_exit_preserves_prior_committed_recovery(self):
        self._read('a'*64);self._recover();first=self.rpin
        self._provision_stop();self._run_exit('after_recovery_anchor','c'*64)
        self.assertEqual(self._count(),(1,1));self._start584()
        self.assertEqual(self.prov.audit()['recovery_tip'],first)
        self._recover('c'*64);self.assertEqual(self._count(),(2,2))
    def test_04_repeat_crash_does_not_consume_nonce(self):
        self._read('a'*64);self._provision_stop()
        for _ in range(2):self._run_exit('after_recovery_insert')
        self.assertEqual(self._count(),(0,0));self._start584();self._recover();self.assertEqual(self._count(),(1,1))
    def test_05_corruption_after_restart_fails_closed(self):
        self._read('a'*64);self._recover();self._provision_stop()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(Hold):self._start584()

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--start',type=int,default=1);p.add_argument('--end',type=int,default=5);a=p.parse_args()
    names=[n for n in sorted(vars(Crash586Tests)) if n.startswith('test_') and a.start<=int(n.split('_')[1])<=a.end]
    suite=unittest.TestSuite(Crash586Tests(n) for n in names)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
