"""SAPPHON-587 selected real server-process restart tests.
Run by explicit case names to avoid collecting inherited fixture tests.
"""
import copy,hashlib,json,os,signal,sqlite3,subprocess,sys,time,unittest
from contextlib import closing
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from test_recovery585 import Recovery585Tests
from recovery584 import RecoveryClient584
from succession492 import Hold,public,ZERO

class Server587Tests(Recovery585Tests):
    def _stop_process(self):
        proc=getattr(self,'child587',None)
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
            try:proc.communicate(timeout=4)
            except subprocess.TimeoutExpired:proc.kill();proc.communicate(timeout=4)
            self.child587=None
    def tearDown(self):
        self._stop_process()
        super().tearDown()
    def _launch(self):
        self._stop_process()
        raw=lambda k:k.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()).hex()
        cfg=dict(db=str(self.pdb),signing=raw(self.fkey),anchor=raw(self.ak),
          origin=raw(self.origin),external=raw(self.external_key),recovery=raw(self.rkey),
          enrollment_tip=self.enrollment_tip,floor_tip=self.ftip,read_pin=self.pin,
          recovery_pin=self.rpin,server_cert=str(self.root/'server.crt'),
          server_key=str(self.root/'server.key'),ca=str(self.root/'ca.pem'),
          address_file=str(self.root/'address587.json'))
        (self.root/'config587.json').write_text(json.dumps(cfg))
        addr=Path(cfg['address_file']);addr.unlink(missing_ok=True)
        self.child587=subprocess.Popen([sys.executable,'-W','error::ResourceWarning',str(Path(__file__).with_name('server587.py')),
            str(self.root/'config587.json')],cwd=str(Path(__file__).parent),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(150):
            if addr.exists():break
            if self.child587.poll() is not None:
                raise AssertionError('fresh witness failed: '+self.child587.stderr.read().decode()[-1500:])
            time.sleep(.02)
        if not addr.exists():raise AssertionError('fresh witness startup timeout')
        a=json.loads(addr.read_text());self.server_audit=a['audit']
        self.client587=RecoveryClient584((a['host'],a['port']),self.origin,public(self.fkey),public(self.external_key),
           self.enrollment_tip,self.ftip,self.hpin,self.fp,self.root/'ca.pem',
           self.root/'client.crt',self.root/'client.key',anchor_public=public(self.ak))
        return a
    def _ready(self,with_recovery=True):
        self._read('a'*64)
        if with_recovery:self._recover()
        self._provision_stop()
        return self._launch()
    def _retain_latest_tip(self):
        """Test-only explicit out-of-band pin advancement after authenticated readback."""
        with closing(sqlite3.connect(self.pdb)) as db:
            row=db.execute("SELECT tip FROM recovery_anchors585 ORDER BY ordinal DESC LIMIT 1").fetchone()
        if not row:raise AssertionError("no signed historical recovery anchor")
        self.rpin=row[0]
    def _dbcount(self,table):
        with closing(sqlite3.connect(self.pdb)) as db:return db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0]
    def test_01_full_process_restart_exact_original(self):
        original=self._read('a'*64);self._recover()
        self._provision_stop();self._launch()
        self.assertEqual(self.client587.recover('a'*64,self.pin,'c'*64),original)
        self._retain_latest_tip();self._stop_process();self._launch()
        self.assertEqual(self.client587.recover('a'*64,self.pin,'d'*64),original)
        self.assertEqual(self._dbcount('reads'),1)
        self.assertEqual(self._dbcount('recovery584'),3)
        self.assertEqual(self._dbcount('recovery_anchors585'),3)
    def test_02_kill_restart_no_original_reconsume(self):
        self._ready();self.client587.recover('a'*64,self.pin,'c'*64)
        self._retain_latest_tip();self._stop_process();self._launch();self.client587.recover('a'*64,self.pin,'d'*64)
        self.assertEqual(self._dbcount('reads'),1)
    def test_03_replayed_recovery_nonce_denied_after_restart(self):
        self._ready();self.client587.recover('a'*64,self.pin,'c'*64)
        self._retain_latest_tip();self._stop_process();self._launch()
        with self.assertRaises(Hold):self.client587.recover('a'*64,self.pin,'c'*64)
    def test_04_wrong_historical_recovery_pin_on_restart(self):
        self._ready();self._stop_process();self.rpin=ZERO
        with self.assertRaises(AssertionError):self._launch()
    def test_05_deleted_receipt_against_retained_pin(self):
        self._ready();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.commit()
        with self.assertRaises(AssertionError):self._launch()
    def test_06_deleted_anchor_against_retained_pin(self):
        self._ready();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(AssertionError):self._launch()
    def test_07_wrong_tls_fingerprint(self):
        self._ready();self.client587.fp='f'*64
        with self.assertRaises(Hold):self.client587.recover('a'*64,self.pin,'c'*64)
    def test_08_wrong_origin_key(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        self._ready();self.client587.origin=Ed25519PrivateKey.generate()
        with self.assertRaises(Hold):self.client587.recover('a'*64,self.pin,'c'*64)
    def test_09_tampered_original_read_response(self):
        self._ready();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('UPDATE reads SET response=?',(b'{}',));db.commit()
        with self.assertRaises(AssertionError):self._launch()
    def test_10_deleted_both_recovery_tables_surviving_pin(self):
        self._ready();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.execute('DELETE FROM recovery_anchors585');db.commit()
        with self.assertRaises(AssertionError):self._launch()
    def test_11_joint_pin_loss_counterexample(self):
        self._ready();self._stop_process()
        with closing(sqlite3.connect(self.pdb)) as db:
            db.execute('DELETE FROM recovery584');db.execute('DELETE FROM recovery_anchors585');db.commit()
        self.rpin=ZERO;self._launch()
        self.assertEqual(self.server_audit['recovery_count'],0)

if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--start',type=int,default=1);p.add_argument('--end',type=int,default=11);a=p.parse_args()
    names=[n for n in sorted(vars(Server587Tests)) if n.startswith('test_') and a.start<=int(n.split('_')[1])<=a.end]
    result=unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(Server587Tests(n) for n in names))
    sys.exit(0 if result.wasSuccessful() else 1)
